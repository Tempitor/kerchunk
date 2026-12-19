/*
 * mod_web.c — Embedded HTTP server for web dashboard
 *
 * Serves static files and JSON API endpoints. SSE for live events.
 * API routes map directly to CLI handlers via kerchunk_resp_t.
 * Uses mongoose (cesanta.com) for HTTP/HTTPS and SSE.
 *
 * TLS is available via mongoose's built-in TLS implementation —
 * no external dependency required. Configure tls_cert and tls_key
 * in [web] to enable HTTPS.
 *
 * Config: [web] section in kerchunk.conf
 */

#include "kerchunk.h"
#include "kerchunk_module.h"
#include "kerchunk_log.h"
#include "kerchunk_user.h"
#include "kerchunk_queue.h"
#include "mongoose.h"
#include "web_session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <signal.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <opus/opus.h>
#include <openssl/evp.h>

#define LOG_MOD "web"

/* CORS origin: configurable via [web] cors_origin. Defaults to "*"
 * which is intentional for the embedded dashboard — the real protection
 * is the auth token, not CORS. Users who want to restrict it can set
 * cors_origin to a specific origin in kerchunk.conf. */
static char g_cors_origin[256] = "*";

/* Built at configure time from g_cors_origin */
static char g_api_headers[512] = "";
static char g_cors_headers[512] = "";

static void build_cors_headers(void)
{
    snprintf(g_api_headers, sizeof(g_api_headers),
             "Content-Type: application/json\r\n"
             "Access-Control-Allow-Origin: %s\r\n",
             g_cors_origin);
    snprintf(g_cors_headers, sizeof(g_cors_headers),
             "Access-Control-Allow-Origin: %s\r\n"
             "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n"
             "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
             "Access-Control-Max-Age: 86400\r\n",
             g_cors_origin);
}

#define API_HEADERS  g_api_headers
#define CORS_HEADERS g_cors_headers

static int is_sensitive(const char *key) {
    static const char *sens[] = {"api_key","auth_password",
                                  "totp_secret","tls_key","google_maps_api_key","ptt_key",
                                  NULL};
    for (int i = 0; sens[i]; i++)
        if (strcmp(key, sens[i]) == 0) return 1;
    return 0;
}

static kerchunk_core_t *g_core;

/* Config */
static int  g_enabled      = 0;
static int  g_port         = 8080;
static char g_bind[64]     = "127.0.0.1";
static char g_auth_user[64]   = "admin";
static char g_auth_password[128] = "";
/* [web] ptt_key — secret for the phone PTT app's socket (/ptt/api/audio).
 * Empty = that socket is off. It opens the audio socket and nothing else. */
static char g_ptt_key[WEB_PTT_KEY_MAX_LEN + 1] = "";
static int  g_app_opus_bitrate = 24000;   /* [web] app_opus_bitrate */
static int  g_rx_timeout_s = 180;          /* [repeater] timeout_time, for app/dashboard countdowns */
static char g_app_dir[256] = "";           /* [web] app_dir: phone app APKs */
static OpusEncoder *g_app_enc;            /* shared: one encode per frame for all Opus sockets */
static atomic_int   g_opus_ws_count;
static int  g_public_only    = 0;
static char g_static_dir[256] = "";
static char g_tls_cert[256] = "";
static char g_tls_key[256]  = "";
static int  g_tls_active    = 0;

/* Cookie login sessions: [web] session_ttl in seconds, 0 = Basic Auth only.
 * See "Cookie login sessions" below. */
static int                 g_session_ttl_s = 0;
static web_session_store_t g_sessions;          /* web thread only */
static web_throttle_t      g_login_throttle;    /* web thread only */
static atomic_int          g_sessions_reset;    /* configure() -> web thread */

/* Registration config */
static int g_registration_enabled = 0;

/* Bulletin config — small markdown file shown on the public page. */
static char g_bulletin_path[256]  = "/var/lib/kerchunk/bulletin.md";
static int  g_bulletin_max_size   = 16384;  /* 16 KB default */

/* Coverage-map image (PNG) publishable from the admin coverage planner.
 * Defaults to a writable state-dir path so the kerchunk user can overwrite
 * it without needing write access to the read-only static web dir. The
 * file is also served verbatim at GET /coverage.png by a dedicated route,
 * so the public page's <img src="coverage.png"> keeps working wherever
 * the file lives. */
static char g_coverage_png_path[256]   = "/var/lib/kerchunk/coverage.png";
static int  g_coverage_png_max_size    = 4 * 1024 * 1024;  /* 4 MB */

/* Admin ACL — CIDR list for admin access.  Clients not matching
 * get a plain 404 with no hint that /admin/ exists. */
#define MAX_ACL_ENTRIES 16

typedef struct {
    uint8_t  addr[16];   /* network address (4 bytes IPv4, 16 bytes IPv6) */
    int      prefix_len; /* CIDR prefix length */
    int      is_ip6;
} acl_entry_t;

static acl_entry_t g_admin_acl[MAX_ACL_ENTRIES];
static int          g_admin_acl_count = 0;

/* PTT config */
static int g_ptt_enabled        = 0;   /* [web] ptt_enabled */
static int g_ptt_max_duration_s = 30;  /* [web] ptt_max_duration */
static int g_ptt_priority       = KERCHUNK_PRI_NORMAL;   /* [web] ptt_priority */

/* Mongoose state */
static struct mg_mgr g_mgr;
static unsigned long g_listener_id;
static int g_web_tid = -1;
static atomic_int g_sse_count;
static atomic_int g_ws_audio_count;
static uint16_t   g_ws_seq;

/* ── WebSocket audio — lock-free SPSC ring (audio thread → web thread) ── */

/* Frame: 4-byte header + frame_samples * 2 bytes (PCM16 LE) */
#define WS_MAX_FRAME_SIZE (4 + KERCHUNK_MAX_FRAME_SAMPLES * 2)

/* Lock-free ring: audio thread writes, web thread reads.
 * No syscalls, no mutexes on the audio thread — just memory writes. */
#define WS_RING_SLOTS 512   /* power of 2, ~10s at 50 frames/sec */
#define WS_RING_MASK  (WS_RING_SLOTS - 1)

typedef struct {
    int16_t samples[KERCHUNK_MAX_FRAME_SAMPLES];
    uint8_t dir;   /* 0x00=RX, 0x01=TX */
} ws_audio_slot_t;

static ws_audio_slot_t g_ws_ring[WS_RING_SLOTS];
static atomic_uint     g_ws_ring_w;   /* write index (audio thread only) */
static atomic_uint     g_ws_ring_r;   /* read index (web thread only) */

/* ── Per-connection WebSocket state (PTT) ── */

#define WS_PTT_MAGIC 0x50545421  /* "PTT!" */

typedef struct {
    uint32_t magic;
    int  authenticated;
    int  admin;          /* 1 if connected via /admin/api/audio or /ptt/api/audio */
    int  app;            /* 1 if connected via /ptt/api/audio (PTT key) */
    int  user_id;
    char user_name[32];
    int  ptt_held;
    size_t audio_len;    /* total samples queued (for duration tracking) */
    int    auth_failures;
    time_t last_auth_failure;
    /* Phone app extras */
    int    opus;          /* 1: audio both ways is Opus (0x03 down, 0x04 up) */
    OpusDecoder *dec;     /* uplink decoder when opus */
    char   token[33];     /* hex; lets this socket's user fetch recordings */
} ws_conn_state_t;

/* Only one user can transmit via WebSocket PTT at a time.
 * Thread safety: all reads/writes occur on the mongoose event loop thread
 * (single-threaded), so no mutex is needed. The one exception is
 * web_unload() which runs on the main thread — see comment there.
 * At shutdown no new events arrive so the race window is benign. */
static ws_conn_state_t *g_ptt_holder;

static int  app_opus_ready(void);
static void ws_handle_recent(struct mg_connection *c, struct mg_ws_message *wm);  /* NULL = channel free */

/* Store/retrieve state pointer in c->data.
 * data[0] = 'W' tag for WebSocket connections (vs 'E' for SSE).
 * Pointer stored at data[1..8]. Only dereference after tag check. */
static ws_conn_state_t *ws_get_state(struct mg_connection *c)
{
    if (c->data[0] != 'W') return NULL;
    ws_conn_state_t *st = NULL;
    memcpy(&st, c->data + 1, sizeof(st));
    return st;
}

static void ws_set_state(struct mg_connection *c, ws_conn_state_t *st)
{
    c->data[0] = 'W';
    memcpy(c->data + 1, &st, sizeof(st));
}

/* Push one frame into the ring (called from audio thread) */
static void ws_ring_push(const int16_t *pcm, size_t n, uint8_t dir)
{
    unsigned w = atomic_load_explicit(&g_ws_ring_w, memory_order_relaxed);
    unsigned next = (w + 1) & WS_RING_MASK;
    if (next == atomic_load_explicit(&g_ws_ring_r, memory_order_acquire))
        return;  /* ring full — drop frame */

    int fs = g_core->frame_samples;
    ws_audio_slot_t *s = &g_ws_ring[w];
    size_t copy = n > (size_t)fs ? (size_t)fs : n;
    memcpy(s->samples, pcm, copy * sizeof(int16_t));
    if (copy < (size_t)fs) memset(s->samples + copy, 0, ((size_t)fs - copy) * sizeof(int16_t));
    s->dir = dir;

    atomic_store_explicit(&g_ws_ring_w, next, memory_order_release);
}

/* Flush ring → WebSocket clients (called from web thread before each poll) */
static void ws_flush_ring(void)
{
    if (atomic_load(&g_ws_audio_count) <= 0) return;

    unsigned r = atomic_load_explicit(&g_ws_ring_r, memory_order_relaxed);
    unsigned w = atomic_load_explicit(&g_ws_ring_w, memory_order_acquire);

    while (r != w) {
        ws_audio_slot_t *s = &g_ws_ring[r];

        int fs = g_core->frame_samples;
        size_t frame_bytes = (size_t)fs * sizeof(int16_t);
        size_t msg_size = 4 + frame_bytes;
        uint8_t msg[WS_MAX_FRAME_SIZE];
        msg[0] = 0x01;
        msg[1] = s->dir;
        msg[2] = (uint8_t)(g_ws_seq & 0xFF);
        msg[3] = (uint8_t)((g_ws_seq >> 8) & 0xFF);
        g_ws_seq++;
        memcpy(msg + 4, s->samples, frame_bytes);

        /* Phone app sockets that asked for Opus get the same frame,
         * encoded once: [0x03][dir][seq lo][seq hi][opus packet]. */
        uint8_t omsg[4 + 1500];
        int olen = -1;
        if (g_app_enc && atomic_load(&g_opus_ws_count) > 0) {
            olen = opus_encode(g_app_enc, s->samples, fs, omsg + 4, 1500);
            omsg[0] = 0x03; omsg[1] = msg[1]; omsg[2] = msg[2]; omsg[3] = msg[3];
        }

        for (struct mg_connection *c = g_mgr.conns; c != NULL; c = c->next) {
            ws_conn_state_t *cs = ws_get_state(c);
            if (!cs) continue;
            if (cs->opus) {
                if (olen > 0) mg_ws_send(c, omsg, 4 + (size_t)olen, WEBSOCKET_OP_BINARY);
            } else {
                mg_ws_send(c, msg, msg_size, WEBSOCKET_OP_BINARY);
            }
        }

        r = (r + 1) & WS_RING_MASK;
    }

    atomic_store_explicit(&g_ws_ring_r, r, memory_order_release);
}

/* ── Tap handlers (run on audio thread — zero syscalls) ──
 *
 * Only push frames when there's actual activity:
 *   RX tap: only when COR is active (someone is transmitting to us)
 *   TX tap: only when PTT is active (we are transmitting)
 * This prevents streaming mic noise and playback silence to the browser
 * when the repeater is idle. */

static void ws_tx_playback_tap(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    if (atomic_load(&g_ws_audio_count) <= 0 || !evt->audio.samples)
        return;
    if (!g_core->is_transmitting())
        return;
    /* During an active key-up the software relay also holds PTT, so this
     * tap fires on the same audio the RX tap is already streaming (labeled
     * dir=RX). Two directions for one signal flickers the listener's badge
     * — let the RX tap own the stream until COR drops. Queue-only TX
     * (announcements, CW ID, courtesy tones) still passes through. */
    if (g_core->is_receiving())
        return;

    int fs = g_core->frame_samples;
    const int16_t *src = evt->audio.samples;
    size_t remaining = evt->audio.n;
    while (remaining > 0) {
        size_t n = remaining > (size_t)fs ? (size_t)fs : remaining;
        ws_ring_push(src, n, 0x01);
        src += n;
        remaining -= n;
    }
}

static void ws_rx_audio_tap(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    if (atomic_load(&g_ws_audio_count) <= 0 || !evt->audio.samples)
        return;
    if (!g_core->is_receiving())
        return;

    int fs = g_core->frame_samples;
    size_t n = evt->audio.n > (size_t)fs ? (size_t)fs : evt->audio.n;
    ws_ring_push(evt->audio.samples, n, 0x00);
}

/* ── WebSocket PTT command handlers ── */

static void ws_send_json(struct mg_connection *c, const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0)
        mg_ws_send(c, buf, (size_t)n, WEBSOCKET_OP_TEXT);
}

static void ws_emit_snapshot_burst(struct mg_connection *c);
static atomic_int g_app_ws_count;   /* /ptt/api/audio sockets (event feed) */

static void ws_handle_auth(struct mg_connection *c, ws_conn_state_t *st,
                           struct mg_ws_message *wm)
{
    /* Rate limit: block after 5 consecutive failures for 60 seconds */
    if (st->auth_failures >= 5) {
        time_t now = time(NULL);
        if (now - st->last_auth_failure < 60) {
            ws_send_json(c, "{\"ok\":false,\"error\":\"too many failures, wait 60s\"}");
            return;
        }
        st->auth_failures = 0;  /* reset after cooldown */
    }

    char *user = mg_json_get_str(wm->data, "$.user");
    char *pin  = mg_json_get_str(wm->data, "$.pin");

    if (!user || !pin) {
        ws_send_json(c, "{\"ok\":false,\"error\":\"missing user or pin\"}");
        free(user); free(pin);
        return;
    }

    /* Iterate user DB: match username (case-insensitive) AND dtmf_login == pin */
    int count = kerchunk_user_count();
    const kerchunk_user_t *found = NULL;
    for (int i = 0; i < count; i++) {
        const kerchunk_user_t *u = kerchunk_user_get(i);
        if (!u) continue;
        if (strcasecmp(u->username, user) == 0 && strcmp(u->dtmf_login, pin) == 0) {
            found = u;
            break;
        }
    }

    if (!found) {
        st->auth_failures++;
        st->last_auth_failure = time(NULL);
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "WS auth failed for user=%s (checked %d users, failures=%d)",
                    user, count, st->auth_failures);
        ws_send_json(c, "{\"ok\":false,\"error\":\"invalid credentials\"}");
        free(user); free(pin);
        return;
    }

    if (found->access < KERCHUNK_ACCESS_BASIC) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "WS auth denied for user=%s (access=%d)", user, found->access);
        ws_send_json(c, "{\"ok\":false,\"error\":\"insufficient access\"}");
        free(user); free(pin);
        return;
    }

    st->authenticated = 1;
    st->user_id = found->id;
    snprintf(st->user_name, sizeof(st->user_name), "%s", found->name);

    /* Phone app: optional Opus audio and a token for fetching recordings. */
    if (st->app) {
        char *codec = mg_json_get_str(wm->data, "$.codec");
        if (codec && strcmp(codec, "opus") == 0 && !st->opus && app_opus_ready()) {
            int err = 0;
            st->dec = opus_decoder_create(g_core->sample_rate, 1, &err);
            if (st->dec && err == OPUS_OK) {
                st->opus = 1;
                atomic_fetch_add(&g_opus_ws_count, 1);
            } else if (st->dec) {
                opus_decoder_destroy(st->dec); st->dec = NULL;
            }
        }
        free(codec);
        uint8_t rnd[16];
        if (!st->token[0] && mg_random(rnd, sizeof(rnd)))
            for (int i = 0; i < 16; i++)
                snprintf(st->token + i * 2, 3, "%02x", rnd[i]);
    }

    /* Do NOT fire KERCHEVT_CALLER_IDENTIFIED here — that event is for
     * radio caller identification (COR cycle).  Web auth is tracked
     * separately for CDR via the announcement event on PTT off. */

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "WS auth: user=%s id=%d", st->user_name, st->user_id);

    ws_send_json(c, "{\"ok\":true,\"user\":\"%s\",\"ptt_enabled\":%s,"
                 "\"sample_rate\":%d,\"frame_samples\":%d,"
                 "\"max_duration\":%d,\"codec\":\"%s\",\"opus_bitrate\":%d,"
                 "\"token\":\"%s\"}",
                 st->user_name, g_ptt_enabled ? "true" : "false",
                 g_core->sample_rate, g_core->frame_samples,
                 g_ptt_max_duration_s, st->opus ? "opus" : "pcm",
                 st->opus ? g_app_opus_bitrate : 0, st->token);

    /* The phone app gets the live event feed once the user is known:
     * start with the cached snapshots (status, current caller, ...). */
    if (st->app)
        ws_emit_snapshot_burst(c);

    free(user); free(pin);
}

static void ws_handle_ptt_on(struct mg_connection *c, ws_conn_state_t *st)
{
    if (!g_ptt_enabled) {
        ws_send_json(c, "{\"ok\":false,\"error\":\"PTT disabled\"}");
        return;
    }
    if (!st->authenticated) {
        ws_send_json(c, "{\"ok\":false,\"error\":\"not authenticated\"}");
        return;
    }
    if (st->ptt_held) {
        ws_send_json(c, "{\"ok\":false,\"error\":\"PTT already held\"}");
        return;
    }
    if (g_ptt_holder && g_ptt_holder != st) {
        ws_send_json(c, "{\"ok\":false,\"error\":\"channel busy\"}");
        return;
    }

    g_ptt_holder = st;
    st->ptt_held = 1;
    st->audio_len = 0;
    /* No request_ptt here — the main loop's queue logic handles PTT
     * automatically when it sees items in the queue.  This ensures
     * proper tx_delay + CTCSS/DCS ramp-up before audio plays. */

    /* Fire virtual COR so ASR/recorder treat this like an RF transmission */
    kerchevt_t vc = { .type = KERCHEVT_VCOR_ASSERT,
        .vcor = { .source = "web_ptt", .user_id = st->user_id } };
    kerchevt_fire(&vc);

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "WS PTT on: user=%s", st->user_name);

    ws_send_json(c, "{\"ok\":true,\"state\":\"transmitting\",\"max_duration\":%d}",
                 g_ptt_max_duration_s);
}

static void ws_handle_ptt_off(struct mg_connection *c, ws_conn_state_t *st)
{
    if (!st->ptt_held) {
        ws_send_json(c, "{\"ok\":false,\"error\":\"PTT not held\"}");
        return;
    }

    st->ptt_held = 0;
    if (g_ptt_holder == st) g_ptt_holder = NULL;
    double duration = (double)st->audio_len / (double)g_core->sample_rate;
    /* No release_ptt — queue system manages PTT automatically.
     * It will hold PTT through tx_tail after the last frame drains. */

    /* Fire virtual COR drop — ASR will capture and transcribe */
    kerchevt_t vc = { .type = KERCHEVT_VCOR_DROP,
        .vcor = { .source = "web_ptt", .user_id = st->user_id } };
    kerchevt_fire(&vc);

    /* Fire announcement for CDR */
    if (st->audio_len > 0) {
        char desc[128];
        snprintf(desc, sizeof(desc), "web_ptt user=%s duration=%.1fs",
                 st->user_name, duration);
        kerchevt_t ae = { .type = KERCHEVT_ANNOUNCEMENT,
            .announcement = { .source = "web_ptt", .description = desc } };
        kerchevt_fire(&ae);
    }

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "WS PTT off: user=%s duration=%.1fs (%zu samples)",
                st->user_name, duration, st->audio_len);

    st->audio_len = 0;

    ws_send_json(c, "{\"ok\":true,\"state\":\"idle\",\"duration\":%.1f}",
                 duration);
}

static void ws_handle_audio_frame(ws_conn_state_t *st,
                                  const uint8_t *data, size_t len)
{
    if (!st->ptt_held) return;
    int fs = g_core->frame_samples;
    if (st->opus && len > 1 && data[0] == 0x04) {
        size_t max_samples = (size_t)g_ptt_max_duration_s * (size_t)g_core->sample_rate;
        if (st->audio_len >= max_samples) return;
        int16_t pcm[KERCHUNK_MAX_FRAME_SAMPLES];
        int n = opus_decode(st->dec, data + 1, (opus_int32)(len - 1), pcm, fs, 0);
        if (n != fs) return;
        kerchunk_queue_add_buffer_src(pcm, fs, g_ptt_priority, 0, "web_ptt");
        st->audio_len += fs;
        return;
    }
    size_t expected_len = 1 + (size_t)fs * 2;  /* 1 tag + frame_samples * 2 bytes */
    if (len != expected_len || data[0] != 0x02) return;

    size_t max_samples = (size_t)g_ptt_max_duration_s * (size_t)g_core->sample_rate;
    if (st->audio_len >= max_samples) return;

    /* Queue each frame immediately for real-time playback.
     * Use _src variant to tag source atomically — the frame may drain
     * before a separate tag_item call could find it in the queue. */
    kerchunk_queue_add_buffer_src((const int16_t *)(data + 1), fs,
                                  g_ptt_priority, 0, "web_ptt");
    st->audio_len += fs;
}

/* TLS cert/key data (read once, reused per connection) */
static struct mg_str g_cert_data;
static struct mg_str g_key_data;

/* ── Mongoose log redirect ── */

static char g_mg_log_buf[512];
static int  g_mg_log_pos;

static void mg_log_cb(char ch, void *param)
{
    (void)param;
    if (ch == '\n' || g_mg_log_pos >= (int)sizeof(g_mg_log_buf) - 1) {
        g_mg_log_buf[g_mg_log_pos] = '\0';
        if (g_mg_log_pos > 0 && g_core) {
            /* Mongoose format: "<hex_ts> <level_int> <file:line:func>  <msg>"
             * Map: MG 1=ERROR→LOG_ERROR, 2=INFO→LOG_INFO,
             *      3=DEBUG→LOG_DEBUG, 4=VERBOSE→LOG_DEBUG */
            int level = KERCHUNK_LOG_DEBUG;
            const char *msg = g_mg_log_buf;
            char *p = strchr(g_mg_log_buf, ' ');
            if (p) {
                switch (p[1]) {
                case '1': level = KERCHUNK_LOG_ERROR; break;
                case '2': level = KERCHUNK_LOG_INFO;  break;
                default:  level = KERCHUNK_LOG_DEBUG; break;
                }
                /* Skip "<hex> <level> " to get the rest */
                msg = p + 2;
                while (*msg == ' ') msg++;
            }
            g_core->log(level, LOG_MOD, "%s", msg);
        }
        g_mg_log_pos = 0;
    } else {
        g_mg_log_buf[g_mg_log_pos++] = ch;
    }
}

/* ── JSON string escaping ── */

static void json_escape_str(const char *in, char *out, size_t max)
{
    size_t j = 0;
    for (size_t i = 0; in[i] && j < max - 2; i++) {
        char c = in[i];
        if (c == '"' || c == '\\') { out[j++] = '\\'; out[j++] = c; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c == '\r') { out[j++] = '\\'; out[j++] = 'r'; }
        else if (c == '\t') { out[j++] = '\\'; out[j++] = 't'; }
        else if ((unsigned char)c < 0x20) { /* skip control chars */ }
        else out[j++] = c;
    }
    out[j] = '\0';
}

/* ── Auth check ── */

/* Constant-time comparison to prevent timing side-channel attacks */
static int ct_compare(const char *a, const char *b, size_t len)
{
    volatile unsigned char result = 0;
    for (size_t i = 0; i < len; i++)
        result |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return result == 0;
}

/* ── Admin ACL ─────────────────────────────────────────────── */

/* Parse a single CIDR entry like "192.168.86.0/24" or "fd00::/8" or "10.0.0.1" */
static int parse_acl_entry(const char *str, acl_entry_t *out)
{
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", str);

    /* Strip whitespace */
    char *s = buf;
    while (*s == ' ') s++;
    size_t len = strlen(s);
    while (len > 0 && s[len-1] == ' ') s[--len] = '\0';
    if (len == 0) return -1;

    /* Split on '/' for prefix length */
    int prefix_len = -1;
    char *slash = strchr(s, '/');
    if (slash) {
        *slash = '\0';
        prefix_len = atoi(slash + 1);
    }

    memset(out, 0, sizeof(*out));

    /* Try IPv6 first */
    struct in6_addr addr6;
    if (inet_pton(AF_INET6, s, &addr6) == 1) {
        memcpy(out->addr, &addr6, 16);
        out->is_ip6 = 1;
        out->prefix_len = (prefix_len >= 0) ? prefix_len : 128;
        return 0;
    }

    /* Try IPv4 */
    struct in_addr addr4;
    if (inet_pton(AF_INET, s, &addr4) == 1) {
        memcpy(out->addr, &addr4, 4);
        out->is_ip6 = 0;
        out->prefix_len = (prefix_len >= 0) ? prefix_len : 32;
        return 0;
    }

    return -1;
}

/* Parse comma-separated ACL: "192.168.86.0/24, 10.0.0.0/8, fd00::/8" */
static void parse_admin_acl(const char *acl_str)
{
    g_admin_acl_count = 0;
    if (!acl_str || !acl_str[0]) return;

    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", acl_str);

    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    while (tok && g_admin_acl_count < MAX_ACL_ENTRIES) {
        acl_entry_t entry;
        if (parse_acl_entry(tok, &entry) == 0) {
            g_admin_acl[g_admin_acl_count++] = entry;
        } else {
            g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                        "invalid admin_acl entry: %s", tok);
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
}

/* Check if a client IP matches the admin ACL.
 * Returns 1 if allowed, 0 if denied.
 * If no ACL is configured, all clients are allowed (auth still required). */
static int check_admin_acl(struct mg_connection *c)
{
    if (g_admin_acl_count == 0)
        return 1;  /* no ACL = allow all (auth still gate) */

    for (int i = 0; i < g_admin_acl_count; i++) {
        acl_entry_t *acl = &g_admin_acl[i];

        if (c->rem.is_ip6 != acl->is_ip6) {
            /* Check for IPv4-mapped IPv6: ::ffff:x.x.x.x */
            if (c->rem.is_ip6 && !acl->is_ip6) {
                uint8_t *ip6 = c->rem.addr.ip;
                /* IPv4-mapped IPv6 has bytes 10-11 = 0xff 0xff */
                if (ip6[10] == 0xff && ip6[11] == 0xff) {
                    /* Compare the IPv4 part (bytes 12-15) against the ACL */
                    int bits = acl->prefix_len;
                    int match = 1;
                    for (int b = 0; b < 4 && bits > 0; b++) {
                        uint8_t mask = (bits >= 8) ? 0xff
                                     : (uint8_t)(0xff << (8 - bits));
                        if ((ip6[12 + b] & mask) != (acl->addr[b] & mask)) {
                            match = 0;
                            break;
                        }
                        bits -= 8;
                    }
                    if (match) return 1;
                }
            }
            continue;
        }

        int addr_len = acl->is_ip6 ? 16 : 4;
        int bits = acl->prefix_len;
        int match = 1;

        for (int b = 0; b < addr_len && bits > 0; b++) {
            uint8_t mask = (bits >= 8) ? 0xff : (uint8_t)(0xff << (8 - bits));
            if ((c->rem.addr.ip[b] & mask) != (acl->addr[b] & mask)) {
                match = 0;
                break;
            }
            bits -= 8;
        }

        if (match) return 1;
    }

    return 0;
}

/* Compare a username/password pair against [web] auth_user/auth_password
 * in constant time. Returns 1 on match. */
static int creds_match(const char *user, const char *pass)
{
    size_t ulen = strlen(user);
    size_t alen = strlen(g_auth_user);
    size_t plen = strlen(pass);
    size_t elen = strlen(g_auth_password);

    /* Use bitwise AND to prevent short-circuit: ct_compare always runs
     * regardless of length match, preventing timing side-channel leaks.
     * Compare up to the shorter length to avoid reading past buffer bounds. */
    size_t ucmp = ulen < alen ? ulen : alen;
    size_t pcmp = plen < elen ? plen : elen;
    int user_ok = (ulen == alen) & ct_compare(user, g_auth_user, ucmp ? ucmp : 1);
    int pass_ok = (plen == elen) & ct_compare(pass, g_auth_password, pcmp ? pcmp : 1);

    return user_ok && pass_ok;
}

static int bind_is_localhost(void)
{
    return strcmp(g_bind, "127.0.0.1") == 0 ||
           strcmp(g_bind, "localhost") == 0 ||
           strcmp(g_bind, "::1") == 0;
}

/* HTTP Basic Auth check for admin routes.
 * Uses Mongoose's mg_http_creds() to extract user/pass from Authorization header.
 * Returns 1 if the credentials match, 0 if they are wrong, and -1 if the
 * request carries no credentials at all. */
static int check_basic_auth(struct mg_http_message *hm)
{
    if (g_auth_password[0] == '\0') {
        /* No password configured — only allow when binding to localhost */
        if (bind_is_localhost())
            return 1;  /* localhost only */
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "auth rejected: no password configured on non-localhost bind (%s)", g_bind);
        return -1;  /* no password + public bind = deny */
    }

    char user[64] = "", pass[128] = "";
    mg_http_creds(hm, user, sizeof(user), pass, sizeof(pass));

    if (user[0] == '\0' && pass[0] == '\0')
        return -1;  /* no credentials provided */

    return creds_match(user, pass);
}

/* Send 401 with WWW-Authenticate header for Basic Auth */
static void send_basic_auth_required(struct mg_connection *c, int is_api)
{
    if (is_api) {
        mg_http_reply(c, 401,
            "WWW-Authenticate: Basic realm=\"kerchunk\"\r\n"
            "Content-Type: application/json\r\n"
            "Access-Control-Allow-Origin: *\r\n",
            "{\"error\":\"Authentication required\"}");
    } else {
        mg_http_reply(c, 401,
            "WWW-Authenticate: Basic realm=\"kerchunk\"\r\n"
            "Content-Type: text/plain\r\n",
            "Authentication required\n");
    }
}

/* ── Cookie login sessions ([web] session_ttl) ──
 *
 * With session_ttl unset or 0 the admin pages use HTTP Basic Auth only,
 * exactly as before. With session_ttl set (e.g. "7d"), unauthenticated
 * page loads redirect to /admin/login; a correct username and password
 * there sets an HttpOnly, SameSite=Strict session cookie that lasts
 * session_ttl. Basic Auth keeps working for scripts either way.
 *
 * Sessions live in memory, so a restart signs everyone out, as does a
 * change to auth_user, auth_password or session_ttl. The store and the
 * failed-login throttle are touched only on the web thread; configure()
 * asks for a reset through g_sessions_reset. */

static void client_key(struct mg_connection *c, char *out, size_t n)
{
    const uint8_t *ip = c->rem.addr.ip;
    if (c->rem.is_ip6)
        snprintf(out, n, "%x:%x:%x:%x:%x:%x:%x:%x",
                 (ip[0]<<8)|ip[1], (ip[2]<<8)|ip[3],
                 (ip[4]<<8)|ip[5], (ip[6]<<8)|ip[7],
                 (ip[8]<<8)|ip[9], (ip[10]<<8)|ip[11],
                 (ip[12]<<8)|ip[13], (ip[14]<<8)|ip[15]);
    else
        snprintf(out, n, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
}

static void sessions_apply_reset(void)
{
    if (atomic_exchange(&g_sessions_reset, 0))
        web_session_revoke_all(&g_sessions);
}

/* Copy the session token from the Cookie header. Returns 1 if present. */
static int session_cookie(struct mg_http_message *hm, char *tok)
{
    struct mg_str *h = mg_http_get_header(hm, "Cookie");
    if (!h) return 0;
    return web_session_cookie_token(h->buf, h->len, tok);
}

/* Keep only a same-site admin path for the post-login redirect. Anything
 * else (absolute URLs, "//host", odd characters, query strings) falls
 * back to /admin/. */
static void sanitize_next(const char *in, size_t len, char *out, size_t n)
{
    snprintf(out, n, "/admin/");
    if (!in || len < 6 || len >= n || memcmp(in, "/admin", 6) != 0) return;
    if (len > 6 && in[6] != '/') return;            /* e.g. /adminx */
    if (memmem(in, len, "//", 2) || memmem(in, len, "..", 2)) return;
    for (size_t i = 0; i < len; i++) {
        char ch = in[i];
        if (!(isalnum((unsigned char)ch) || ch == '/' || ch == '_' ||
              ch == '-' || ch == '.'))
            return;
    }
    if (len >= 12 && memcmp(in, "/admin/login", 12) == 0) return;
    if (len >= 13 && memcmp(in, "/admin/logout", 13) == 0) return;
    memcpy(out, in, len);
    out[len] = '\0';
}

enum { ADMIN_AUTH_OK, ADMIN_AUTH_NONE, ADMIN_AUTH_BAD, ADMIN_AUTH_LOCKED };

/* Decide whether an /admin request may proceed: a live session cookie or
 * correct Basic Auth credentials. Wrong Basic Auth passwords count
 * toward the per-address lockout. *via_cookie is set when the session
 * cookie granted access; *retry_after is set for ADMIN_AUTH_LOCKED. */
static int admin_authorize(struct mg_connection *c, struct mg_http_message *hm,
                           int *via_cookie, int *retry_after)
{
    time_t now = time(NULL);
    char tok[WEB_SESSION_TOKEN_LEN + 1];

    *via_cookie = 0;
    *retry_after = 0;
    sessions_apply_reset();

    if (g_session_ttl_s > 0 && session_cookie(hm, tok) &&
        web_session_valid(&g_sessions, tok, now)) {
        *via_cookie = 1;
        return ADMIN_AUTH_OK;
    }

    int r = check_basic_auth(hm);
    if (r < 0) return ADMIN_AUTH_NONE;

    /* Credentials were sent: a locked-out address is refused even if
     * they are right, so guessing gains nothing during the lockout. */
    char key[48];
    client_key(c, key, sizeof(key));
    int wait = web_throttle_check(&g_login_throttle, key, now);
    if (wait > 0) {
        *retry_after = wait;
        return ADMIN_AUTH_LOCKED;
    }
    if (r == 1) {
        if (g_auth_password[0]) web_throttle_success(&g_login_throttle, key);
        return ADMIN_AUTH_OK;
    }

    int lock = web_throttle_fail(&g_login_throttle, key, now);
    if (lock > 0) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "admin login: too many wrong passwords from %s, locked for %ds",
                    key, lock);
        *retry_after = lock;
        return ADMIN_AUTH_LOCKED;
    }
    return ADMIN_AUTH_BAD;
}

static void send_auth_locked(struct mg_connection *c, int is_api, int retry_after)
{
    char hdrs[160];
    snprintf(hdrs, sizeof(hdrs), "Retry-After: %d\r\nContent-Type: %s\r\n",
             retry_after, is_api ? "application/json" : "text/plain");
    if (is_api)
        mg_http_reply(c, 429, hdrs,
                      "{\"error\":\"Too many failed logins\",\"retry_after\":%d}",
                      retry_after);
    else
        mg_http_reply(c, 429, hdrs,
                      "Too many failed logins. Try again in %d seconds.\n",
                      retry_after);
}

static void redirect_to(struct mg_connection *c, const char *location,
                        const char *set_cookie)
{
    char hdrs[512];
    snprintf(hdrs, sizeof(hdrs),
             "Location: %s\r\n"
             "Cache-Control: no-store\r\n"
             "%s%s%s"
             "Content-Type: text/plain\r\n",
             location,
             set_cookie ? "Set-Cookie: " : "",
             set_cookie ? set_cookie : "",
             set_cookie ? "\r\n" : "");
    mg_http_reply(c, 303, hdrs, "See %s\n", location);
}

/* GET /admin/login — the login form (static_dir/admin/login.html). */
static void handle_admin_login_page(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    char tok[WEB_SESSION_TOKEN_LEN + 1];
    sessions_apply_reset();
    if (session_cookie(hm, tok) &&
        web_session_valid(&g_sessions, tok, time(NULL))) {
        redirect_to(c, "/admin/", NULL);   /* already signed in */
        return;
    }
    if (!g_static_dir[0]) {
        mg_http_reply(c, 404, "", "Not found\n");
        return;
    }
    char path[512];
    snprintf(path, sizeof(path), "%s/admin/login.html", g_static_dir);
    struct mg_http_serve_opts opts = {
        .extra_headers = "Cache-Control: no-store\r\n",
    };
    mg_http_serve_file(c, hm, path, &opts);
}

/* POST /admin/login — check the form's user/password, set the cookie. */
static void handle_admin_login_post(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    time_t now = time(NULL);
    char key[48], next[128], loc[256];
    client_key(c, key, sizeof(key));

    char next_raw[128];
    int nlen = mg_http_get_var(&hm->body, "next", next_raw, sizeof(next_raw));
    sanitize_next(next_raw, nlen > 0 ? (size_t)nlen : 0, next, sizeof(next));

    sessions_apply_reset();

    int wait = web_throttle_check(&g_login_throttle, key, now);
    if (wait > 0) {
        snprintf(loc, sizeof(loc), "/admin/login?locked=%d&next=%s", wait, next);
        redirect_to(c, loc, NULL);
        return;
    }

    char user[64], pass[128];
    if (mg_http_get_var(&hm->body, "user", user, sizeof(user)) < 0) user[0] = '\0';
    if (mg_http_get_var(&hm->body, "password", pass, sizeof(pass)) < 0) pass[0] = '\0';

    int ok = g_auth_password[0] != '\0' && creds_match(user, pass);
    memset(pass, 0, sizeof(pass));

    if (!ok) {
        int lock = web_throttle_fail(&g_login_throttle, key, now);
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "admin login failed from %s%s", key,
                    lock > 0 ? " (locked out)" : "");
        if (lock > 0)
            snprintf(loc, sizeof(loc), "/admin/login?locked=%d&next=%s", lock, next);
        else
            snprintf(loc, sizeof(loc), "/admin/login?error=1&next=%s", next);
        redirect_to(c, loc, NULL);
        return;
    }

    uint8_t rnd[WEB_SESSION_RAND_BYTES];
    char tok[WEB_SESSION_TOKEN_LEN + 1];
    if (!mg_random(rnd, sizeof(rnd)) ||
        web_session_create(&g_sessions, now, g_session_ttl_s, rnd, tok) != 0) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                    "admin login: could not create a session (no randomness)");
        mg_http_reply(c, 500, "Content-Type: text/plain\r\n",
                      "Could not create a session\n");
        return;
    }
    memset(rnd, 0, sizeof(rnd));
    web_throttle_success(&g_login_throttle, key);

    char cookie[256];
    snprintf(cookie, sizeof(cookie),
             WEB_SESSION_COOKIE "=%s; Path=/admin; Max-Age=%d; HttpOnly; "
             "SameSite=Strict%s",
             tok, g_session_ttl_s, g_tls_active ? "; Secure" : "");
    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "admin login from %s (session lasts %ds, %d active)",
                key, g_session_ttl_s, web_session_count(&g_sessions, now));
    redirect_to(c, next, cookie);
}

/* GET or POST /admin/logout — end this browser's session. */
static void handle_admin_logout(struct mg_connection *c,
                                struct mg_http_message *hm)
{
    char tok[WEB_SESSION_TOKEN_LEN + 1];
    sessions_apply_reset();
    if (session_cookie(hm, tok))
        web_session_revoke(&g_sessions, tok);
    char cookie[160];
    snprintf(cookie, sizeof(cookie),
             WEB_SESSION_COOKIE "=; Path=/admin; Max-Age=0; HttpOnly; "
             "SameSite=Strict%s", g_tls_active ? "; Secure" : "");
    redirect_to(c, "/admin/login?logged_out=1", cookie);
}

/* ── API dispatch ── */

/* Public API paths (no auth required for GET) */
static const char *g_public_apis[] = {
    "/api/status", "/api/weather", "/api/nws", NULL
};

/* Special routes where the URL name doesn't map 1:1 to a CLI command */
typedef struct {
    const char *path;
    const char *cmd;
    const char *arg;
} api_special_route_t;

static const api_special_route_t g_special_routes[] = {
    { "/api/tts",     "tts",    "status" },
    { "/api/modules", "module", "list" },
    { NULL, NULL, NULL }
};

/* Core command iteration (provided by kerchunk_socket.c) */
extern void kerchunk_socket_iter_core_commands(
    void (*cb)(const kerchunk_cli_cmd_t *cmd, void *ud),
    void *ud);

/* ── /api/commands — list all available API commands ── */

#define CMD_LIST_MAX 16384

typedef struct {
    char *buf;
    int   off;
    int   max;
    int   first;
} cmd_list_ctx_t;

static void cmd_list_cb(const kerchunk_cli_cmd_t *cmd, void *ud)
{
    cmd_list_ctx_t *ctx = (cmd_list_ctx_t *)ud;
    if (ctx->off >= ctx->max - 512) return;
    if (!ctx->first) ctx->buf[ctx->off++] = ',';
    ctx->first = 0;

    char e_name[64], e_usage[128], e_desc[256];
    json_escape_str(cmd->name, e_name, sizeof(e_name));
    json_escape_str(cmd->usage ? cmd->usage : cmd->name, e_usage, sizeof(e_usage));
    json_escape_str(cmd->description ? cmd->description : "", e_desc, sizeof(e_desc));

    ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
        "{\"name\":\"%s\",\"usage\":\"%s\",\"description\":\"%s\"",
        e_name, e_usage, e_desc);

    if (cmd->category) {
        char e_cat[64];
        json_escape_str(cmd->category, e_cat, sizeof(e_cat));
        ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
            ",\"category\":\"%s\"", e_cat);
    }
    if (cmd->ui_label) {
        char e_label[64];
        json_escape_str(cmd->ui_label, e_label, sizeof(e_label));
        ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
            ",\"ui_label\":\"%s\"", e_label);
    }
    if (cmd->ui_type)
        ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
            ",\"ui_type\":%d", cmd->ui_type);
    if (cmd->ui_command) {
        char e_uicmd[128];
        json_escape_str(cmd->ui_command, e_uicmd, sizeof(e_uicmd));
        ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
            ",\"ui_command\":\"%s\"", e_uicmd);
    }

    /* Serialize fields array for FORM types */
    if (cmd->ui_fields && cmd->num_ui_fields > 0) {
        ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off, ",\"fields\":[");
        for (int i = 0; i < cmd->num_ui_fields; i++) {
            const kerchunk_ui_field_t *f = &cmd->ui_fields[i];
            if (i > 0) ctx->buf[ctx->off++] = ',';
            char e_fn[64], e_fl[64], e_ft[32];
            json_escape_str(f->name, e_fn, sizeof(e_fn));
            json_escape_str(f->label, e_fl, sizeof(e_fl));
            json_escape_str(f->type, e_ft, sizeof(e_ft));
            ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
                "{\"name\":\"%s\",\"label\":\"%s\",\"type\":\"%s\"",
                e_fn, e_fl, e_ft);
            if (f->options) {
                char e_fo[128];
                json_escape_str(f->options, e_fo, sizeof(e_fo));
                ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
                    ",\"options\":\"%s\"", e_fo);
            }
            if (f->placeholder) {
                char e_fp[128];
                json_escape_str(f->placeholder, e_fp, sizeof(e_fp));
                ctx->off += snprintf(ctx->buf + ctx->off, ctx->max - ctx->off,
                    ",\"placeholder\":\"%s\"", e_fp);
            }
            ctx->buf[ctx->off++] = '}';
        }
        ctx->buf[ctx->off++] = ']';
    }

    ctx->buf[ctx->off++] = '}';
}

static void handle_api_commands(struct mg_connection *c)
{
    char buf[CMD_LIST_MAX];
    int off = snprintf(buf, sizeof(buf), "{\"commands\":[");
    cmd_list_ctx_t ctx = { buf, off, (int)sizeof(buf), 1 };

    kerchunk_socket_iter_core_commands(cmd_list_cb, &ctx);
    kerchunk_module_iter_cli_commands(cmd_list_cb, &ctx);

    ctx.off += snprintf(buf + ctx.off, sizeof(buf) - ctx.off, "]}");
    (void)ctx.off;
    mg_http_reply(c, 200, API_HEADERS, "%s", buf);
}

/* ── Dynamic API GET dispatch ── */

static void handle_api_get(struct mg_connection *c, struct mg_http_message *hm)
{
    /* Check special routes first (where URL doesn't map 1:1 to command) */
    for (int i = 0; g_special_routes[i].path; i++) {
        if (!mg_match(hm->uri, mg_str(g_special_routes[i].path), NULL)) continue;

        kerchunk_resp_t resp;
        resp_init(&resp);

        const char *argv[3] = { g_special_routes[i].cmd,
                                 g_special_routes[i].arg, NULL };
        int argc = g_special_routes[i].arg ? 2 : 1;

        kerchunk_dispatch_command(argc, argv, &resp);
        resp_finish(&resp);

        mg_http_reply(c, 200, API_HEADERS, "%s", resp.json);
        return;
    }

    /* /api/commands — list all available commands */
    if (mg_match(hm->uri, mg_str("/api/commands"), NULL)) {
        handle_api_commands(c);
        return;
    }

    /* Dynamic dispatch: extract command name from /api/{name} */
    if (hm->uri.len > 5 && memcmp(hm->uri.buf, "/api/", 5) == 0) {
        char cmd_name[64];
        size_t name_len = hm->uri.len - 5;
        if (name_len >= sizeof(cmd_name)) name_len = sizeof(cmd_name) - 1;
        memcpy(cmd_name, hm->uri.buf + 5, name_len);
        cmd_name[name_len] = '\0';

        /* Reject names with slashes (sub-paths like /api/config/reload) */
        if (!strchr(cmd_name, '/')) {
            kerchunk_resp_t resp;
            resp_init(&resp);

            const char *argv[2] = { cmd_name, NULL };
            int rc = kerchunk_dispatch_command(1, argv, &resp);
            resp_finish(&resp);

            if (rc == 0) {
                mg_http_reply(c, 200, API_HEADERS, "%s", resp.json);
                return;
            }
        }
    }

    mg_http_reply(c, 404, API_HEADERS, "{\"error\":\"Unknown API endpoint\"}");
}

static void handle_api_post_cmd(struct mg_connection *c,
                                 struct mg_http_message *hm)
{
    /* Parse {"cmd":"..."} from body */
    const char *p = mg_json_get_str(hm->body, "$.cmd");
    if (!p) {
        /* Fallback: manual parse */
        const char *s = hm->body.buf;
        const char *f = strstr(s, "\"cmd\":");
        if (!f) {
            mg_http_reply(c, 400, API_HEADERS,
                          "{\"error\":\"Missing cmd field\"}");
            return;
        }
        f += 6;
        while (*f == ' ' || *f == '"') f++;
        char cmd[2048];
        int ci = 0;
        while (*f && *f != '"' && ci < 2047) cmd[ci++] = *f++;
        cmd[ci] = '\0';

        char cmd_copy[2048];
        snprintf(cmd_copy, sizeof(cmd_copy), "%s", cmd);
        const char *argv[32];
        int argc = 0;
        char *cp = cmd_copy;
        while (*cp && argc < 32) {
            while (*cp == ' ') cp++;
            if (!*cp) break;
            if (*cp == '"') {
                cp++;
                argv[argc++] = cp;
                while (*cp && *cp != '"') cp++;
            } else {
                argv[argc++] = cp;
                while (*cp && *cp != ' ') cp++;
            }
            if (*cp) *cp++ = '\0';
        }
        if (argc > 0) {
            kerchunk_resp_t resp;
            resp_init(&resp);
            kerchunk_dispatch_command(argc, argv, &resp);
            resp_finish(&resp);
            mg_http_reply(c, 200, API_HEADERS, "%s", resp.json);
        } else {
            mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
        }
        return;
    }

    char cmd_copy[2048];
    snprintf(cmd_copy, sizeof(cmd_copy), "%s", p);
    free((void *)p);
    const char *argv[32];
    int argc = 0;
    char *cp = cmd_copy;
    while (*cp && argc < 32) {
        while (*cp == ' ') cp++;
        if (!*cp) break;
        if (*cp == '"') {
            cp++;
            argv[argc++] = cp;
            while (*cp && *cp != '"') cp++;
        } else {
            argv[argc++] = cp;
            while (*cp && *cp != ' ') cp++;
        }
        if (*cp) *cp++ = '\0';
    }
    if (argc > 0) {
        /* Dispatch synchronously and return the command's own JSON
         * response so the dashboard can surface ASR Status, version,
         * etc. The dispatcher is in-process and bounded; no async
         * work is initiated here that the OK-first reply was guarding. */
        kerchunk_resp_t resp;
        resp_init(&resp);
        kerchunk_dispatch_command(argc, argv, &resp);
        resp_finish(&resp);
        mg_http_reply(c, 200, API_HEADERS, "%s", resp.json);
    } else {
        mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
    }
}

/* ── Users API ── */

static void handle_api_users(struct mg_connection *c)
{
    char buf[RESP_MAX] = "{\"users\":[";
    int off = (int)strlen(buf);
    int count = kerchunk_user_count();
    for (int i = 0; i < count && off < RESP_MAX - 200; i++) {
        const kerchunk_user_t *u = kerchunk_user_get(i);
        if (!u) continue;
        if (i > 0) buf[off++] = ',';
        char e_username[128], e_name[128], e_email[256];
        char e_callsign[32], e_dtmf[16], e_ani[32];
        json_escape_str(u->username, e_username, sizeof(e_username));
        json_escape_str(u->name, e_name, sizeof(e_name));
        json_escape_str(u->email, e_email, sizeof(e_email));
        json_escape_str(u->callsign, e_callsign, sizeof(e_callsign));
        json_escape_str(u->dtmf_login, e_dtmf, sizeof(e_dtmf));
        json_escape_str(u->ani, e_ani, sizeof(e_ani));
        off += snprintf(buf + off, RESP_MAX - off,
            "{\"id\":%d,\"username\":\"%s\",\"name\":\"%s\","
            "\"email\":\"%s\",\"callsign\":\"%s\","
            "\"dtmf_login\":\"%s\",\"ani\":\"%s\",\"access\":%d,"
            "\"voicemail\":%d,\"group\":%d,"
            "\"totp_configured\":%s}",
            u->id, e_username, e_name,
            e_email, e_callsign,
            e_dtmf, e_ani, u->access,
            u->voicemail, u->group,
            u->totp_secret[0] ? "true" : "false");
    }
    off += snprintf(buf + off, RESP_MAX - off, "]}");
    (void)off;
    mg_http_reply(c, 200, API_HEADERS, "%s", buf);
}

/* ── Groups API ── */

static void handle_api_groups(struct mg_connection *c)
{
    char buf[RESP_MAX] = "{\"groups\":[";
    int off = (int)strlen(buf);
    int count = kerchunk_group_count();
    for (int i = 0; i < count && off < RESP_MAX - 200; i++) {
        const kerchunk_group_t *g = kerchunk_group_get(i);
        if (!g) continue;
        if (i > 0) buf[off++] = ',';
        off += snprintf(buf + off, RESP_MAX - off,
            "{\"id\":%d,\"name\":\"%s\"}",
            g->id, g->name);
    }
    off += snprintf(buf + off, RESP_MAX - off, "]}");
    (void)off;
    mg_http_reply(c, 200, API_HEADERS, "%s", buf);
}

/* ── URI id helper ── */

static int uri_id(struct mg_http_message *hm, const char *prefix)
{
    if (hm->uri.len <= strlen(prefix)) return -1;
    return atoi(hm->uri.buf + strlen(prefix));
}

/* ── User CRUD ── */

static void handle_api_user_create(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    char *name = mg_json_get_str(hm->body, "$.name");
    if (!name) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Missing name\"}");
        return;
    }

    kerchunk_core_lock_config();

    /* Find next available user ID (scan up to 9999) */
    int new_id = -1;
    for (int id = 1; id <= 9999; id++) {
        if (!kerchunk_user_lookup_by_id(id)) { new_id = id; break; }
    }
    if (new_id < 0) {
        kerchunk_core_unlock_config();
        free(name);
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Max users reached\"}");
        return;
    }

    char section[32], vbuf[256];
    snprintf(section, sizeof(section), "user.%d", new_id);
    kerchunk_config_set(cfg, section, "name", name);
    free(name);

    char *s;
    long lv;

    s = mg_json_get_str(hm->body, "$.username");
    if (s) { kerchunk_config_set(cfg, section, "username", s); free(s); }

    s = mg_json_get_str(hm->body, "$.email");
    if (s) { kerchunk_config_set(cfg, section, "email", s); free(s); }

    s = mg_json_get_str(hm->body, "$.callsign");
    if (s) {
        for (char *p = s; *p; p++) *p = toupper((unsigned char)*p);
        kerchunk_config_set(cfg, section, "callsign", s);
        free(s);
    }

    s = mg_json_get_str(hm->body, "$.dtmf_login");
    kerchunk_config_set(cfg, section, "dtmf_login", s ? s : "");
    free(s);

    s = mg_json_get_str(hm->body, "$.ani");
    kerchunk_config_set(cfg, section, "ani", s ? s : "");
    free(s);

    lv = mg_json_get_long(hm->body, "$.access", 1);
    snprintf(vbuf, sizeof(vbuf), "%ld", lv);
    kerchunk_config_set(cfg, section, "access", vbuf);

    lv = mg_json_get_long(hm->body, "$.voicemail", 0);
    snprintf(vbuf, sizeof(vbuf), "%ld", lv);
    kerchunk_config_set(cfg, section, "voicemail", vbuf);

    lv = mg_json_get_long(hm->body, "$.group", 0);
    snprintf(vbuf, sizeof(vbuf), "%ld", lv);
    kerchunk_config_set(cfg, section, "group", vbuf);

    s = mg_json_get_str(hm->body, "$.totp_secret");
    kerchunk_config_set(cfg, section, "totp_secret", s ? s : "");
    free(s);

    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true,\"id\":%d}", new_id);
}

static void handle_api_user_update(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    int id = uri_id(hm, "/api/users/");
    if (id < 1 || id > 9999) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Invalid user ID\"}");
        return;
    }

    kerchunk_core_lock_config();

    char section[32], vbuf[256];
    snprintf(section, sizeof(section), "user.%d", id);

    char *s;
    long lv;

    s = mg_json_get_str(hm->body, "$.name");
    if (s) { kerchunk_config_set(cfg, section, "name", s); free(s); }

    s = mg_json_get_str(hm->body, "$.username");
    if (s) { kerchunk_config_set(cfg, section, "username", s); free(s); }

    s = mg_json_get_str(hm->body, "$.email");
    if (s) { kerchunk_config_set(cfg, section, "email", s); free(s); }

    s = mg_json_get_str(hm->body, "$.callsign");
    if (s) {
        for (char *p = s; *p; p++) *p = toupper((unsigned char)*p);
        kerchunk_config_set(cfg, section, "callsign", s);
        free(s);
    }

    s = mg_json_get_str(hm->body, "$.dtmf_login");
    if (s) { kerchunk_config_set(cfg, section, "dtmf_login", s); free(s); }

    s = mg_json_get_str(hm->body, "$.ani");
    if (s) { kerchunk_config_set(cfg, section, "ani", s); free(s); }

    lv = mg_json_get_long(hm->body, "$.access", -1);
    if (lv >= 0) { snprintf(vbuf, sizeof(vbuf), "%ld", lv);
                    kerchunk_config_set(cfg, section, "access", vbuf); }

    lv = mg_json_get_long(hm->body, "$.voicemail", -1);
    if (lv >= 0) { snprintf(vbuf, sizeof(vbuf), "%ld", lv);
                    kerchunk_config_set(cfg, section, "voicemail", vbuf); }

    lv = mg_json_get_long(hm->body, "$.group", -1);
    if (lv >= 0) { snprintf(vbuf, sizeof(vbuf), "%ld", lv);
                    kerchunk_config_set(cfg, section, "group", vbuf); }

    s = mg_json_get_str(hm->body, "$.totp_secret");
    if (s) { kerchunk_config_set(cfg, section, "totp_secret", s); free(s); }

    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
}

static void handle_api_user_delete(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    int id = uri_id(hm, "/api/users/");
    if (id < 1 || id > 9999) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Invalid user ID\"}");
        return;
    }

    kerchunk_core_lock_config();

    char section[32];
    snprintf(section, sizeof(section), "user.%d", id);
    kerchunk_config_remove_section(cfg, section);
    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
}

/* ── Group CRUD ── */

static void handle_api_group_create(struct mg_connection *c,
                                     struct mg_http_message *hm)
{
    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    char *name = mg_json_get_str(hm->body, "$.name");
    if (!name) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Missing name\"}");
        return;
    }

    kerchunk_core_lock_config();

    /* Find next available group ID */
    int new_id = -1;
    for (int id = 1; id <= KERCHUNK_MAX_GROUPS; id++) {
        if (!kerchunk_group_lookup_by_id(id)) { new_id = id; break; }
    }
    if (new_id < 0) {
        kerchunk_core_unlock_config();
        free(name);
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Max groups reached\"}");
        return;
    }

    char section[32];
    snprintf(section, sizeof(section), "group.%d", new_id);
    kerchunk_config_set(cfg, section, "name", name);
    free(name);

    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true,\"id\":%d}", new_id);
}

static void handle_api_group_update(struct mg_connection *c,
                                     struct mg_http_message *hm)
{
    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    int id = uri_id(hm, "/api/groups/");
    if (id < 1 || id > KERCHUNK_MAX_GROUPS) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Invalid group ID\"}");
        return;
    }

    kerchunk_core_lock_config();

    char section[32];
    snprintf(section, sizeof(section), "group.%d", id);

    char *s;
    s = mg_json_get_str(hm->body, "$.name");
    if (s) { kerchunk_config_set(cfg, section, "name", s); free(s); }

    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
}

static void handle_api_group_delete(struct mg_connection *c,
                                     struct mg_http_message *hm)
{
    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    int id = uri_id(hm, "/api/groups/");
    if (id < 1 || id > KERCHUNK_MAX_GROUPS) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"Invalid group ID\"}");
        return;
    }

    kerchunk_core_lock_config();

    char section[32];
    snprintf(section, sizeof(section), "group.%d", id);
    kerchunk_config_remove_section(cfg, section);
    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
}

/* ── Config API ── */

static void handle_api_config_get(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    (void)hm;
    if (g_auth_password[0] == '\0') {
        mg_http_reply(c, 403, API_HEADERS,
                      "{\"error\":\"auth_password not configured\"}");
        return;
    }

    kerchunk_config_t *cfg = kerchunk_core_get_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    kerchunk_core_lock_config();

    char buf[16384] = "{\"sections\":{";
    int off = (int)strlen(buf);
    int sec_iter = 0;
    const char *section;
    int first_sec = 1;

    while ((section = kerchunk_config_next_section(cfg, &sec_iter)) != NULL) {
        if (strncmp(section, "user.", 5) == 0 ||
            strncmp(section, "group.", 6) == 0)
            continue;

        if (!first_sec && off < (int)sizeof(buf) - 2)
            buf[off++] = ',';
        first_sec = 0;

        char e_sec[128];
        json_escape_str(section, e_sec, sizeof(e_sec));
        off += snprintf(buf + off, sizeof(buf) - off, "\"%s\":{", e_sec);

        int key_iter = 0;
        const char *key, *val;
        int first_key = 1;
        while ((key = kerchunk_config_next_key(cfg, section, &key_iter,
                                                &val)) != NULL) {
            if (!first_key && off < (int)sizeof(buf) - 2)
                buf[off++] = ',';
            first_key = 0;

            const char *show = is_sensitive(key) ? "********" : val;
            char e_key[128], e_val[512];
            json_escape_str(key, e_key, sizeof(e_key));
            json_escape_str(show, e_val, sizeof(e_val));
            off += snprintf(buf + off, sizeof(buf) - off,
                            "\"%s\":\"%s\"", e_key, e_val);

            if (off >= (int)sizeof(buf) - 64) break;
        }

        off += snprintf(buf + off, sizeof(buf) - off, "}");
        if (off >= (int)sizeof(buf) - 64) break;
    }

    off += snprintf(buf + off, sizeof(buf) - off, "}}");
    (void)off;
    kerchunk_core_unlock_config();
    mg_http_reply(c, 200, API_HEADERS, "%s", buf);
}

static void handle_api_config_put(struct mg_connection *c,
                                    struct mg_http_message *hm)
{
    if (g_auth_password[0] == '\0') {
        mg_http_reply(c, 403, API_HEADERS,
                      "{\"error\":\"auth_password not configured\"}");
        return;
    }

    kerchunk_config_t *cfg = kerchunk_core_get_config();
    if (!cfg) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    char *section = mg_json_get_str(hm->body, "$.section");
    if (!section) {
        mg_http_reply(c, 400, API_HEADERS,
                      "{\"error\":\"Missing section\"}");
        return;
    }

    if (strncmp(section, "user.", 5) == 0 ||
        strncmp(section, "group.", 6) == 0) {
        free(section);
        mg_http_reply(c, 403, API_HEADERS,
                      "{\"error\":\"Use users/groups API\"}");
        return;
    }

    /* Iterate "values" object via mongoose's JSON parser (handles
     * escapes, nested quotes, whitespace correctly). */
    struct mg_str values = mg_json_get_tok(hm->body, "$.values");
    if (values.buf == NULL || values.len == 0) {
        free(section);
        mg_http_reply(c, 400, API_HEADERS,
                      "{\"error\":\"Missing values\"}");
        return;
    }

    kerchunk_core_lock_config();
    size_t ofs = 0;
    struct mg_str ktok, vtok;
    while ((ofs = mg_json_next(values, ofs, &ktok, &vtok)) > 0) {
        /* Strings only (skip non-string values silently). Tokens include
         * the surrounding quotes; mg_json_unescape wants the inner span. */
        if (ktok.len < 2 || ktok.buf[0]              != '"') continue;
        if (vtok.len < 2 || vtok.buf[0]              != '"') continue;

        char key[64], val[256];
        if (!mg_json_unescape(mg_str_n(ktok.buf + 1, ktok.len - 2),
                              key, sizeof(key))) continue;
        if (!mg_json_unescape(mg_str_n(vtok.buf + 1, vtok.len - 2),
                              val, sizeof(val))) continue;

        if (is_sensitive(key) && strcmp(val, "********") == 0) continue;
        kerchunk_config_set(cfg, section, key, val);
    }

    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);
    free(section);

    mg_http_reply(c, 200, API_HEADERS, "{\"ok\":true}");
}

/* ── Registration handler ── */

/* Cryptographically secure random integer from /dev/urandom */
static int secure_random_int(int min, int max)
{
    unsigned int r;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, &r, sizeof(r)) != (ssize_t)sizeof(r)) {
        if (fd >= 0) close(fd);
        return min;
    }
    close(fd);
    return min + (int)(r % (unsigned)(max - min + 1));
}

/* Simple rate limit: track last registration time, enforce minimum gap */
static time_t g_last_register_time;
#define REGISTER_RATE_LIMIT_S 10  /* one registration per 10 seconds */

/* Per-IP registration rate limit */
#define REG_RATE_LIMIT_SIZE 16
#define REG_RATE_LIMIT_WINDOW 3600  /* 1 hour */
#define REG_RATE_LIMIT_MAX 5       /* max registrations per IP per hour */

static struct {
    uint8_t ip[16];
    int     is_ip6;
    int     count;
    time_t  first_attempt;
} g_reg_rate[REG_RATE_LIMIT_SIZE];
static int g_reg_rate_idx = 0;

/* ── Bulletin ── */

/* Append src to dst as a JSON string body (no surrounding quotes) — escapes
 * the minimum required by RFC 8259. Caller must reserve 1 byte for NUL. */
static void json_escape_append(char *dst, size_t max, const char *src, size_t n)
{
    size_t len = strlen(dst);
    for (size_t i = 0; i < n && len + 8 < max; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            dst[len++] = '\\'; dst[len++] = (char)ch;
        } else if (ch == '\n') {
            dst[len++] = '\\'; dst[len++] = 'n';
        } else if (ch == '\r') {
            dst[len++] = '\\'; dst[len++] = 'r';
        } else if (ch == '\t') {
            dst[len++] = '\\'; dst[len++] = 't';
        } else if (ch < 0x20) {
            len += snprintf(dst + len, max - len, "\\u%04x", ch);
        } else {
            dst[len++] = (char)ch;
        }
    }
    dst[len] = '\0';
}

/* Render the current bulletin as a self-contained JSON payload:
 *   {"text":"<escaped>","updated_at":<mtime>,"empty":<bool>}
 *
 * Returns a malloc'd string the caller must free. NULL on OOM. Used by
 * both the GET handler and the SSE publish path so the wire shape is
 * identical. */
static char *build_bulletin_json(void)
{
    FILE *fp = fopen(g_bulletin_path, "r");
    if (!fp) {
        char *empty = strdup("{\"text\":\"\",\"updated_at\":0,\"empty\":true}");
        return empty;
    }

    size_t cap = (size_t)g_bulletin_max_size;
    char *buf = malloc(cap + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t n = fread(buf, 1, cap, fp);
    fclose(fp);
    buf[n] = '\0';

    struct stat st;
    long mtime = 0;
    if (stat(g_bulletin_path, &st) == 0) mtime = (long)st.st_mtime;

    /* Worst-case: every character escapes to six bytes (\uXXXX). */
    size_t jsz = n * 6 + 128;
    char *json = malloc(jsz);
    if (!json) { free(buf); return NULL; }
    snprintf(json, jsz, "{\"text\":\"");
    json_escape_append(json, jsz, buf, n);
    size_t l = strlen(json);
    snprintf(json + l, jsz - l, "\",\"updated_at\":%ld,\"empty\":%s}",
             mtime, n == 0 ? "true" : "false");
    free(buf);
    return json;
}

/* Forward declaration — publish_status_snapshot() is defined near
 * sse_publish_impl below but is called from the WebSocket
 * connect/disconnect paths above it. */
static void publish_status_snapshot(void);

/* Build the current bulletin payload and push it as a bulletin_updated
 * SSE event. Safe to call before g_core->sse_publish is wired (no-op). */
static void publish_bulletin_snapshot(void)
{
    if (!g_core || !g_core->sse_publish) return;
    char *json = build_bulletin_json();
    if (!json) return;
    g_core->sse_publish("bulletin_updated", json, /*admin_only=*/0);
    free(json);
}

static void handle_api_bulletin_get(struct mg_connection *c)
{
    char *json = build_bulletin_json();
    if (!json) { mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"oom\"}"); return; }
    mg_http_reply(c, 200, API_HEADERS, "%s", json);
    free(json);
}

static void handle_api_bulletin_put(struct mg_connection *c,
                                     struct mg_http_message *hm)
{
    size_t n = hm->body.len;
    if (n > (size_t)g_bulletin_max_size) {
        mg_http_reply(c, 413, API_HEADERS,
                      "{\"error\":\"bulletin too large\"}");
        return;
    }

    /* Atomic write via tmpfile + rename so a concurrent GET never sees a
     * half-written file. PID-suffix the tmp name so concurrent PUTs don't
     * fight over a shared tempfile, and a crash mid-write doesn't leave a
     * permanent .tmp under a predictable name. */
    char tmp_path[320];
    snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp",
             g_bulletin_path, (int)getpid());
    FILE *fp = fopen(tmp_path, "w");
    if (!fp) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                    "bulletin: cannot open %s: %s", tmp_path, strerror(errno));
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"cannot open bulletin file\"}");
        return;
    }
    if (n > 0 && fwrite(hm->body.buf, 1, n, fp) != n) {
        fclose(fp);
        unlink(tmp_path);
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"write failed\"}");
        return;
    }
    fclose(fp);
    if (rename(tmp_path, g_bulletin_path) != 0) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                    "bulletin: rename failed: %s", strerror(errno));
        unlink(tmp_path);
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"rename failed\"}");
        return;
    }

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "bulletin updated (%zu bytes)", n);
    /* Push the new content to every live SSE client and refresh the
     * snapshot cache so future connectors see the latest edit. */
    publish_bulletin_snapshot();
    mg_http_reply(c, 200, API_HEADERS,
                  "{\"ok\":true,\"bytes\":%zu}", n);
}

/* ── Coverage map PNG publish/serve ──
 *
 * GET  /coverage.png          — public, serves the configured file
 * PUT  /admin/api/coverage-png — admin, writes body (raw PNG bytes)
 *
 * The coverage planner (web/admin/coverage.html) composes a PNG blob
 * client-side and POSTs it here. The public page's existing
 * <img src="coverage.png"> on /api/index then picks up the update on
 * the next reload. */

static void handle_api_coverage_png_get(struct mg_connection *c,
                                         struct mg_http_message *hm)
{
    struct mg_http_serve_opts opts = {
        .mime_types    = "png=image/png",
        /* Let the browser revalidate with If-Modified-Since on each
         * load so a newly-published image is visible immediately.
         * 304s keep it cheap when nothing changed. */
        .extra_headers = "Cache-Control: no-cache\r\n",
    };
    mg_http_serve_file(c, hm, g_coverage_png_path, &opts);
}

static void handle_api_coverage_png_put(struct mg_connection *c,
                                         struct mg_http_message *hm)
{
    size_t n = hm->body.len;
    if (n == 0) {
        mg_http_reply(c, 400, API_HEADERS,
                      "{\"error\":\"empty body\"}");
        return;
    }
    if (n > (size_t)g_coverage_png_max_size) {
        mg_http_reply(c, 413, API_HEADERS,
                      "{\"error\":\"coverage PNG too large\"}");
        return;
    }
    /* Full 8-byte PNG signature check. Rejecting non-PNG bodies keeps a
     * malformed upload (or a typo'd curl) from landing on a path the
     * public site happily serves. We don't parse the rest of the file —
     * the browser will catch any structural corruption and just fail
     * to render, which is an acceptable failure mode. */
    static const unsigned char png_sig[8] = {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
    };
    if (n < sizeof(png_sig) ||
        memcmp(hm->body.buf, png_sig, sizeof(png_sig)) != 0) {
        mg_http_reply(c, 400, API_HEADERS,
                      "{\"error\":\"body is not a PNG\"}");
        return;
    }

    /* PID-suffixed tmp path so concurrent PUTs don't fight over one
     * shared tempfile and produce an interleaved-write corrupt final.
     * Each PUT runs on the same mongoose thread today, but the suffix
     * is cheap insurance against any future threading changes and also
     * keeps a crash-during-write from leaving a permanent .tmp lying
     * around under the same predictable name. */
    char tmp_path[320];
    snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp",
             g_coverage_png_path, (int)getpid());
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                    "coverage.png: cannot open %s: %s",
                    tmp_path, strerror(errno));
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"cannot open coverage file\"}");
        return;
    }
    if (fwrite(hm->body.buf, 1, n, fp) != n) {
        fclose(fp);
        unlink(tmp_path);
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"write failed\"}");
        return;
    }
    fclose(fp);
    if (rename(tmp_path, g_coverage_png_path) != 0) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                    "coverage.png: rename failed: %s", strerror(errno));
        unlink(tmp_path);
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"rename failed\"}");
        return;
    }

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "coverage.png published (%zu bytes)", n);
    mg_http_reply(c, 200, API_HEADERS,
                  "{\"ok\":true,\"bytes\":%zu}", n);
}

static void handle_api_register(struct mg_connection *c,
                                 struct mg_http_message *hm)
{
    if (!g_registration_enabled) {
        mg_http_reply(c, 403, API_HEADERS,
                      "{\"error\":\"Registration disabled\"}");
        return;
    }

    time_t now = time(NULL);
    if (now - g_last_register_time < REGISTER_RATE_LIMIT_S) {
        mg_http_reply(c, 429, API_HEADERS,
                      "{\"error\":\"Too many requests, try again later\"}");
        return;
    }

    /* Per-IP rate limit */
    {
        int found = -1;
        for (int i = 0; i < REG_RATE_LIMIT_SIZE; i++) {
            if (g_reg_rate[i].is_ip6 == c->rem.is_ip6 &&
                memcmp(g_reg_rate[i].ip, c->rem.addr.ip, c->rem.is_ip6 ? 16 : 4) == 0) {
                found = i;
                break;
            }
        }
        if (found >= 0) {
            if (now - g_reg_rate[found].first_attempt < REG_RATE_LIMIT_WINDOW) {
                if (g_reg_rate[found].count >= REG_RATE_LIMIT_MAX) {
                    mg_http_reply(c, 429, API_HEADERS,
                                  "{\"error\":\"too many registrations, try again later\"}");
                    return;
                }
                g_reg_rate[found].count++;
            } else {
                g_reg_rate[found].first_attempt = now;
                g_reg_rate[found].count = 1;
            }
        } else {
            int idx = g_reg_rate_idx++ % REG_RATE_LIMIT_SIZE;
            memcpy(g_reg_rate[idx].ip, c->rem.addr.ip, 16);
            g_reg_rate[idx].is_ip6 = c->rem.is_ip6;
            g_reg_rate[idx].first_attempt = now;
            g_reg_rate[idx].count = 1;
        }
    }

    char *username = mg_json_get_str(hm->body, "$.username");
    if (!username || username[0] == '\0') {
        free(username);
        mg_http_reply(c, 400, API_HEADERS,
                      "{\"error\":\"Missing username\"}");
        return;
    }

    /* Validate: lowercase, no spaces, truncate to 31 */
    for (int i = 0; username[i]; i++) {
        if (username[i] == ' ' || (unsigned char)username[i] != (unsigned char)tolower((unsigned char)username[i])) {
            free(username);
            mg_http_reply(c, 400, API_HEADERS,
                "{\"error\":\"Username must be lowercase with no spaces\"}");
            return;
        }
    }
    if (strlen(username) > 31) username[31] = '\0';

    /* Check duplicate */
    if (kerchunk_user_lookup_by_username(username)) {
        free(username);
        mg_http_reply(c, 409, API_HEADERS,
                      "{\"error\":\"Username already taken\"}");
        return;
    }

    char *name_str = mg_json_get_str(hm->body, "$.name");
    char *email_str = mg_json_get_str(hm->body, "$.email");
    char *callsign_str = mg_json_get_str(hm->body, "$.callsign");
    /* Force callsign uppercase */
    if (callsign_str) {
        for (char *p = callsign_str; *p; p++) *p = toupper((unsigned char)*p);
    }

    kerchunk_config_t *cfg = kerchunk_core_get_users_config();
    if (!cfg) {
        free(username); free(name_str); free(email_str); free(callsign_str);
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"No config\"}");
        return;
    }

    kerchunk_core_lock_config();

    /* Find next available user ID */
    int new_id = -1;
    for (int id = 1; id <= 9999; id++) {
        if (!kerchunk_user_lookup_by_id(id)) { new_id = id; break; }
    }
    if (new_id < 0) {
        kerchunk_core_unlock_config();
        free(username); free(name_str); free(email_str); free(callsign_str);
        mg_http_reply(c, 503, API_HEADERS,
                      "{\"error\":\"No user slots available\"}");
        return;
    }

    /* Generate random 4-digit DTMF login (1000-9999), collision check */
    char dtmf_login[8] = "";
    int attempts = 0;
    while (attempts < 100) {
        int code = secure_random_int(1000, 9999);
        snprintf(dtmf_login, sizeof(dtmf_login), "%d", code);
        /* Check collision */
        int collision = 0;
        int ucount = kerchunk_user_count();
        for (int i = 0; i < ucount; i++) {
            const kerchunk_user_t *u = kerchunk_user_get(i);
            if (u && strcmp(u->dtmf_login, dtmf_login) == 0) {
                collision = 1; break;
            }
        }
        if (!collision) break;
        attempts++;
    }
    if (attempts >= 100) {
        kerchunk_core_unlock_config();
        free(username); free(name_str); free(email_str); free(callsign_str);
        mg_http_reply(c, 503, API_HEADERS,
                      "{\"error\":\"Could not generate unique DTMF login\"}");
        return;
    }

    /* Generate random 5-digit ANI (10000-99999), collision check */
    char ani[16] = "";
    attempts = 0;
    while (attempts < 100) {
        int code = secure_random_int(10000, 99999);
        snprintf(ani, sizeof(ani), "%d", code);
        if (!kerchunk_user_lookup_by_ani(ani)) break;
        attempts++;
    }
    if (attempts >= 100) {
        kerchunk_core_unlock_config();
        free(username); free(name_str); free(email_str); free(callsign_str);
        mg_http_reply(c, 503, API_HEADERS,
                      "{\"error\":\"Could not generate unique ANI\"}");
        return;
    }

    /* Write config section */
    char section[32];
    snprintf(section, sizeof(section), "user.%d", new_id);
    kerchunk_config_set(cfg, section, "username", username);
    kerchunk_config_set(cfg, section, "name",
                        (name_str && name_str[0]) ? name_str : username);
    if (email_str && email_str[0])
        kerchunk_config_set(cfg, section, "email", email_str);
    if (callsign_str && callsign_str[0])
        kerchunk_config_set(cfg, section, "callsign", callsign_str);
    kerchunk_config_set(cfg, section, "dtmf_login", dtmf_login);
    kerchunk_config_set(cfg, section, "ani", ani);
    kerchunk_config_set(cfg, section, "access", "1");
    kerchunk_config_set(cfg, section, "voicemail", "0");
    kerchunk_config_set(cfg, section, "group", "0");

    kerchunk_config_save(cfg);
    kerchunk_core_unlock_config();
    kill(getpid(), SIGHUP);

    const char *display_name = (name_str && name_str[0]) ? name_str : username;

    g_last_register_time = time(NULL);
    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "registered user %d: %s [%s]", new_id, display_name, username);

    mg_http_reply(c, 200, API_HEADERS,
        "{\"ok\":true,\"id\":%d,\"username\":\"%s\",\"name\":\"%s\","
        "\"callsign\":\"%s\",\"dtmf_login\":\"%s\",\"ani\":\"%s\"}",
        new_id, username, display_name,
        (callsign_str && callsign_str[0]) ? callsign_str : "",
        dtmf_login, ani);

    free(username); free(name_str); free(email_str); free(callsign_str);
}

/* ── Sounds-tree listing for the Play File picker ──
 * Recursively walks <sounds_dir> and emits relative paths (with
 * the .wav extension stripped) so the admin dashboard can populate
 * a <select> instead of a freeform text input. Skips the cache/
 * subtree (TTS cache, transient and large) and dotfiles. Output
 * order matches readdir order; the frontend sorts alphabetically. */
static void walk_sounds(const char *base, const char *rel,
                         char *buf, size_t *len, size_t max, int *first)
{
    char path[768];
    snprintf(path, sizeof(path), "%s%s%s",
             base, rel[0] ? "/" : "", rel);
    DIR *d = opendir(path);
    if (!d) return;

    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        if (rel[0] == '\0' && strcmp(e->d_name, "cache") == 0) continue;

        char child_rel[512];
        snprintf(child_rel, sizeof(child_rel), "%s%s%s",
                 rel, rel[0] ? "/" : "", e->d_name);

        char child_full[1024];
        snprintf(child_full, sizeof(child_full), "%s/%s", base, child_rel);

        /* lstat (not stat) so symlinks are skipped, never followed —
         * matches the cmd_play resolver which rejects anything whose
         * realpath escapes sounds_dir. Listing things you can't play
         * would just confuse the picker. */
        struct stat st;
        if (lstat(child_full, &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;

        if (S_ISDIR(st.st_mode)) {
            walk_sounds(base, child_rel, buf, len, max, first);
        } else if (S_ISREG(st.st_mode)) {
            size_t nlen = strlen(child_rel);
            if (nlen < 4 || strcmp(child_rel + nlen - 4, ".wav") != 0) continue;
            /* Trim ".wav" — module call sites pass paths without it. */
            int trim_len = (int)(nlen - 4);
            int n = snprintf(buf + *len, max - *len,
                             "%s\"%.*s\"",
                             *first ? "" : ",",
                             trim_len, child_rel);
            if (n <= 0 || (size_t)(*len + n) >= max) break;
            *len += (size_t)n;
            *first = 0;
        }
    }
    closedir(d);
}

static void handle_admin_api_sounds(struct mg_connection *c)
{
    const kerchunk_config_t *cfg = kerchunk_core_get_config();
    const char *sdir = cfg ? kerchunk_config_get(cfg, "general", "sounds_dir")
                           : NULL;
    if (!sdir || !sdir[0]) sdir = "/usr/share/kerchunk/sounds";

    char buf[16384];
    size_t len = (size_t)snprintf(buf, sizeof(buf), "{\"sounds\":[");
    int first = 1;
    walk_sounds(sdir, "", buf, &len, sizeof(buf) - 4, &first);
    len += (size_t)snprintf(buf + len, sizeof(buf) - len, "]}");

    mg_http_reply(c, 200, API_HEADERS, "%s", buf);
}

/* ── CDR browser endpoints — see ARCHITECTURE.md
 *
 * Three read-only views over what mod_cdr already writes to disk:
 *   GET /admin/api/cdr/days      → list of YYYY-MM-DD that have a CSV
 *   GET /admin/api/cdr?date=…    → that day's records as JSON
 *   GET /admin/api/recording?path=…  → stream a WAV from recordings/
 *
 * Recording streaming uses the same realpath-containment pattern as
 * cmd_play to keep the operator-supplied path bound to the configured
 * recordings directory. */

static const char *cdr_dir(void)
{
    const kerchunk_config_t *cfg = kerchunk_core_get_config();
    const char *d = cfg ? kerchunk_config_get(cfg, "cdr", "directory") : NULL;
    return (d && d[0]) ? d : "/var/lib/kerchunk/cdr";
}

static const char *recordings_dir(void)
{
    const kerchunk_config_t *cfg = kerchunk_core_get_config();
    const char *d = cfg ? kerchunk_config_get(cfg, "recording", "directory") : NULL;
    return (d && d[0]) ? d : "/var/lib/kerchunk/recordings";
}

/* RFC 4180 CSV row split. Walks `line` in place, populates `cols`
 * with pointers to NUL-terminated field starts. Handles "..." quoted
 * fields with "" escapes. Returns the number of columns parsed
 * (capped at max_cols). The line buffer is destructively modified. */
static int csv_split_row(char *line, char **cols, int max_cols)
{
    int n = 0;
    char *p = line;
    while (*p && n < max_cols) {
        if (*p == '"') {
            /* Quoted field — copy/unescape into place, NUL-terminate
             * at the closing quote. */
            p++;
            cols[n++] = p;
            char *w = p;
            while (*p) {
                if (*p == '"' && p[1] == '"') {
                    *w++ = '"';
                    p += 2;
                } else if (*p == '"') {
                    *w = '\0';
                    p++;
                    break;
                } else {
                    if (w != p) *w = *p;
                    w++; p++;
                }
            }
            /* Consume trailing field separator if present. */
            if (*p == ',') { *p = '\0'; p++; }
            else if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
        } else {
            cols[n++] = p;
            while (*p && *p != ',' && *p != '\n' && *p != '\r') p++;
            if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
            if (*p == ',') { *p = '\0'; p++; }
        }
    }
    return n;
}

/* Validate a YYYY-MM-DD date string (10 chars, digits + dashes).
 * Defense-in-depth even though we sandbox to the cdr_dir. */
static int valid_date_str(const char *s)
{
    if (!s) return 0;
    size_t n = strlen(s);
    if (n != 10) return 0;
    for (size_t i = 0; i < 10; i++) {
        if (i == 4 || i == 7) { if (s[i] != '-') return 0; }
        else                  { if (s[i] < '0' || s[i] > '9') return 0; }
    }
    return 1;
}

static void handle_admin_api_cdr_days(struct mg_connection *c)
{
    const char *dir = cdr_dir();
    DIR *d = opendir(dir);

    /* Collect matching filenames, sort, emit. ~365 entries / year so
     * a 1024-cap is comfortable for years of operation. */
    char names[1024][16];   /* "YYYY-MM-DD\0" = 11 bytes */
    int count = 0;

    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) && count < 1024) {
            /* Match exactly YYYY-MM-DD.csv (14 chars). */
            if (strlen(e->d_name) != 14) continue;
            if (strcmp(e->d_name + 10, ".csv") != 0) continue;
            char tmp[16];
            snprintf(tmp, sizeof(tmp), "%.10s", e->d_name);
            if (!valid_date_str(tmp)) continue;
            snprintf(names[count++], sizeof(names[0]), "%s", tmp);
        }
        closedir(d);
    }

    /* Sort ascending so oldest first. */
    for (int i = 1; i < count; i++) {
        char tmp[16]; snprintf(tmp, sizeof(tmp), "%s", names[i]);
        int j = i - 1;
        while (j >= 0 && strcmp(names[j], tmp) > 0) {
            snprintf(names[j+1], sizeof(names[0]), "%s", names[j]);
            j--;
        }
        snprintf(names[j+1], sizeof(names[0]), "%s", tmp);
    }

    /* Today as YYYY-MM-DD (local time, matching CSV filename convention). */
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char today[16];
    snprintf(today, sizeof(today), "%04d-%02d-%02d",
             t->tm_year + 1900, t->tm_mon + 1, t->tm_mday);

    char buf[24576];
    size_t len = (size_t)snprintf(buf, sizeof(buf), "{\"days\":[");
    for (int i = 0; i < count; i++) {
        int n = snprintf(buf + len, sizeof(buf) - len,
                         "%s\"%s\"", i ? "," : "", names[i]);
        if (n <= 0 || (size_t)(len + n) >= sizeof(buf) - 64) break;
        len += (size_t)n;
    }
    len += (size_t)snprintf(buf + len, sizeof(buf) - len,
                            "],\"today\":\"%s\"}", today);
    mg_http_reply(c, 200, API_HEADERS, "%s", buf);
}

static void handle_admin_api_cdr(struct mg_connection *c,
                                  struct mg_http_message *hm)
{
    /* Parse ?date=YYYY-MM-DD from the query string. */
    char date[16] = "";
    struct mg_str q = hm->query;
    if (q.len > 0) {
        struct mg_str dv;
        if (mg_http_get_var(&q, "date", date, sizeof(date)) <= 0)
            date[0] = '\0';
        (void)dv;
    }
    if (!valid_date_str(date)) {
        mg_http_reply(c, 400, API_HEADERS,
                      "{\"error\":\"date must be YYYY-MM-DD\"}");
        return;
    }

    char path[512];
    snprintf(path, sizeof(path), "%s/%s.csv", cdr_dir(), date);

    FILE *fp = fopen(path, "r");
    if (!fp) {
        /* No file → empty result, not 404 — simpler frontend handling. */
        mg_http_reply(c, 200, API_HEADERS,
                      "{\"date\":\"%s\",\"count\":0,\"records\":[]}",
                      date);
        return;
    }

    /* Build response into a heap buffer to handle large days. */
    size_t cap  = 65536;
    size_t blen = 0;
    char  *body = malloc(cap);
    if (!body) {
        fclose(fp);
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"oom\"}");
        return;
    }

    blen += (size_t)snprintf(body + blen, cap - blen,
                              "{\"date\":\"%s\",\"records\":[", date);

    char line[2048];
    int first = 1;
    int rows  = 0;
    int header_skipped = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (!header_skipped) { header_skipped = 1; continue; }

        /* CSV cols: timestamp,date,time,user_id,user_name,method,
         * duration_s,emergency,avg_rms,peak_rms,recording.
         * RFC 4180-compliant — handles quoted fields with embedded
         * commas, newlines, and "" escapes. */
        char *cols[12] = {0};
        int   ncol     = csv_split_row(line, cols, 12);
        if (ncol < 11) continue;  /* malformed / partial — drop */

        /* Reject rows where supposedly-numeric fields aren't.
         * Catches legacy 9-col announcement rows whose unquoted
         * descriptions spilled commas into adjacent slots before
         * the writer was hardened with RFC 4180 quoting — those
         * rows show string text where avg_rms / peak_rms should be
         * integers. */
        int row_ok = 1;
        for (const char *p = cols[8]; *p; p++) {
            if ((*p < '0' || *p > '9') && *p != '-') { row_ok = 0; break; }
        }
        if (row_ok) for (const char *p = cols[9]; *p; p++) {
            if ((*p < '0' || *p > '9') && *p != '-') { row_ok = 0; break; }
        }
        if (!row_ok) continue;

        /* JSON-escape every string field. json_escape_str handles
         * control chars (which would otherwise produce invalid JSON). */
        char e_name[96], e_method[32], e_rec[1024];
        json_escape_str(cols[4],  e_name,   sizeof(e_name));
        json_escape_str(cols[5],  e_method, sizeof(e_method));
        json_escape_str(cols[10], e_rec,    sizeof(e_rec));

        /* Grow buffer if needed (each row ~250 bytes, leave 4KB slack). */
        if (cap - blen < 4096) {
            size_t newcap = cap * 2;
            char  *nb     = realloc(body, newcap);
            if (!nb) break;
            body = nb;
            cap  = newcap;
        }

        int n = snprintf(body + blen, cap - blen,
            "%s{\"ts\":%s,\"time\":\"%s\",\"user_id\":%s,"
            "\"user_name\":\"%s\",\"method\":\"%s\","
            "\"duration_s\":%s,\"emergency\":%s,"
            "\"avg_rms\":%s,\"peak_rms\":%s,\"recording\":\"%s\"}",
            first ? "" : ",",
            cols[0], cols[2], cols[3],
            e_name, e_method,
            cols[6], (cols[7][0] == '1') ? "true" : "false",
            cols[8], cols[9], e_rec);
        if (n <= 0 || (size_t)(blen + n) >= cap) break;
        blen += (size_t)n;
        first = 0;
        rows++;
    }
    fclose(fp);

    blen += (size_t)snprintf(body + blen, cap - blen, "],\"count\":%d}", rows);
    mg_http_reply(c, 200, API_HEADERS, "%s", body);
    free(body);
}

/* ── Phone app: Opus, recent recordings ── */

/* Shared Opus encoder for app sockets, created on first use. Opus needs
 * 8/12/16/24/48 kHz and a 2.5-60 ms frame; otherwise apps stay on PCM. */
static int app_opus_ready(void)
{
    int sr = g_core->sample_rate, fs = g_core->frame_samples;
    if (sr != 8000 && sr != 12000 && sr != 16000 && sr != 24000 && sr != 48000)
        return 0;
    int tenths_ms = fs * 10000 / sr;   /* frame length in 0.1 ms */
    if (fs * 10000 % sr != 0 || (tenths_ms != 25 && tenths_ms != 50 && tenths_ms != 100 &&
        tenths_ms != 200 && tenths_ms != 400 && tenths_ms != 600))
        return 0;
    if (!g_app_enc) {
        int err = 0;
        g_app_enc = opus_encoder_create(sr, 1, OPUS_APPLICATION_VOIP, &err);
        if (!g_app_enc || err != OPUS_OK) { g_app_enc = NULL; return 0; }
    }
    opus_encoder_ctl(g_app_enc, OPUS_SET_BITRATE(g_app_opus_bitrate));
    opus_encoder_ctl(g_app_enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    return 1;
}

#define RECENT_MAX 20

typedef struct {
    long ts;
    char time[16];
    int  user_id;
    char name[64];
    char method[16];
    char dur[16];
    char rec[256];
} recent_row_t;

/* Recorded overs from people (not TX/system rows), oldest first, from
 * one day's CDR file into a ring of the newest `max`. */
static void recent_scan_day(const char *date, recent_row_t *ring, int max, int *count)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.csv", cdr_dir(), date);
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[2048];
    int header = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (header) { header = 0; continue; }
        char *cols[12] = {0};
        if (csv_split_row(line, cols, 12) < 11) continue;
        if (!cols[10][0] || strcmp(cols[5], "TX") == 0 || strcmp(cols[4], "system") == 0)
            continue;
        size_t rl = strlen(cols[10]);
        while (rl && (cols[10][rl - 1] == '\n' || cols[10][rl - 1] == '\r')) cols[10][--rl] = '\0';
        if (rl < 4 || strcmp(cols[10] + rl - 4, ".wav") != 0) continue;
        recent_row_t *r = &ring[*count % max];
        r->ts = atol(cols[0]);
        snprintf(r->time, sizeof(r->time), "%s", cols[2]);
        r->user_id = atoi(cols[3]);
        snprintf(r->name, sizeof(r->name), "%s", cols[4]);
        snprintf(r->method, sizeof(r->method), "%s", cols[5]);
        snprintf(r->dur, sizeof(r->dur), "%s", cols[6]);
        snprintf(r->rec, sizeof(r->rec), "%s", cols[10]);
        (*count)++;
    }
    fclose(fp);
}

/* {"cmd":"recent","n":10} → {"recent":[newest first...]} from yesterday + today. */
static void ws_handle_recent(struct mg_connection *c, struct mg_ws_message *wm)
{
    double nd = 10;
    mg_json_get_num(wm->data, "$.n", &nd);
    int max = (int)nd;
    if (max < 1) max = 1;
    if (max > RECENT_MAX) max = RECENT_MAX;

    static recent_row_t ring[RECENT_MAX];
    int count = 0;
    time_t now = time(NULL);
    for (int back = 1; back >= 0; back--) {
        time_t t = now - back * 86400;
        struct tm tm;
        localtime_r(&t, &tm);
        char date[16];
        strftime(date, sizeof(date), "%Y-%m-%d", &tm);
        recent_scan_day(date, ring, max, &count);
    }

    char *buf = malloc(16384);
    if (!buf) return;
    size_t len = (size_t)snprintf(buf, 16384, "{\"recent\":[");
    int have = count < max ? count : max;
    for (int i = 0; i < have; i++) {
        const recent_row_t *r = &ring[(count - 1 - i) % max];
        char en[160], em[48], er[600], ed[48];
        json_escape_str(r->name, en, sizeof(en));
        json_escape_str(r->method, em, sizeof(em));
        json_escape_str(r->rec, er, sizeof(er));
        json_escape_str(r->dur, ed, sizeof(ed));
        int n = snprintf(buf + len, 16384 - len,
            "%s{\"ts\":%ld,\"user_id\":%d,\"user_name\":\"%s\",\"method\":\"%s\","
            "\"duration_s\":\"%s\",\"recording\":\"%s\"}",
            i ? "," : "", r->ts, r->user_id, en, em, ed, er);
        if (n <= 0 || len + (size_t)n >= 16384 - 4) break;
        len += (size_t)n;
    }
    len += (size_t)snprintf(buf + len, 16384 - len, "]}");
    mg_ws_send(c, buf, len, WEBSOCKET_OP_TEXT);
    free(buf);
}

/* ── Transcript history for the phone app ──
 * The last TRANSCRIPT_MAX speech-to-text results (announcement source
 * "asr"), with the caller identified during that over, so a phone that
 * just connected can show what was said before it joined. Kept in
 * memory only; written from the event thread, read on the mongoose
 * thread, hence the mutex. */
#define TRANSCRIPT_MAX 200
typedef struct {
    time_t ts;
    char   caller[64];
    char   text[400];
} transcript_row_t;

static transcript_row_t g_tr[TRANSCRIPT_MAX];
static int              g_tr_count;          /* total ever stored */
static char             g_tr_caller[64];     /* caller of the current/last over */
static pthread_mutex_t  g_tr_mutex = PTHREAD_MUTEX_INITIALIZER;
static char             g_tr_path[512];      /* [web] transcript_log; "" = memory only */
static int              g_tr_loaded;

/* One line per transcript: <epoch>\t<caller>\t<text>. Tabs and line
 * breaks in caller/text become spaces so a line always parses back. */
static void transcript_clean(char *s)
{
    for (; *s; s++) if (*s == '\t' || *s == '\n' || *s == '\r') *s = ' ';
}

static void transcript_row_put(time_t ts, const char *caller, const char *text)
{
    transcript_row_t *r = &g_tr[g_tr_count % TRANSCRIPT_MAX];
    r->ts = ts;
    snprintf(r->caller, sizeof(r->caller), "%s", caller);
    snprintf(r->text, sizeof(r->text), "%s", text);
    transcript_clean(r->caller);
    transcript_clean(r->text);
    g_tr_count++;
}

/* Fill the ring from the end of the log, once per process. Reads only the
 * last 256 KB so a years-old log still loads instantly. */
static void transcript_load(void)
{
    if (g_tr_loaded || !g_tr_path[0]) return;
    g_tr_loaded = 1;
    FILE *fp = fopen(g_tr_path, "r");
    if (!fp) return;
    long skip = 0;
    if (fseek(fp, 0, SEEK_END) == 0) {
        long size = ftell(fp);
        if (size > 262144) skip = size - 262144;
    }
    fseek(fp, skip, SEEK_SET);
    char line[1024];
    if (skip > 0 && !fgets(line, sizeof(line), fp)) { fclose(fp); return; }  /* partial line */
    int n = 0;
    pthread_mutex_lock(&g_tr_mutex);
    while (fgets(line, sizeof(line), fp)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        char *t1 = strchr(line, '\t');
        if (!t1) continue;
        char *t2 = strchr(t1 + 1, '\t');
        if (!t2) continue;
        *t1 = '\0'; *t2 = '\0';
        long ts = atol(line);
        if (ts <= 0 || !t2[1]) continue;
        transcript_row_put((time_t)ts, t1 + 1, t2 + 1);
        n++;
    }
    pthread_mutex_unlock(&g_tr_mutex);
    fclose(fp);
    if (n > 0)
        g_core->log(KERCHUNK_LOG_INFO, LOG_MOD, "loaded %d transcripts from %s",
                    n < TRANSCRIPT_MAX ? n : TRANSCRIPT_MAX, g_tr_path);
}

static void transcript_note_caller(const char *name)
{
    pthread_mutex_lock(&g_tr_mutex);
    snprintf(g_tr_caller, sizeof(g_tr_caller), "%s", name ? name : "");
    pthread_mutex_unlock(&g_tr_mutex);
}

static void transcript_store(const char *text)
{
    if (!text || !*text) return;
    pthread_mutex_lock(&g_tr_mutex);
    transcript_row_put(time(NULL), g_tr_caller, text);
    const transcript_row_t *r = &g_tr[(g_tr_count - 1) % TRANSCRIPT_MAX];
    if (g_tr_path[0]) {
        FILE *fp = fopen(g_tr_path, "a");
        if (fp) {
            fprintf(fp, "%ld\t%s\t%s\n", (long)r->ts, r->caller, r->text);
            fclose(fp);
        }
    }
    pthread_mutex_unlock(&g_tr_mutex);
}

/* {"cmd":"transcripts","n":50} → {"transcripts":[newest first...]} */
static void ws_handle_transcripts(struct mg_connection *c, struct mg_ws_message *wm)
{
    double nd = TRANSCRIPT_MAX;
    mg_json_get_num(wm->data, "$.n", &nd);
    int max = (int)nd;
    if (max < 1) max = 1;
    if (max > TRANSCRIPT_MAX) max = TRANSCRIPT_MAX;

    size_t cap = 256 + (size_t)max * 1200;   /* worst case escaped row */
    char *buf = malloc(cap);
    if (!buf) return;
    size_t len = (size_t)snprintf(buf, cap, "{\"transcripts\":[");
    pthread_mutex_lock(&g_tr_mutex);
    int have = g_tr_count < TRANSCRIPT_MAX ? g_tr_count : TRANSCRIPT_MAX;
    if (have > max) have = max;
    for (int i = 0; i < have; i++) {
        const transcript_row_t *r = &g_tr[(g_tr_count - 1 - i) % TRANSCRIPT_MAX];
        char ec[160], et[900];
        json_escape_str(r->caller, ec, sizeof(ec));
        json_escape_str(r->text, et, sizeof(et));
        int n = snprintf(buf + len, cap - len, "%s{\"ts\":%ld,\"caller\":\"%s\",\"text\":\"%s\"}",
                         i ? "," : "", (long)r->ts, ec, et);
        if (n <= 0 || len + (size_t)n >= cap - 4) break;
        len += (size_t)n;
    }
    pthread_mutex_unlock(&g_tr_mutex);
    len += (size_t)snprintf(buf + len, cap - len, "]}");
    mg_ws_send(c, buf, len, WEBSOCKET_OP_TEXT);
    free(buf);
}

/* ── Phone app updates ([web] app_dir) ──
 * The newest kerchunk-ptt-<major>.<minor>.<patch>.apk in app_dir is
 * offered to the app: GET /ptt/api/app/info → {"version","size","sha256"},
 * GET /ptt/api/app/apk → the file. Both need the PTT key. */
typedef struct { int v[3]; char name[128]; } app_apk_t;

static int app_apk_parse(const char *name, int v[3])
{
    size_t n = strlen(name);
    if (strncmp(name, "kerchunk-ptt-", 13) != 0 || n < 18 ||
        strcmp(name + n - 4, ".apk") != 0)
        return 0;
    char tail[8];
    return sscanf(name + 13, "%d.%d.%d%7s", &v[0], &v[1], &v[2], tail) == 4 &&
           strcmp(tail, ".apk") == 0 && v[0] >= 0 && v[1] >= 0 && v[2] >= 0;
}

static int app_apk_newest(app_apk_t *out)
{
    if (!g_app_dir[0]) return 0;
    DIR *d = opendir(g_app_dir);
    if (!d) return 0;
    int found = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        int v[3];
        if (!app_apk_parse(e->d_name, v)) continue;
        int newer = !found || v[0] > out->v[0] ||
            (v[0] == out->v[0] && (v[1] > out->v[1] ||
             (v[1] == out->v[1] && v[2] > out->v[2])));
        if (!newer) continue;
        memcpy(out->v, v, sizeof(v));
        snprintf(out->name, sizeof(out->name), "%s", e->d_name);
        found = 1;
    }
    closedir(d);
    return found;
}

/* SHA-256 of a file as lowercase hex, cached by path + size + mtime. */
static int app_apk_sha256(const char *path, char hex[65], long *size)
{
    static char   c_path[512];
    static off_t  c_size;
    static time_t c_mtime;
    static char   c_hex[65];
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    *size = (long)st.st_size;
    if (strcmp(c_path, path) == 0 && c_size == st.st_size && c_mtime == st.st_mtime) {
        memcpy(hex, c_hex, 65);
        return 1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    unsigned char buf[16384];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), fp)) > 0)
        ok = EVP_DigestUpdate(ctx, buf, n) == 1;
    if (ok && ferror(fp)) ok = 0;
    unsigned char md[32];
    unsigned int mdlen = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, md, &mdlen) == 1 && mdlen == 32;
    EVP_MD_CTX_free(ctx);
    fclose(fp);
    if (!ok) return 0;
    for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", md[i]);
    snprintf(c_path, sizeof(c_path), "%s", path);
    c_size = st.st_size;
    c_mtime = st.st_mtime;
    memcpy(c_hex, hex, 65);
    return 1;
}

static void handle_ptt_app_info(struct mg_connection *c)
{
    app_apk_t a;
    if (!app_apk_newest(&a)) {
        mg_http_reply(c, 404, API_HEADERS, "{\"error\":\"no app in app_dir\"}");
        return;
    }
    char path[512], hex[65];
    long size = 0;
    snprintf(path, sizeof(path), "%s/%s", g_app_dir, a.name);
    if (!app_apk_sha256(path, hex, &size)) {
        mg_http_reply(c, 500, API_HEADERS, "{\"error\":\"cannot read app\"}");
        return;
    }
    mg_http_reply(c, 200, API_HEADERS,
                  "{\"version\":\"%d.%d.%d\",\"file\":\"%s\",\"size\":%ld,\"sha256\":\"%s\"}",
                  a.v[0], a.v[1], a.v[2], a.name, size, hex);
}

static void handle_ptt_app_apk(struct mg_connection *c, struct mg_http_message *hm)
{
    app_apk_t a;
    if (!app_apk_newest(&a)) {
        mg_http_reply(c, 404, API_HEADERS, "{\"error\":\"no app in app_dir\"}");
        return;
    }
    char path[512], hdr[256];
    snprintf(path, sizeof(path), "%s/%s", g_app_dir, a.name);
    snprintf(hdr, sizeof(hdr),
             "Content-Disposition: attachment; filename=\"%s\"\r\n"
             "Cache-Control: no-store\r\n", a.name);
    struct mg_http_serve_opts opts = {
        .mime_types = "apk=application/vnd.android.package-archive",
        .extra_headers = hdr,
    };
    mg_http_serve_file(c, hm, path, &opts);
}

/* A recording token belongs to a logged-in phone app socket that is
 * still open. Constant-time compare per socket. */
static int app_token_valid(const char *tok)
{
    if (strlen(tok) != 32) return 0;
    for (struct mg_connection *t = g_mgr.conns; t; t = t->next) {
        ws_conn_state_t *ws = ws_get_state(t);
        if (!ws || !ws->app || !ws->authenticated || !ws->token[0]) continue;
        unsigned diff = 0;
        for (int i = 0; i < 32; i++) diff |= (unsigned)(ws->token[i] ^ tok[i]);
        if (diff == 0) return 1;
    }
    return 0;
}


/* PTT key check for /ptt/api/... : ACL, public_only, lockout, Bearer key.
 * Replies and returns 0 on failure. */
static int ptt_app_key_ok(struct mg_connection *c, struct mg_http_message *hm)
{
    if (!g_ptt_key[0] || !check_admin_acl(c)) {
        mg_http_reply(c, 404, "Content-Type: text/plain\r\n", "Not found\n");
        return 0;
    }
    if (g_public_only) {
        mg_http_reply(c, 403, API_HEADERS,
                      "{\"error\":\"Admin access disabled (public_only mode)\"}");
        return 0;
    }
    char key[48];
    client_key(c, key, sizeof(key));
    time_t now = time(NULL);
    int wait = web_throttle_check(&g_login_throttle, key, now);
    if (wait > 0) {
        send_auth_locked(c, 1, wait);
        return 0;
    }
    struct mg_str *ah = mg_http_get_header(hm, "Authorization");
    if (!ah || !web_bearer_matches(ah->buf, ah->len, g_ptt_key)) {
        int lock = (ah && ah->len) ?
            web_throttle_fail(&g_login_throttle, key, now) : 0;
        if (lock > 0) {
            g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                        "ptt app: too many wrong keys from %s, locked for %ds",
                        key, lock);
            send_auth_locked(c, 1, lock);
        } else {
            mg_http_reply(c, 401, API_HEADERS, "{\"error\":\"Invalid PTT key\"}");
        }
        return 0;
    }
    web_throttle_success(&g_login_throttle, key);
    return 1;
}

static void handle_admin_api_recording(struct mg_connection *c,
                                        struct mg_http_message *hm)
{
    char rel[512];
    if (mg_http_get_var(&hm->query, "path", rel, sizeof(rel)) <= 0) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"missing path\"}");
        return;
    }
    if (!rel[0]) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\"empty path\"}");
        return;
    }

    /* .wav extension required — we only stream what we record. */
    size_t rl = strlen(rel);
    if (rl < 4 || strcmp(rel + rl - 4, ".wav") != 0) {
        mg_http_reply(c, 400, API_HEADERS, "{\"error\":\".wav only\"}");
        return;
    }

    /* Resolve real paths and require containment. The path the dashboard
     * sends arrives from the CSV's "recording" column (recorded by
     * mod_recorder), which is always a relative path under recordings_dir
     * — but treat as untrusted. */
    const char *rdir = recordings_dir();
    char rdir_real[PATH_MAX];
    if (!realpath(rdir, rdir_real)) {
        mg_http_reply(c, 500, API_HEADERS,
                      "{\"error\":\"recordings_dir unresolved\"}");
        return;
    }
    size_t rd_len = strlen(rdir_real);

    char candidate[PATH_MAX];
    if (rel[0] == '/')
        snprintf(candidate, sizeof(candidate), "%s", rel);
    else
        snprintf(candidate, sizeof(candidate), "%s/%s", rdir_real, rel);

    char real[PATH_MAX];
    if (!realpath(candidate, real)) {
        mg_http_reply(c, 404, API_HEADERS, "{\"error\":\"not found\"}");
        return;
    }
    if (strncmp(real, rdir_real, rd_len) != 0 || real[rd_len] != '/') {
        mg_http_reply(c, 403, API_HEADERS,
                      "{\"error\":\"path outside recordings_dir\"}");
        return;
    }

    /* Optional ?download=1 → suggest a filename to the browser. */
    char dl[8] = "";
    int  is_dl = (mg_http_get_var(&hm->query, "download", dl, sizeof(dl)) > 0);
    const char *base = strrchr(real, '/');
    base = base ? base + 1 : real;

    /* mg_http_serve_file infers Content-Type from .wav (audio/wav)
     * via its built-in MIME table. We only need to add Disposition
     * when the user clicked the download button. */
    char extra[256] = "";
    if (is_dl)
        snprintf(extra, sizeof(extra),
                 "Content-Disposition: attachment; filename=\"%s\"\r\n",
                 base);

    struct mg_http_serve_opts opts = { .extra_headers = extra };
    mg_http_serve_file(c, hm, real, &opts);
}

/* ── Admin status handler — appends sensitive fields to standard status ── */

static void handle_admin_api_status(struct mg_connection *c,
                                     struct mg_http_message *hm)
{
    /* Dispatch standard status first */
    kerchunk_resp_t resp;
    resp_init(&resp);
    const char *argv[2] = { "status", NULL };
    kerchunk_dispatch_command(1, argv, &resp);

    /* Append google_maps_api_key before closing brace */
    const kerchunk_config_t *cfg = kerchunk_core_get_config();
    const char *key = kerchunk_config_get(cfg, "general", "google_maps_api_key");
    if (key) {
        resp_str(&resp, "google_maps_api_key", key);
    }

    /* Audio stream fields — same as /api/status gets augmented with.
     * The admin dashboard's Live Audio card reads these to populate
     * Listeners / Sample rate / Bitrate; without them the stream-table
     * stays empty because handle_admin_api_status bypasses the inline
     * augmentation that handles the public route. */
    int sr = g_core ? g_core->sample_rate : 0;
    resp_int(&resp, "audio_listeners", atomic_load(&g_ws_audio_count));
    resp_int(&resp, "audio_sample_rate", sr);
    resp_int(&resp, "audio_bitrate_kbps", sr * 16 / 1000);

    resp_finish(&resp);
    mg_http_reply(c, 200, API_HEADERS, "%s", resp.json);
    (void)hm;
}

/* Forward decl: defined next to sse_publish_impl, below. Called from the
 * /api/events and /admin/api/events route handlers to replay cached
 * snapshots to a just-connected SSE client. */
static void emit_snapshot_burst(struct mg_connection *c, int admin);

/* ── Admin API dispatch — rewrites /admin/api/X to /api/X for handlers ── */

static void handle_admin_api(struct mg_connection *c,
                              struct mg_http_message *hm)
{
    /* /admin/api/status — special: includes sensitive fields */
    if (mg_match(hm->uri, mg_str("/admin/api/status"), NULL) &&
        mg_match(hm->method, mg_str("GET"), NULL)) {
        handle_admin_api_status(c, hm);
        return;
    }

    /* /admin/api/events — SSE */
    if (mg_match(hm->uri, mg_str("/admin/api/events"), NULL)) {
        mg_printf(c,
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "\r\n");
        c->data[0] = 'E';  /* Mark as SSE client */
        atomic_fetch_add(&g_sse_count, 1);
        emit_snapshot_burst(c, 1);  /* replay cached snapshots */
        return;
    }

    /* /admin/api/config/reload */
    if (mg_match(hm->method, mg_str("POST"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/config/reload"), NULL)) {
        kill(getpid(), SIGHUP);
        mg_http_reply(c, 200, API_HEADERS,
                      "{\"ok\":true,\"action\":\"config_reload\"}");
        return;
    }

    /* /admin/api/config */
    if (mg_match(hm->uri, mg_str("/admin/api/config"), NULL)) {
        if (mg_match(hm->method, mg_str("GET"), NULL))
            handle_api_config_get(c, hm);
        else if (mg_match(hm->method, mg_str("PUT"), NULL))
            handle_api_config_put(c, hm);
        else
            mg_http_reply(c, 405, API_HEADERS,
                          "{\"error\":\"Method not allowed\"}");
        return;
    }

    /* /admin/api/bulletin — GET current text, PUT replaces it */
    if (mg_match(hm->uri, mg_str("/admin/api/bulletin"), NULL)) {
        if (mg_match(hm->method, mg_str("GET"), NULL))
            handle_api_bulletin_get(c);
        else if (mg_match(hm->method, mg_str("PUT"), NULL))
            handle_api_bulletin_put(c, hm);
        else
            mg_http_reply(c, 405, API_HEADERS,
                          "{\"error\":\"Method not allowed\"}");
        return;
    }

    /* /admin/api/sounds — sounds-tree listing for Play File picker */
    if (mg_match(hm->method, mg_str("GET"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/sounds"), NULL)) {
        handle_admin_api_sounds(c);
        return;
    }

    /* /admin/api/cdr/days — list of YYYY-MM-DD with a CSV on disk */
    if (mg_match(hm->method, mg_str("GET"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/cdr/days"), NULL)) {
        handle_admin_api_cdr_days(c);
        return;
    }

    /* /admin/api/cdr?date=YYYY-MM-DD — that day's records */
    if (mg_match(hm->method, mg_str("GET"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/cdr"), NULL)) {
        handle_admin_api_cdr(c, hm);
        return;
    }

    /* /admin/api/recording?path=… — stream a WAV from recordings_dir */
    if (mg_match(hm->method, mg_str("GET"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/recording"), NULL)) {
        handle_admin_api_recording(c, hm);
        return;
    }

    /* /admin/api/coverage-png — PUT the composed coverage map image */
    if (mg_match(hm->uri, mg_str("/admin/api/coverage-png"), NULL)) {
        if (mg_match(hm->method, mg_str("PUT"), NULL))
            handle_api_coverage_png_put(c, hm);
        else
            mg_http_reply(c, 405, API_HEADERS,
                          "{\"error\":\"Method not allowed\"}");
        return;
    }

    /* /admin/api/cmd */
    if (mg_match(hm->method, mg_str("POST"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/cmd"), NULL)) {
        handle_api_post_cmd(c, hm);
        return;
    }

    /* /admin/api/users CRUD */
    if (mg_match(hm->method, mg_str("POST"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/users"), NULL)) {
        handle_api_user_create(c, hm);
        return;
    }
    if (mg_match(hm->uri, mg_str("/admin/api/users/#"), NULL)) {
        /* Rewrite URI for uri_id() which expects /api/users/ prefix */
        struct mg_http_message rewritten = *hm;
        rewritten.uri.buf = hm->uri.buf + 6;   /* skip "/admin" */
        rewritten.uri.len = hm->uri.len - 6;
        if (mg_match(hm->method, mg_str("PUT"), NULL))
            handle_api_user_update(c, &rewritten);
        else if (mg_match(hm->method, mg_str("DELETE"), NULL))
            handle_api_user_delete(c, &rewritten);
        else
            mg_http_reply(c, 405, API_HEADERS, "{\"error\":\"Method not allowed\"}");
        return;
    }

    /* /admin/api/groups CRUD */
    if (mg_match(hm->method, mg_str("POST"), NULL) &&
        mg_match(hm->uri, mg_str("/admin/api/groups"), NULL)) {
        handle_api_group_create(c, hm);
        return;
    }
    if (mg_match(hm->uri, mg_str("/admin/api/groups/#"), NULL)) {
        struct mg_http_message rewritten = *hm;
        rewritten.uri.buf = hm->uri.buf + 6;
        rewritten.uri.len = hm->uri.len - 6;
        if (mg_match(hm->method, mg_str("PUT"), NULL))
            handle_api_group_update(c, &rewritten);
        else if (mg_match(hm->method, mg_str("DELETE"), NULL))
            handle_api_group_delete(c, &rewritten);
        else
            mg_http_reply(c, 405, API_HEADERS, "{\"error\":\"Method not allowed\"}");
        return;
    }
    if (mg_match(hm->uri, mg_str("/admin/api/groups"), NULL)) {
        handle_api_groups(c);
        return;
    }

    /* /admin/api/users */
    if (mg_match(hm->uri, mg_str("/admin/api/users"), NULL)) {
        handle_api_users(c);
        return;
    }

    /* /admin/api/commands */
    if (mg_match(hm->uri, mg_str("/admin/api/commands"), NULL)) {
        handle_api_commands(c);
        return;
    }

    /* /admin/api/audio — WebSocket with full PTT support */
    if (mg_match(hm->uri, mg_str("/admin/api/audio"), NULL)) {
        c->data[1] = 'A';  /* Mark as admin WebSocket */
        mg_ws_upgrade(c, hm, NULL);
        return;
    }

    /* /admin/api/... -- dynamic dispatch (strip /admin prefix) */
    if (hm->uri.len > 11 && memcmp(hm->uri.buf, "/admin/api/", 11) == 0) {
        /* Create a rewritten message for the generic handler */
        struct mg_http_message rewritten = *hm;
        rewritten.uri.buf = hm->uri.buf + 6;   /* skip "/admin" */
        rewritten.uri.len = hm->uri.len - 6;
        handle_api_get(c, &rewritten);
        return;
    }

    mg_http_reply(c, 404, API_HEADERS, "{\"error\":\"Unknown admin API endpoint\"}");
}

/* ── Mongoose event handler ── */

static void ev_handler(struct mg_connection *c, int ev, void *ev_data)
{
    if (ev == MG_EV_ACCEPT && g_tls_active) {
        struct mg_tls_opts opts = { .cert = g_cert_data, .key = g_key_data };
        mg_tls_init(c, &opts);
    }

    if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *)ev_data;

        /* Access log emitted at access_log_done: below, after the
         * handler has written the response into c->send. We capture
         * the buffer offset so we can read the response status line
         * ("HTTP/1.x NNN ...") that gets written there. Every return
         * inside this block jumps to that label so the access log
         * fires for every response (200, 304, 403, 404, 5xx alike). */
        size_t resp_off = c->send.len;

        /* CORS preflight */
        if (mg_match(hm->method, mg_str("OPTIONS"), NULL)) {
            mg_http_reply(c, 204, CORS_HEADERS, "");
            goto access_log_done;
        }

        /* ════════════════════════════════════════════════════════
         *  /ptt/api/audio -- phone PTT app socket ([web] ptt_key)
         *
         *  Authorization: Bearer <ptt_key>. Opens the same audio
         *  socket as /admin/api/audio, but the user must still log in
         *  with username + PIN before PTT, and the key grants nothing
         *  else. Same admin_acl and wrong-key lockout as /admin.
         * ════════════════════════════════════════════════════════ */
        if (mg_match(hm->uri, mg_str("/ptt/api/audio"), NULL)) {
            if (!ptt_app_key_ok(c, hm)) goto access_log_done;
            c->data[1] = 'K';  /* Mark as PTT-app WebSocket */
            mg_ws_upgrade(c, hm, NULL);
            goto access_log_done;
        }

        /* GET /ptt/api/app/info and /ptt/api/app/apk — newest phone app
         * build in [web] app_dir, for one-tap updates. PTT key only. */
        if (mg_match(hm->uri, mg_str("/ptt/api/app/info"), NULL) ||
            mg_match(hm->uri, mg_str("/ptt/api/app/apk"), NULL)) {
            if (!ptt_app_key_ok(c, hm)) goto access_log_done;
            if (mg_match(hm->uri, mg_str("/ptt/api/app/info"), NULL))
                handle_ptt_app_info(c);
            else
                handle_ptt_app_apk(c, hm);
            goto access_log_done;
        }

        /* GET /ptt/api/recording?path=…&t=<token> — a recorded over for
         * the phone app's replay list. Needs the PTT key and the token
         * from a logged-in (username + PIN) app socket that is still open. */
        if (mg_match(hm->uri, mg_str("/ptt/api/recording"), NULL)) {
            if (!ptt_app_key_ok(c, hm)) goto access_log_done;
            char tok[40] = "";
            if (mg_http_get_var(&hm->query, "t", tok, sizeof(tok)) <= 0 ||
                !app_token_valid(tok)) {
                mg_http_reply(c, 403, API_HEADERS, "{\"error\":\"log in on the app socket first\"}");
                goto access_log_done;
            }
            handle_admin_api_recording(c, hm);
            goto access_log_done;
        }

        /* ════════════════════════════════════════════════════════
         *  /admin/... routes -- ACL + Basic Auth
         * ════════════════════════════════════════════════════════ */
        if (mg_match(hm->uri, mg_str("/admin/#"), NULL) ||
            mg_match(hm->uri, mg_str("/admin"), NULL)) {

            /* ACL check — if admin_acl is configured and client IP
             * doesn't match, return a plain 404 with no hint that
             * the admin interface exists. */
            if (!check_admin_acl(c)) {
                mg_http_reply(c, 404, "Content-Type: text/plain\r\n",
                              "Not found\n");
                goto access_log_done;
            }

            /* public_only mode: all admin access blocked */
            if (g_public_only) {
                mg_http_reply(c, 403, API_HEADERS,
                              "{\"error\":\"Admin access disabled (public_only mode)\"}");
                goto access_log_done;
            }

            int is_admin_api = mg_match(hm->uri, mg_str("/admin/api/#"), NULL);

            /* Login form and logout (only with [web] session_ttl set) */
            if (g_session_ttl_s > 0 &&
                mg_match(hm->uri, mg_str("/admin/login"), NULL)) {
                if (mg_match(hm->method, mg_str("POST"), NULL))
                    handle_admin_login_post(c, hm);
                else
                    handle_admin_login_page(c, hm);
                goto access_log_done;
            }
            if (g_session_ttl_s > 0 &&
                mg_match(hm->uri, mg_str("/admin/logout"), NULL)) {
                handle_admin_logout(c, hm);
                goto access_log_done;
            }

            /* Session cookie or Basic Auth */
            int via_cookie = 0, retry_after = 0;
            int auth = admin_authorize(c, hm, &via_cookie, &retry_after);
            if (auth == ADMIN_AUTH_LOCKED) {
                send_auth_locked(c, is_admin_api, retry_after);
                goto access_log_done;
            }
            if (auth != ADMIN_AUTH_OK) {
                char stale[WEB_SESSION_TOKEN_LEN + 1];
                if (g_session_ttl_s > 0 && auth == ADMIN_AUTH_NONE &&
                    !is_admin_api &&
                    mg_match(hm->method, mg_str("GET"), NULL)) {
                    /* Page load without credentials: go to the login form
                     * and come back here afterwards. */
                    char next[128], loc[160];
                    sanitize_next(hm->uri.buf, hm->uri.len, next, sizeof(next));
                    snprintf(loc, sizeof(loc), "/admin/login?next=%s", next);
                    redirect_to(c, loc, NULL);
                } else if (g_session_ttl_s > 0 && auth == ADMIN_AUTH_NONE &&
                           session_cookie(hm, stale)) {
                    /* Expired session: no Basic Auth challenge, so the
                     * browser doesn't pop its password dialog over an
                     * open dashboard. Reloading goes to the login form. */
                    if (is_admin_api)
                        mg_http_reply(c, 401, API_HEADERS,
                                      "{\"error\":\"Session expired\"}");
                    else
                        mg_http_reply(c, 401, "Content-Type: text/plain\r\n",
                                      "Session expired\n");
                } else {
                    send_basic_auth_required(c, is_admin_api);
                }
                goto access_log_done;
            }

            /* /admin/api/session — how this request was authenticated,
             * so the pages can show a Log out button for cookie logins. */
            if (mg_match(hm->uri, mg_str("/admin/api/session"), NULL)) {
                mg_http_reply(c, 200, API_HEADERS,
                              "{\"mode\":\"%s\",\"session_ttl\":%d}",
                              via_cookie ? "cookie" : "basic", g_session_ttl_s);
                goto access_log_done;
            }

            /* /admin/api/... -- admin API endpoints */
            if (mg_match(hm->uri, mg_str("/admin/api/#"), NULL)) {
                handle_admin_api(c, hm);
                goto access_log_done;
            }

            /* /admin/... -- serve from static_dir/admin/ naturally.
             * /admin/ serves admin/index.html via mg_http_serve_dir. */
            if (g_static_dir[0]) {
                /* Defense-in-depth: reject path traversal before mongoose */
                if (memmem(hm->uri.buf, hm->uri.len, "..", 2) != NULL) {
                    mg_http_reply(c, 403, "", "Forbidden\n");
                    goto access_log_done;
                }
                /* Cache-Control: no-cache forces every request to
                 * revalidate, so a freshly-deployed HTML/JS/CSS shows up
                 * on the next reload instead of being served stale for
                 * hours from the browser's heuristic cache. 304s still
                 * work via If-Modified-Since, so bytes only move when
                 * the file actually changed. */
                struct mg_http_serve_opts opts = {
                    .root_dir      = g_static_dir,
                    .extra_headers = "Cache-Control: no-cache\r\n",
                };
                mg_http_serve_dir(c, hm, &opts);
            } else {
                mg_http_reply(c, 404, "", "Not found\n");
            }
            goto access_log_done;
        }

        /* ════════════════════════════════════════════════════════
         *  /api/... routes -- public endpoints (no auth)
         * ════════════════════════════════════════════════════════ */
        if (mg_match(hm->uri, mg_str("/api/#"), NULL)) {

            /* Public GET routes (status, weather, nws) */
            if (mg_match(hm->method, mg_str("GET"), NULL)) {
                /* /api/status — inject web module flags */
                if (mg_match(hm->uri, mg_str("/api/status"), NULL)) {
                    kerchunk_resp_t resp;
                    resp_init(&resp);
                    const char *argv[2] = { "status", NULL };
                    kerchunk_dispatch_command(1, argv, &resp);
                    resp_bool(&resp, "registration_enabled", g_registration_enabled);
                    /* Audio stream info — useful for the public live-audio card */
                    int sr = g_core ? g_core->sample_rate : 0;
                    resp_int(&resp, "audio_listeners", atomic_load(&g_ws_audio_count));
                    resp_int(&resp, "audio_sample_rate", sr);
                    resp_int(&resp, "audio_bitrate_kbps", sr * 16 / 1000);
                    resp_finish(&resp);
                    mg_http_reply(c, 200, API_HEADERS, "%s", resp.json);
                    goto access_log_done;
                }
                for (int i = 0; g_public_apis[i]; i++) {
                    if (mg_match(hm->uri, mg_str(g_public_apis[i]), NULL)) {
                        handle_api_get(c, hm);
                        goto access_log_done;
                    }
                }
            }

            /* Registration — public */
            if (mg_match(hm->method, mg_str("POST"), NULL) &&
                mg_match(hm->uri, mg_str("/api/register"), NULL)) {
                handle_api_register(c, hm);
                goto access_log_done;
            }

            /* WebSocket audio stream — public (listen-only, no PTT commands) */
            if (mg_match(hm->uri, mg_str("/api/audio"), NULL)) {
                mg_ws_upgrade(c, hm, NULL);
                goto access_log_done;
            }

            /* /api/bulletin — public GET (markdown text) */
            if (mg_match(hm->uri, mg_str("/api/bulletin"), NULL) &&
                mg_match(hm->method, mg_str("GET"), NULL)) {
                handle_api_bulletin_get(c);
                goto access_log_done;
            }

            /* /api/events — public SSE (state transitions only, no PII) */
            if (mg_match(hm->uri, mg_str("/api/events"), NULL)) {
                mg_printf(c,
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/event-stream\r\n"
                    "Cache-Control: no-cache\r\n"
                    "Connection: keep-alive\r\n"
                    "Access-Control-Allow-Origin: *\r\n"
                    "\r\n");
                c->data[0] = 'P';  /* Mark as public SSE client */
                atomic_fetch_add(&g_sse_count, 1);
                emit_snapshot_burst(c, 0);  /* replay public snapshots */
                goto access_log_done;
            }

            /* All other /api/... routes are not publicly accessible --
             * they must go through /admin/api/... */
            mg_http_reply(c, 404, API_HEADERS,
                          "{\"error\":\"Unknown API endpoint\"}");
            goto access_log_done;
        }

        /* /coverage.png — served from coverage_png_path (default
         * /var/lib/kerchunk/coverage.png) so the admin planner can
         * publish over it without needing write access to the
         * static_dir. If the file isn't there yet, fall through to
         * the static-dir serve below for backward compat with sites
         * that keep a coverage.png alongside the other web assets. */
        if (mg_match(hm->uri, mg_str("/coverage.png"), NULL) &&
            mg_match(hm->method, mg_str("GET"), NULL)) {
            struct stat st;
            if (stat(g_coverage_png_path, &st) == 0 && S_ISREG(st.st_mode)) {
                handle_api_coverage_png_get(c, hm);
                goto access_log_done;
            }
            /* fall through to static serve */
        }

        /* ════════════════════════════════════════════════════════
         *  / — Public static files (no auth)
         * ════════════════════════════════════════════════════════ */
        if (g_static_dir[0]) {
            /* Defense-in-depth: reject path traversal before mongoose */
            if (memmem(hm->uri.buf, hm->uri.len, "..", 2) != NULL) {
                mg_http_reply(c, 403, "", "Forbidden\n");
                goto access_log_done;
            }
            /* See comment at the admin static-serve site; same rationale. */
            struct mg_http_serve_opts opts = {
                .root_dir      = g_static_dir,
                .extra_headers = "Cache-Control: no-cache\r\n",
            };
            mg_http_serve_dir(c, hm, &opts);
        } else {
            mg_http_reply(c, 404, "", "Not found\n");
        }

        access_log_done: {
            /* Parse status from "HTTP/1.x NNN " in c->send.buf at the
             * offset captured before the handler ran. Bytes-written =
             * total response size (headers + body). status=0 if we
             * couldn't parse — handler may have closed the connection
             * without writing a response. */
            int status = 0;
            size_t resp_len = c->send.len > resp_off ? c->send.len - resp_off : 0;
            if (resp_len >= 12) {
                const unsigned char *r = c->send.buf + resp_off;
                if (r[0]=='H' && r[1]=='T' && r[2]=='T' && r[3]=='P' && r[4]=='/' &&
                    r[9]>='0' && r[9]<='9' &&
                    r[10]>='0' && r[10]<='9' &&
                    r[11]>='0' && r[11]<='9')
                    status = (r[9]-'0')*100 + (r[10]-'0')*10 + (r[11]-'0');
            }

            uint8_t *ip = c->rem.addr.ip;
            if (c->rem.is_ip6)
                g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                    "%x:%x:%x:%x:%x:%x:%x:%x %.*s %.*s %d %zu",
                    (ip[0]<<8)|ip[1], (ip[2]<<8)|ip[3],
                    (ip[4]<<8)|ip[5], (ip[6]<<8)|ip[7],
                    (ip[8]<<8)|ip[9], (ip[10]<<8)|ip[11],
                    (ip[12]<<8)|ip[13], (ip[14]<<8)|ip[15],
                    (int)hm->method.len, hm->method.buf,
                    (int)hm->uri.len, hm->uri.buf,
                    status, resp_len);
            else
                g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                    "%d.%d.%d.%d %.*s %.*s %d %zu",
                    ip[0], ip[1], ip[2], ip[3],
                    (int)hm->method.len, hm->method.buf,
                    (int)hm->uri.len, hm->uri.buf,
                    status, resp_len);
        }
    }

    /* WebSocket audio — connection opened */
    if (ev == MG_EV_WS_OPEN) {
        ws_conn_state_t *st = calloc(1, sizeof(ws_conn_state_t));
        if (st) {
            st->magic = WS_PTT_MAGIC;
            st->admin = (c->data[1] == 'A' || c->data[1] == 'K') ? 1 : 0;
            st->app   = (c->data[1] == 'K') ? 1 : 0;
            if (st->app) atomic_fetch_add(&g_app_ws_count, 1);
            /* Admin WS: mark authenticated (HTTP Basic Auth already passed).
             * user_id/user_name set later if WS auth command is sent (PTT page).
             * The PTT-key socket ('K') must still send user + PIN first. */
            if (c->data[1] == 'A')
                st->authenticated = 1;
            ws_set_state(c, st);
        }
        int prev = atomic_fetch_add(&g_ws_audio_count, 1);
        if (prev == 0) {
            g_core->audio_tap_register(ws_rx_audio_tap, NULL);
            g_core->playback_tap_register(ws_tx_playback_tap, NULL);
            g_core->log(KERCHUNK_LOG_INFO, LOG_MOD, "audio streaming started");
        }
        /* Listener count just changed — republish the status snapshot
         * so every SSE-connected dashboard sees the new count live. */
        publish_status_snapshot();
    }

    /* WebSocket message (text commands or binary audio) */
    if (ev == MG_EV_WS_MSG) {
        struct mg_ws_message *wm = (struct mg_ws_message *)ev_data;
        ws_conn_state_t *st = ws_get_state(c);
        if (!st) return;

        uint8_t opcode = wm->flags & 0x0F;

        if (opcode == WEBSOCKET_OP_TEXT) {
            /* Public WebSocket is listen-only — reject all commands */
            if (!st->admin) {
                ws_send_json(c, "{\"ok\":false,\"error\":\"listen only\"}");
            } else {
                char *cmd = mg_json_get_str(wm->data, "$.cmd");
                if (cmd) {
                    if (strcmp(cmd, "auth") == 0)
                        ws_handle_auth(c, st, wm);
                    else if (strcmp(cmd, "ptt_on") == 0)
                        ws_handle_ptt_on(c, st);
                    else if (strcmp(cmd, "ptt_off") == 0)
                        ws_handle_ptt_off(c, st);
                    else if (strcmp(cmd, "recent") == 0 && st->app && st->authenticated)
                        ws_handle_recent(c, wm);
                    else if (strcmp(cmd, "transcripts") == 0 && st->app && st->authenticated)
                        ws_handle_transcripts(c, wm);
                    else
                        ws_send_json(c, "{\"ok\":false,\"error\":\"unknown cmd\"}");
                    free(cmd);
                }
            }
        } else if (opcode == WEBSOCKET_OP_BINARY) {
            /* Public WebSocket cannot send audio */
            if (!st->admin) return;
            ws_handle_audio_frame(st, (const uint8_t *)wm->data.buf,
                                  wm->data.len);
        }
    }

    /* Cross-thread wakeup: SSE events or audio flush */
    if (ev == MG_EV_WAKEUP) {
        struct mg_str *data = (struct mg_str *)ev_data;
        if (data->len == 1 && data->buf[0] == 'A') {
            /* Audio flush requested by audio_ws_thread */
            ws_flush_ring();
        } else if (data->len > 1) {
            /* SSE event broadcast. First byte is audience scope:
             *   'P' → send to both public ('P') and admin ('E') clients
             *   'E' → admin ('E') only */
            char scope = data->buf[0];
            const char *payload = data->buf + 1;
            int plen = (int)(data->len - 1);
            for (struct mg_connection *t = c->mgr->conns; t != NULL; t = t->next) {
                char tag = t->data[0];
                if (tag == 'E' || (tag == 'P' && scope == 'P')) {
                    mg_printf(t, "data: %.*s\n\n", plen, payload);
                } else if (tag == 'W') {
                    /* Phone app socket: same feed as an admin dashboard,
                     * once its user has logged in with username + PIN. */
                    ws_conn_state_t *ws = ws_get_state(t);
                    if (ws && ws->app && ws->authenticated)
                        mg_ws_send(t, payload, (size_t)plen, WEBSOCKET_OP_TEXT);
                }
            }
        }
    }

    /* Track client disconnections */
    if (ev == MG_EV_CLOSE) {
        if (c->data[0] == 'E' || c->data[0] == 'P') {
            atomic_fetch_sub(&g_sse_count, 1);
        } else {
            ws_conn_state_t *st = ws_get_state(c);
            if (st) {
                if (st->ptt_held) {
                    g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                                "WS disconnect while PTT held: user=%s",
                                st->user_name);
                    st->ptt_held = 0;
                    if (g_ptt_holder == st) g_ptt_holder = NULL;
                    /* Queue drains naturally; PTT releases when empty.
                     * Close the virtual COR opened by ptt_on so ASR and
                     * the recorder don't wait for a drop that never comes. */
                    kerchevt_t vc = { .type = KERCHEVT_VCOR_DROP,
                        .vcor = { .source = "web_ptt", .user_id = st->user_id } };
                    kerchevt_fire(&vc);
                }
                if (st->app) atomic_fetch_sub(&g_app_ws_count, 1);
                if (st->opus) atomic_fetch_sub(&g_opus_ws_count, 1);
                if (st->dec) opus_decoder_destroy(st->dec);
                free(st);
                ws_conn_state_t *nil = NULL;
                ws_set_state(c, nil);

                int prev = atomic_fetch_sub(&g_ws_audio_count, 1);
                if (prev == 1) {
                    g_core->audio_tap_unregister(ws_rx_audio_tap);
                    g_core->playback_tap_unregister(ws_tx_playback_tap);
                    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                                "audio streaming stopped");
                }
                /* Listener count changed — republish snapshot for the
                 * live "Listeners" counter on the dashboards. */
                publish_status_snapshot();
            }
        }
    }
}

/* ── Event handler for SSE broadcast ── */

/* Events safe to broadcast to unauthenticated public SSE clients.
 * Anything carrying PII (caller IDs, DTMF digits, recording paths) or
 * internal-only state (config reloads, queue preemption details) stays
 * on the admin-only channel. */
static int is_public_safe_event(kerchevt_type_t t)
{
    switch (t) {
    case KERCHEVT_COR_ASSERT:
    case KERCHEVT_COR_DROP:
    case KERCHEVT_VCOR_ASSERT:
    case KERCHEVT_VCOR_DROP:
    case KERCHEVT_PTT_ASSERT:
    case KERCHEVT_PTT_DROP:
    case KERCHEVT_RX_STATE_CHANGE:
    case KERCHEVT_TX_STATE_CHANGE:
    case KERCHEVT_TAIL_START:
    case KERCHEVT_TAIL_EXPIRE:
    case KERCHEVT_RX_TIMEOUT:
    case KERCHEVT_QUEUE_DRAIN:
    case KERCHEVT_QUEUE_COMPLETE:
    case KERCHEVT_ANNOUNCEMENT:
    case KERCHEVT_SHUTDOWN:
        return 1;
    default:
        return 0;
    }
}

/* ── SSE broadcast API for large/custom payloads ──
 *
 * Any module can call g_core->sse_publish("type", json, admin_only) to
 * open or update a named SSE channel. Every call:
 *   1. Pre-renders the full SSE data JSON.
 *   2. Broadcasts to every live SSE client (via the existing wakeup path).
 *   3. Caches the rendered line keyed by type so future connectors get a
 *      replay burst on connect and never need to HTTP-poll for initial
 *      state.
 *
 * The cache grows dynamically — there is no registration step and no
 * fixed limit on channel count. Re-publishing the same type replaces
 * the cached value. */

typedef struct {
    char   type[48];
    char  *line;        /* malloc'd JSON "{\"type\":...,\"data\":...,\"ts\":...}" */
    size_t line_len;
    int    admin_only;
} sse_snapshot_t;

static sse_snapshot_t *g_sse_snaps;
static int             g_sse_snap_count;
static int             g_sse_snap_cap;
static pthread_mutex_t g_sse_snap_mutex = PTHREAD_MUTEX_INITIALIZER;

static void sse_publish_impl(const char *type,
                              const char *payload_json,
                              int admin_only)
{
    if (!type || !*type || !payload_json) return;

    /* Render the full SSE data line once. Used for both the live broadcast
     * and the per-type snapshot cache. */
    size_t plen   = strlen(payload_json);
    size_t buflen = strlen(type) + plen + 64;
    char  *line   = malloc(buflen);
    if (!line) return;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now_us = (uint64_t)ts.tv_sec * 1000000ULL +
                      (uint64_t)ts.tv_nsec / 1000ULL;

    int n = snprintf(line, buflen,
                     "{\"type\":\"%s\",\"data\":%s,\"ts\":%llu}",
                     type, payload_json, (unsigned long long)now_us);
    if (n < 0 || (size_t)n >= buflen) { free(line); return; }

    /* Replace existing slot with same type, or append a new one. */
    pthread_mutex_lock(&g_sse_snap_mutex);
    sse_snapshot_t *slot = NULL;
    for (int i = 0; i < g_sse_snap_count; i++) {
        if (strcmp(g_sse_snaps[i].type, type) == 0) { slot = &g_sse_snaps[i]; break; }
    }
    if (!slot) {
        if (g_sse_snap_count >= g_sse_snap_cap) {
            int new_cap = g_sse_snap_cap ? g_sse_snap_cap * 2 : 8;
            sse_snapshot_t *r = realloc(g_sse_snaps,
                                        (size_t)new_cap * sizeof(*g_sse_snaps));
            if (!r) { pthread_mutex_unlock(&g_sse_snap_mutex); free(line); return; }
            g_sse_snaps    = r;
            g_sse_snap_cap = new_cap;
        }
        slot = &g_sse_snaps[g_sse_snap_count++];
        snprintf(slot->type, sizeof(slot->type), "%s", type);
        slot->line = NULL;
    }
    free(slot->line);
    slot->line       = line;                /* cache takes ownership */
    slot->line_len   = (size_t)n;
    slot->admin_only = admin_only ? 1 : 0;
    pthread_mutex_unlock(&g_sse_snap_mutex);

    /* Broadcast to live clients. Uses the same scope-prefix protocol as
     * web_event_handler: 'P' = public+admin, 'E' = admin-only. We need
     * our own heap buffer here because the 520 B stack buffer in
     * web_event_handler is too small for large snapshots. */
    if (atomic_load(&g_sse_count) + atomic_load(&g_app_ws_count) <= 0) return;

    char *wbuf = malloc((size_t)n + 2);
    if (!wbuf) return;
    wbuf[0] = admin_only ? 'E' : 'P';
    memcpy(wbuf + 1, line, (size_t)n);
    mg_wakeup(&g_mgr, g_listener_id, wbuf, (size_t)n + 1);
    free(wbuf);
}

/* Replay cached snapshots to a just-connected SSE client. Runs on the
 * mongoose thread synchronously after the HTTP headers are written, so
 * the client's very first network activity after connect is the current
 * snapshot burst. */
static void emit_snapshot_burst(struct mg_connection *c, int admin)
{
    pthread_mutex_lock(&g_sse_snap_mutex);
    for (int i = 0; i < g_sse_snap_count; i++) {
        sse_snapshot_t *s = &g_sse_snaps[i];
        if (s->admin_only && !admin) continue;
        if (!s->line || s->line_len == 0) continue;
        mg_printf(c, "data: %.*s\n\n", (int)s->line_len, s->line);
    }
    pthread_mutex_unlock(&g_sse_snap_mutex);
}

/* Same replay for a phone app socket, one WebSocket text message per
 * snapshot. The app is a trusted user (PTT key + username/PIN), so it
 * gets the admin-scope snapshots too. Runs on the mongoose thread. */
static void ws_emit_snapshot_burst(struct mg_connection *c)
{
    pthread_mutex_lock(&g_sse_snap_mutex);
    for (int i = 0; i < g_sse_snap_count; i++) {
        sse_snapshot_t *s = &g_sse_snaps[i];
        if (!s->line || s->line_len == 0) continue;
        mg_ws_send(c, s->line, s->line_len, WEBSOCKET_OP_TEXT);
    }
    pthread_mutex_unlock(&g_sse_snap_mutex);
}

/* Publish who is on the input right now, by name, so the phone app and
 * dashboards needn't map user ids themselves. Cached as the "caller"
 * snapshot; user_id 0 / empty name = nobody identified. */
static void publish_caller_snapshot(int user_id)
{
    if (!g_core || !g_core->sse_publish) return;
    const kerchunk_user_t *u = (user_id > 0 && g_core->user_lookup_by_id)
        ? g_core->user_lookup_by_id(user_id) : NULL;
    char name[96] = "";
    if (u) json_escape_str(u->name, name, sizeof(name));
    char payload[160];
    snprintf(payload, sizeof(payload), "{\"user_id\":%d,\"name\":\"%s\"}",
             u ? user_id : 0, name);
    g_core->sse_publish("caller", payload, 1 /* names are admin-only */);
}

/* Build and publish the current status snapshot.
 *
 * Every field the dashboard needs to render "what is the repeater
 * doing right now" lives here. Published via sse_publish_impl under
 * the "status" type; that function caches the latest payload per
 * type so new SSE clients always see the current picture on connect
 * via emit_snapshot_burst() — no /api/status poll needed.
 *
 * Safe to call from any event-handler thread (sse_publish_impl takes
 * its own mutex). Rate-limiting isn't needed because we only call
 * on state-affecting events, not per-tick.
 *
 * Public-safe: nothing in the payload is admin-sensitive. */
static void publish_status_snapshot(void)
{
    if (!g_core || !g_core->sse_publish) return;

    const char *rx = kerchunk_get_rx_state();
    const char *tx = kerchunk_get_tx_state();
    int cor = g_core->is_receiving ? g_core->is_receiving() : 0;
    int ptt = kerchunk_core_get_ptt();
    int q   = g_core->queue_depth ? g_core->queue_depth() : 0;
    int em  = kerchunk_core_get_emergency();
    long long em_exp = (long long)kerchunk_core_get_emergency_expires_at();
    int listeners = atomic_load(&g_ws_audio_count);
    int sr = g_core->sample_rate;

    char payload[480];
    int n = snprintf(payload, sizeof(payload),
        "{\"rx_state\":\"%s\",\"tx_state\":\"%s\","
        "\"cor\":%s,\"ptt\":%s,"
        "\"emergency\":%s,\"emergency_expires_at\":%lld,"
        "\"queue_depth\":%d,\"audio_listeners\":%d,"
        "\"audio_sample_rate\":%d,\"audio_bitrate_kbps\":%d,"
        "\"registration_enabled\":%s,\"rx_timeout_s\":%d}",
        rx ? rx : "IDLE",
        tx ? tx : "TX_IDLE",
        cor ? "true" : "false",
        ptt ? "true" : "false",
        em  ? "true" : "false",
        em_exp,
        q, listeners,
        sr, sr * 16 / 1000,
        g_registration_enabled ? "true" : "false", g_rx_timeout_s);
    if (n <= 0 || (size_t)n >= sizeof(payload)) return;

    g_core->sse_publish("status", payload, 0 /* public-safe */);
}

static void web_event_handler(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    if (evt->type == KERCHEVT_AUDIO_FRAME || evt->type == KERCHEVT_TICK ||
        evt->type == KERCHEVT_CTCSS_DETECT || evt->type == KERCHEVT_DCS_DETECT)
        return;

    /* Any event that might have changed the visible status image
     * triggers a snapshot republish. Done BEFORE the g_sse_count
     * short-circuit because sse_publish_impl caches the payload
     * unconditionally — so the first SSE client to connect later
     * still gets the current snapshot in their emit_snapshot_burst. */
    switch (evt->type) {
    case KERCHEVT_COR_ASSERT:
        transcript_note_caller("");  /* new over: caller unknown until identified */
        publish_status_snapshot();
        break;
    case KERCHEVT_COR_DROP:
    case KERCHEVT_PTT_ASSERT:
    case KERCHEVT_PTT_DROP:
    case KERCHEVT_RX_STATE_CHANGE:
    case KERCHEVT_TX_STATE_CHANGE:
    case KERCHEVT_QUEUE_DRAIN:
    case KERCHEVT_QUEUE_COMPLETE:
    case KERCHEVT_QUEUE_PREEMPTED:
    case KERCHEVT_RX_TIMEOUT:
        publish_status_snapshot();
        break;
    case KERCHEVT_CALLER_IDENTIFIED: {
        const kerchunk_user_t *u = (evt->caller.user_id > 0 && g_core->user_lookup_by_id)
            ? g_core->user_lookup_by_id(evt->caller.user_id) : NULL;
        transcript_note_caller(u ? u->name : "");
        publish_caller_snapshot(evt->caller.user_id);
        break;
    }
    case KERCHEVT_CALLER_CLEARED:
        publish_caller_snapshot(0);
        break;
    case KERCHEVT_ANNOUNCEMENT:
        /* Refresh the snapshot when emergency mode flips so the
         * dashboard's emergency_expires_at field tracks the active
         * timer. Other announcement sources don't change the
         * status image. */
        if (evt->announcement.source &&
            strcmp(evt->announcement.source, "emergency") == 0)
            publish_status_snapshot();
        if (evt->announcement.source &&
            strcmp(evt->announcement.source, "asr") == 0)
            transcript_store(evt->announcement.description);
        break;
    default:
        break;
    }

    if (atomic_load(&g_sse_count) + atomic_load(&g_app_ws_count) <= 0)
        return;

    /* First byte of wakeup payload is the audience scope:
     *   'P' — broadcast to both public ('P') and admin ('E') SSE clients
     *   'E' — admin-only
     * Audio flush uses a 1-byte "A" message and is disambiguated by length. */
    char buf[520];
    buf[0] = is_public_safe_event(evt->type) ? 'P' : 'E';
    int jlen = kerchevt_to_json(evt, buf + 1, sizeof(buf) - 1);
    if (jlen > 0)
        mg_wakeup(&g_mgr, g_listener_id, buf, (size_t)jlen + 1);
}

/* ── Server threads ── */

/* Audio flush thread — wakes the mongoose thread on a tight 5ms cadence
 * to flush the SPSC ring to WebSocket clients.  Decoupled from mongoose
 * poll so TLS handshakes and HTTP processing can't stall audio delivery.
 *
 * mg_ws_send() is not thread-safe, so we use mg_wakeup() (which IS
 * thread-safe) to wake the mongoose poll.  The mongoose event handler
 * sees MG_EV_WAKEUP with data "A" and calls ws_flush_ring() on its
 * own thread. */
static int g_audio_ws_tid = -1;

static void *audio_ws_thread(void *arg)
{
    (void)arg;
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);

    while (!g_core->thread_should_stop(g_audio_ws_tid)) {
        deadline.tv_nsec += 5000000L;  /* 5ms cadence */
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }

        /* Only wake mongoose when there are audio frames to flush */
        if (atomic_load(&g_ws_audio_count) > 0) {
            unsigned r = atomic_load_explicit(&g_ws_ring_r, memory_order_relaxed);
            unsigned w = atomic_load_explicit(&g_ws_ring_w, memory_order_acquire);
            if (r != w)
                mg_wakeup(&g_mgr, g_listener_id, "A", 1);
        }

        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
    }
    return NULL;
}

/* HTTP/WebSocket thread — handles all mongoose I/O on a single thread.
 * Audio flush is triggered by MG_EV_WAKEUP from the audio flush thread. */
static void *web_thread(void *arg)
{
    (void)arg;
    while (!g_core->thread_should_stop(g_web_tid)) {
        mg_mgr_poll(&g_mgr, 50);  /* 50ms poll — mg_wakeup interrupts for audio */
    }
    return NULL;
}

/* ── Module lifecycle ── */

static int web_load(kerchunk_core_t *core)
{
    g_core = core;
    build_cors_headers();
    /* Expose the SSE broadcast API to other modules. */
    core->sse_publish = sse_publish_impl;
    return 0;
}

static int web_configure(const kerchunk_config_t *cfg)
{
    const char *v;

    v = kerchunk_config_get(cfg, "web", "enabled");
    g_enabled = (v && strcmp(v, "on") == 0);

    g_port = kerchunk_config_get_int(cfg, "web", "port", 8080);

    v = kerchunk_config_get(cfg, "web", "bind");
    if (v) snprintf(g_bind, sizeof(g_bind), "%s", v);

    v = kerchunk_config_get(cfg, "web", "auth_user");
    if (v) snprintf(g_auth_user, sizeof(g_auth_user), "%s", v);

    v = kerchunk_config_get(cfg, "web", "auth_password");
    if (v) snprintf(g_auth_password, sizeof(g_auth_password), "%s", v);



    /* [web] session_ttl: cookie login lifetime ("7d", "12h", seconds).
     * Unset/0/off keeps Basic Auth only. A change to the credentials or
     * the lifetime signs out every session. */
    {
        static char prev_user[64] = "", prev_pass[128] = "";
        static int  prev_ttl = 0;
        int ttl = web_session_parse_ttl(kerchunk_config_get(cfg, "web", "session_ttl"));
        if (ttl < 0) {
            g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                        "session_ttl: invalid value, cookie login disabled");
            ttl = 0;
        }
        if (ttl != prev_ttl || strcmp(prev_user, g_auth_user) != 0 ||
            strcmp(prev_pass, g_auth_password) != 0)
            atomic_store(&g_sessions_reset, 1);
        prev_ttl = ttl;
        snprintf(prev_user, sizeof(prev_user), "%s", g_auth_user);
        snprintf(prev_pass, sizeof(prev_pass), "%s", g_auth_password);
        g_session_ttl_s = ttl;
        if (ttl > 0)
            g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                        "cookie login enabled: sessions last %ds", ttl);
    }

    v = kerchunk_config_get(cfg, "web", "public_only");
    g_public_only = (v && strcmp(v, "on") == 0);

    v = kerchunk_config_get(cfg, "web", "admin_acl");
    parse_admin_acl(v);
    if (g_admin_acl_count > 0)
        g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                    "admin ACL: %d entries (non-matching IPs get 404)", g_admin_acl_count);

    v = kerchunk_config_get(cfg, "web", "static_dir");
    if (v) snprintf(g_static_dir, sizeof(g_static_dir), "%s", v);

    v = kerchunk_config_get(cfg, "web", "tls_cert");
    if (v) snprintf(g_tls_cert, sizeof(g_tls_cert), "%s", v);

    v = kerchunk_config_get(cfg, "web", "tls_key");
    if (v) snprintf(g_tls_key, sizeof(g_tls_key), "%s", v);

    v = kerchunk_config_get(cfg, "web", "cors_origin");
    if (v) snprintf(g_cors_origin, sizeof(g_cors_origin) - 1, "%s", v);
    build_cors_headers();

    if (strcmp(g_cors_origin, "*") == 0 &&
        strcmp(g_bind, "127.0.0.1") != 0 &&
        strcmp(g_bind, "::1") != 0 &&
        strcmp(g_bind, "localhost") != 0) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "WARNING: CORS origin is wildcard (*) on non-localhost bind (%s) — "
                    "consider setting cors_origin to a specific origin", g_bind);
    }

    v = kerchunk_config_get(cfg, "web", "registration_enabled");
    g_registration_enabled = (v && strcmp(v, "on") == 0);

    if (g_registration_enabled && !g_tls_active &&
        strcmp(g_bind, "127.0.0.1") != 0 && strcmp(g_bind, "::1") != 0 &&
        strcmp(g_bind, "localhost") != 0) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "WARNING: registration enabled without TLS on %s — "
                    "credentials will be sent in plaintext", g_bind);
    }

    v = kerchunk_config_get(cfg, "web", "ptt_enabled");
    g_ptt_enabled = (v && strcmp(v, "on") == 0);

    v = kerchunk_config_get(cfg, "web", "ptt_key");
    g_ptt_key[0] = '\0';
    if (v && *v) {
        size_t klen = strlen(v);
        if (klen < WEB_PTT_KEY_MIN_LEN || klen > WEB_PTT_KEY_MAX_LEN)
            g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                        "ptt_key must be %d-%d characters; phone app socket off",
                        WEB_PTT_KEY_MIN_LEN, WEB_PTT_KEY_MAX_LEN);
        else
            snprintf(g_ptt_key, sizeof(g_ptt_key), "%s", v);
    }

    g_ptt_max_duration_s = kerchunk_config_get_duration_s(cfg, "web", "ptt_max_duration", 30);
    g_app_opus_bitrate = kerchunk_config_get_int(cfg, "web", "app_opus_bitrate", 24000);
    if (g_app_opus_bitrate < 6000) g_app_opus_bitrate = 6000;
    if (g_app_opus_bitrate > 128000) g_app_opus_bitrate = 128000;
    g_ptt_priority = kerchunk_config_get_int(cfg, "web", "ptt_priority", KERCHUNK_PRI_NORMAL);
    g_rx_timeout_s = kerchunk_config_get_duration_ms(cfg, "repeater", "timeout_time", 180000) / 1000;
    if (g_rx_timeout_s < 10) g_rx_timeout_s = 10;   /* mod_repeater's floor */
    /* Transcript log: default <cdr dir>/transcripts.log; "off" = memory only. */
    v = kerchunk_config_get(cfg, "web", "transcript_log");
    if (v && strcmp(v, "off") == 0) g_tr_path[0] = '\0';
    else if (v && *v) snprintf(g_tr_path, sizeof(g_tr_path), "%s", v);
    else snprintf(g_tr_path, sizeof(g_tr_path), "%s/transcripts.log", cdr_dir());
    transcript_load();
    v = kerchunk_config_get(cfg, "web", "app_dir");
    snprintf(g_app_dir, sizeof(g_app_dir), "%s", (v && *v) ? v : "");

    v = kerchunk_config_get(cfg, "bulletin", "path");
    if (v && *v) snprintf(g_bulletin_path, sizeof(g_bulletin_path), "%s", v);
    g_bulletin_max_size = kerchunk_config_get_int(cfg, "bulletin", "max_size",
                                                   g_bulletin_max_size);
    if (g_bulletin_max_size < 256) g_bulletin_max_size = 256;
    if (g_bulletin_max_size > (1 << 20)) g_bulletin_max_size = 1 << 20;

    v = kerchunk_config_get(cfg, "web", "coverage_png_path");
    if (v && *v) snprintf(g_coverage_png_path, sizeof(g_coverage_png_path), "%s", v);
    g_coverage_png_max_size = kerchunk_config_get_int(cfg, "web",
                                                       "coverage_png_max_size",
                                                       g_coverage_png_max_size);
    if (g_coverage_png_max_size < 4096) g_coverage_png_max_size = 4096;
    if (g_coverage_png_max_size > 32 * 1024 * 1024)
        g_coverage_png_max_size = 32 * 1024 * 1024;

    /* Seed the SSE snapshot cache with whatever is on disk right now so
     * first-time visitors see the bulletin as soon as they connect —
     * otherwise the cache stays empty until the next admin edit. */
    publish_bulletin_snapshot();

    /* Redirect mongoose logs through our logger */
    mg_log_set_fn(mg_log_cb, NULL);
    mg_log_set(MG_LL_DEBUG);

    /* If already running, just update config values (auth_password, static_dir)
     * without restarting — restarting would deadlock if triggered by a web
     * API handler on the mongoose thread via SIGHUP. */
    if (g_web_tid >= 0) {
        g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                    "config reloaded (port=%d auth=%s public_only=%s)",
                    g_port, g_auth_password[0] ? "yes" : "no",
                    g_public_only ? "yes" : "no");
        return 0;
    }

    if (!g_enabled) {
        g_core->log(KERCHUNK_LOG_INFO, LOG_MOD, "disabled");
        return 0;
    }

    if (g_cert_data.buf) { free(g_cert_data.buf); g_cert_data.buf = NULL; }
    if (g_key_data.buf) { free(g_key_data.buf); g_key_data.buf = NULL; }

    /* TLS setup — read cert/key files once */
    g_tls_active = 0;
    if (g_tls_cert[0] && g_tls_key[0]) {
        g_cert_data = mg_file_read(&mg_fs_posix, g_tls_cert);
        if (g_cert_data.buf == NULL) {
            g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                        "failed to read TLS cert: %s", g_tls_cert);
            g_enabled = 0;
            return 0;
        }
        g_key_data = mg_file_read(&mg_fs_posix, g_tls_key);
        if (g_key_data.buf == NULL) {
            g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                        "failed to read TLS key: %s", g_tls_key);
            free(g_cert_data.buf);
            g_cert_data.buf = NULL;
            g_enabled = 0;
            return 0;
        }
        g_tls_active = 1;
    }

    /* Initialize mongoose */
    mg_mgr_init(&g_mgr);
    mg_wakeup_init(&g_mgr);

    /* Make wakeup pipe non-blocking so event producers (audio thread,
     * main thread) never block if the pipe buffer is full. Mongoose's
     * MSG_NONBLOCKING is defined as 0 on Linux, so send() would block. */
    if (g_mgr.pipe != MG_INVALID_SOCKET)
        fcntl((int)(size_t)g_mgr.pipe, F_SETFL,
              fcntl((int)(size_t)g_mgr.pipe, F_GETFL) | O_NONBLOCK);

    char url[128];
    /* IPv6 addresses need brackets in URLs: http://[::]:8080 */
    if (strchr(g_bind, ':'))
        snprintf(url, sizeof(url), "%s://[%s]:%d",
                 g_tls_active ? "https" : "http", g_bind, g_port);
    else
        snprintf(url, sizeof(url), "%s://%s:%d",
                 g_tls_active ? "https" : "http", g_bind, g_port);

    struct mg_connection *listener = mg_http_listen(&g_mgr, url,
                                                     ev_handler, NULL);
    if (!listener) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD,
                    "failed to listen on %s", url);
        mg_mgr_free(&g_mgr);
        if (g_cert_data.buf) { free(g_cert_data.buf); g_cert_data.buf = NULL; }
        if (g_key_data.buf) { free(g_key_data.buf); g_key_data.buf = NULL; }
        g_enabled = 0;
        return 0;
    }
    g_listener_id = listener->id;

    /* Subscribe to events for SSE broadcast (unsubscribe first to avoid
     * duplicates on config reload — configure() is called on every SIGHUP) */
    static const kerchevt_type_t types[] = {
        KERCHEVT_COR_ASSERT, KERCHEVT_COR_DROP, KERCHEVT_VCOR_ASSERT, KERCHEVT_VCOR_DROP,
        KERCHEVT_PTT_ASSERT, KERCHEVT_PTT_DROP,
        KERCHEVT_RX_STATE_CHANGE, KERCHEVT_TX_STATE_CHANGE,
        KERCHEVT_TAIL_START, KERCHEVT_TAIL_EXPIRE, KERCHEVT_RX_TIMEOUT,
        KERCHEVT_CALLER_IDENTIFIED, KERCHEVT_CALLER_CLEARED,
        KERCHEVT_DTMF_DIGIT, KERCHEVT_DTMF_END,
        KERCHEVT_QUEUE_DRAIN, KERCHEVT_QUEUE_COMPLETE, KERCHEVT_QUEUE_PREEMPTED,
        KERCHEVT_RECORDING_SAVED, KERCHEVT_ANNOUNCEMENT,
        KERCHEVT_CONFIG_RELOAD, KERCHEVT_SHUTDOWN, KERCHEVT_HEARTBEAT,
    };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        g_core->unsubscribe(types[i], web_event_handler);
    for (int i = 0; i <= 15; i++)
        g_core->unsubscribe((kerchevt_type_t)(KERCHEVT_CUSTOM + i), web_event_handler);

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        g_core->subscribe(types[i], web_event_handler, NULL);
    for (int i = 0; i <= 15; i++)
        g_core->subscribe((kerchevt_type_t)(KERCHEVT_CUSTOM + i),
                           web_event_handler, NULL);

    /* Start server thread */
    g_sse_count = 0;
    g_web_tid = g_core->thread_create("web-server", web_thread, NULL);
    if (g_web_tid < 0) {
        g_core->log(KERCHUNK_LOG_ERROR, LOG_MOD, "failed to create web thread");
        mg_mgr_free(&g_mgr);
        g_enabled = 0;
        return 0;
    }

    /* Start audio flush thread — wakes mongoose for WebSocket audio */
    g_audio_ws_tid = g_core->thread_create("web-audio", audio_ws_thread, NULL);
    if (g_audio_ws_tid < 0) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "audio flush thread failed — WebSocket audio may stutter");
    }

    if (!g_tls_active &&
        strcmp(g_bind, "127.0.0.1") != 0 &&
        strcmp(g_bind, "::1") != 0 &&
        strcmp(g_bind, "localhost") != 0) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "WARNING: listening on %s without TLS — traffic is unencrypted",
                    g_bind);
    }

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD,
                "listening on %s://%s:%d%s%s",
                g_tls_active ? "https" : "http",
                g_bind, g_port,
                g_auth_password[0] ? " (auth required)" : "",
                g_public_only ? " (public only)" : "");

    /* Seed the "status" snapshot cache with the current state so the
     * very first SSE client gets the right picture on their
     * emit_snapshot_burst — no poll needed, no "everything is IDLE"
     * default until the first event fires. */
    publish_status_snapshot();

    return 0;
}

static void web_unload(void)
{
    /* Unsubscribe from all event types */
    static const kerchevt_type_t types[] = {
        KERCHEVT_COR_ASSERT, KERCHEVT_COR_DROP, KERCHEVT_VCOR_ASSERT, KERCHEVT_VCOR_DROP,
        KERCHEVT_PTT_ASSERT, KERCHEVT_PTT_DROP,
        KERCHEVT_RX_STATE_CHANGE, KERCHEVT_TX_STATE_CHANGE,
        KERCHEVT_TAIL_START, KERCHEVT_TAIL_EXPIRE, KERCHEVT_RX_TIMEOUT,
        KERCHEVT_CALLER_IDENTIFIED, KERCHEVT_CALLER_CLEARED,
        KERCHEVT_DTMF_DIGIT, KERCHEVT_DTMF_END,
        KERCHEVT_QUEUE_DRAIN, KERCHEVT_QUEUE_COMPLETE, KERCHEVT_QUEUE_PREEMPTED,
        KERCHEVT_RECORDING_SAVED, KERCHEVT_ANNOUNCEMENT,
        KERCHEVT_CONFIG_RELOAD, KERCHEVT_SHUTDOWN, KERCHEVT_HEARTBEAT,
    };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        g_core->unsubscribe(types[i], web_event_handler);
    for (int i = 0; i <= 15; i++)
        g_core->unsubscribe((kerchevt_type_t)(KERCHEVT_CUSTOM + i), web_event_handler);

    /* Stop audio flush thread first (it wakes mongoose via mg_wakeup) */
    if (g_audio_ws_tid >= 0) {
        g_core->thread_stop(g_audio_ws_tid);
        g_core->thread_join(g_audio_ws_tid);
        g_audio_ws_tid = -1;
    }

    /* Broadcast shutdown to all clients before stopping */
    if (g_web_tid >= 0) {
        for (struct mg_connection *c = g_mgr.conns; c; c = c->next) {
            if (c->data[0] == 'E') {
                /* SSE: send shutdown event */
                mg_printf(c, "data: {\"type\":\"shutdown\"}\n\n");
            } else if (c->is_websocket) {
                /* WebSocket: send close frame (1001 = going away) */
                mg_ws_send(c, "", 0, WEBSOCKET_OP_CLOSE);
            }
        }
        /* Give mongoose one poll cycle to flush the close frames */
        mg_mgr_poll(&g_mgr, 50);

        g_core->thread_stop(g_web_tid);
        g_core->thread_join(g_web_tid);
        g_web_tid = -1;
        if (g_app_enc) { opus_encoder_destroy(g_app_enc); g_app_enc = NULL; }
    }

    /* Release any WebSocket PTT that was held during shutdown.
     * NOTE: this runs on the main thread while the mongoose thread has
     * already been joined above, so there is no actual race here. */
    if (g_ptt_holder) {
        g_core->log(KERCHUNK_LOG_WARN, LOG_MOD,
                    "shutdown: releasing orphaned WS PTT (user=%s)",
                    g_ptt_holder->user_name);
        g_ptt_holder->ptt_held = 0;
        g_ptt_holder = NULL;
    }

    /* Unregister audio taps explicitly in case WS close handlers
     * didn't fire cleanly during mg_mgr_free */
    if (atomic_load(&g_ws_audio_count) > 0) {
        g_core->audio_tap_unregister(ws_rx_audio_tap);
        g_core->playback_tap_unregister(ws_tx_playback_tap);
        atomic_store(&g_ws_audio_count, 0);
    }

    /* Close all connections and free the manager.
     * mg_mgr_free fires MG_EV_CLOSE for each connection, which frees
     * per-connection ws_conn_state_t allocations. */
    mg_mgr_free(&g_mgr);

    if (g_cert_data.buf) { free(g_cert_data.buf); g_cert_data.buf = NULL; }
    if (g_key_data.buf) { free(g_key_data.buf); g_key_data.buf = NULL; }

    /* Tear down the SSE snapshot cache. Safe to do without the mutex here
     * because the web thread has been joined and no more sse_publish_impl
     * calls can land — but hold the mutex anyway for symmetry. */
    pthread_mutex_lock(&g_sse_snap_mutex);
    for (int i = 0; i < g_sse_snap_count; i++)
        free(g_sse_snaps[i].line);
    free(g_sse_snaps);
    g_sse_snaps      = NULL;
    g_sse_snap_count = 0;
    g_sse_snap_cap   = 0;
    pthread_mutex_unlock(&g_sse_snap_mutex);

    g_core->sse_publish = NULL;
}

/* ── CLI ── */

static int cli_web(int argc, const char **argv, kerchunk_resp_t *r)
{
    if (argc >= 2 && strcmp(argv[1], "help") == 0) goto usage;

    resp_bool(r, "enabled", g_enabled);
    resp_int(r, "port", g_port);
    resp_str(r, "bind", g_bind);
    resp_bool(r, "auth", g_auth_password[0] != '\0');
    resp_str(r, "auth_user", g_auth_user);
    resp_bool(r, "public_only", g_public_only);
    resp_bool(r, "tls", g_tls_active);
    if (g_tls_active)
        resp_str(r, "tls_cert", g_tls_cert);
    resp_int(r, "sse_clients", atomic_load(&g_sse_count));
    resp_int(r, "audio_clients", atomic_load(&g_ws_audio_count));
    resp_bool(r, "ptt_enabled", g_ptt_enabled);
    resp_bool(r, "ptt_app", g_ptt_key[0] != 0);
    if (g_ptt_enabled) {
        resp_int(r, "ptt_max_duration", g_ptt_max_duration_s);
        resp_int(r, "app_opus_bitrate", g_app_opus_bitrate);
        if (g_app_dir[0]) resp_str(r, "app_dir", g_app_dir);
        resp_int(r, "ptt_priority", g_ptt_priority);
    }
    if (g_static_dir[0])
        resp_str(r, "static_dir", g_static_dir);
    return 0;

usage:
    resp_text_raw(r, "Embedded HTTP/HTTPS server for web dashboard\n\n"
        "  web\n"
        "    Show web server status, TLS state, and connected clients.\n\n"
        "    Fields:\n"
        "      enabled        Whether the web server is running\n"
        "      port           Listening port number\n"
        "      bind           Bind address (e.g. 127.0.0.1, 0.0.0.0)\n"
        "      auth           Whether auth_password is configured\n"
        "      tls            Whether TLS/HTTPS is active\n"
        "      sse_clients    Number of connected SSE event streams\n"
        "      audio_clients  Number of connected WebSocket audio streams\n"
        "      ptt_enabled    Whether web PTT is allowed\n"
        "      static_dir     Path to static file directory\n\n"
        "    Serves the web dashboard, JSON API, SSE live events,\n"
        "    and WebSocket audio streaming.\n\n"
        "Config: [web] enabled, port, bind, auth_password, static_dir,\n"
        "        tls_cert, tls_key, ptt_enabled, ptt_max_duration,\n"
        "        ptt_priority, registration_enabled\n");
    resp_str(r, "error", "usage: web [help]");
    resp_finish(r);
    return -1;
}

static const kerchunk_cli_cmd_t cli_cmds[] = {
    { .name = "web", .usage = "web", .description = "Web server status", .handler = cli_web, .category = "Control" },
};

static kerchunk_module_def_t mod_web = {
    .name             = "mod_web",
    .version          = "1.0.0",
    .description      = "Embedded HTTP/HTTPS server for web dashboard",
    .load             = web_load,
    .configure        = web_configure,
    .unload           = web_unload,
    .cli_commands     = cli_cmds,
    .num_cli_commands = 1,
};

KERCHUNK_MODULE_DEFINE(mod_web);
