/*
 * web_session.c — Cookie login sessions and failed-login throttling
 * for the mod_web admin interface. See web_session.h.
 */

#include "web_session.h"

#include <string.h>

/* ── Sessions ── */

void web_session_init(web_session_store_t *st)
{
    memset(st, 0, sizeof(*st));
}

static int ct_equal(const char *a, const char *b, size_t len)
{
    volatile unsigned char r = 0;
    for (size_t i = 0; i < len; i++)
        r |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return r == 0;
}

static int is_hex_token(const char *s, size_t len)
{
    if (len != WEB_SESSION_TOKEN_LEN) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return 1;
}

int web_session_create(web_session_store_t *st, time_t now, int ttl_s,
                       const uint8_t *rnd, char *out)
{
    static const char hex[] = "0123456789abcdef";

    if (!st || !rnd || !out || ttl_s <= 0) return -1;

    /* Pick a free or expired slot; otherwise the one closest to expiry. */
    int slot = 0;
    for (int i = 0; i < WEB_SESSION_MAX; i++) {
        web_session_t *s = &st->s[i];
        if (s->token[0] == '\0' || s->expires <= now) { slot = i; break; }
        if (s->expires < st->s[slot].expires) slot = i;
    }

    for (int i = 0; i < WEB_SESSION_RAND_BYTES; i++) {
        out[i * 2]     = hex[rnd[i] >> 4];
        out[i * 2 + 1] = hex[rnd[i] & 0x0f];
    }
    out[WEB_SESSION_TOKEN_LEN] = '\0';

    memcpy(st->s[slot].token, out, WEB_SESSION_TOKEN_LEN + 1);
    st->s[slot].expires = now + ttl_s;
    return 0;
}

int web_session_valid(web_session_store_t *st, const char *token, time_t now)
{
    if (!st || !token || !is_hex_token(token, strlen(token))) return 0;

    int found = 0;
    for (int i = 0; i < WEB_SESSION_MAX; i++) {
        web_session_t *s = &st->s[i];
        if (s->token[0] == '\0') continue;
        if (s->expires <= now) {
            memset(s, 0, sizeof(*s));
            continue;
        }
        found |= ct_equal(s->token, token, WEB_SESSION_TOKEN_LEN);
    }
    return found;
}

void web_session_revoke(web_session_store_t *st, const char *token)
{
    if (!st || !token || !is_hex_token(token, strlen(token))) return;
    for (int i = 0; i < WEB_SESSION_MAX; i++) {
        web_session_t *s = &st->s[i];
        if (s->token[0] && ct_equal(s->token, token, WEB_SESSION_TOKEN_LEN))
            memset(s, 0, sizeof(*s));
    }
}

void web_session_revoke_all(web_session_store_t *st)
{
    if (st) memset(st, 0, sizeof(*st));
}

int web_session_count(const web_session_store_t *st, time_t now)
{
    int n = 0;
    for (int i = 0; i < WEB_SESSION_MAX; i++)
        if (st->s[i].token[0] && st->s[i].expires > now) n++;
    return n;
}

int web_session_cookie_token(const char *hdr, size_t len, char *out)
{
    static const char name[] = WEB_SESSION_COOKIE;
    const size_t nlen = sizeof(name) - 1;

    if (!hdr || !out) return 0;
    out[0] = '\0';

    size_t i = 0;
    while (i < len) {
        /* Skip separators and leading whitespace of the next pair. */
        while (i < len && (hdr[i] == ';' || hdr[i] == ' ' || hdr[i] == '\t'))
            i++;
        size_t start = i;
        while (i < len && hdr[i] != ';') i++;
        size_t end = i;                     /* pair is hdr[start..end) */
        while (end > start && (hdr[end - 1] == ' ' || hdr[end - 1] == '\t'))
            end--;

        if (end - start > nlen && memcmp(hdr + start, name, nlen) == 0 &&
            hdr[start + nlen] == '=') {
            const char *v = hdr + start + nlen + 1;
            size_t vlen = end - (start + nlen + 1);
            if (is_hex_token(v, vlen)) {
                memcpy(out, v, vlen);
                out[vlen] = '\0';
                return 1;
            }
            /* Malformed value under our name: keep looking. */
        }
    }
    return 0;
}

int web_session_parse_ttl(const char *str)
{
    if (!str) return 0;
    while (*str == ' ' || *str == '\t') str++;
    if (*str == '\0' || strcmp(str, "off") == 0) return 0;

    long long total = 0;
    const char *p = str;
    int all_digits = 1;
    for (const char *q = str; *q; q++)
        if (*q < '0' || *q > '9') { all_digits = 0; break; }

    if (all_digits) {
        for (; *p; p++) {
            total = total * 10 + (*p - '0');
            if (total > WEB_SESSION_TTL_MAX_S) return WEB_SESSION_TTL_MAX_S;
        }
        return (int)total;
    }

    while (*p) {
        if (*p == ' ') { p++; continue; }
        if (*p < '0' || *p > '9') return -1;
        long long n = 0;
        while (*p >= '0' && *p <= '9') {
            n = n * 10 + (*p - '0');
            if (n > WEB_SESSION_TTL_MAX_S) n = WEB_SESSION_TTL_MAX_S + 1;
            p++;
        }
        long long mult;
        switch (*p) {
        case 'd': mult = 86400; break;
        case 'h': mult = 3600;  break;
        case 'm': mult = 60;    break;
        case 's': mult = 1;     break;
        default:  return -1;
        }
        p++;
        total += n * mult;
        if (total > WEB_SESSION_TTL_MAX_S) total = WEB_SESSION_TTL_MAX_S + 1;
    }
    if (total > WEB_SESSION_TTL_MAX_S) return WEB_SESSION_TTL_MAX_S;
    return (int)total;
}

/* ── Failed-login throttle ── */

void web_throttle_init(web_throttle_t *t)
{
    memset(t, 0, sizeof(*t));
}

static web_throttle_entry_t *throttle_find(web_throttle_t *t, const char *key)
{
    for (int i = 0; i < WEB_THROTTLE_SLOTS; i++)
        if (t->e[i].key[0] && strcmp(t->e[i].key, key) == 0)
            return &t->e[i];
    return NULL;
}

/* Forget an entry that has been quiet for a while and is not locked. */
static void throttle_age(web_throttle_entry_t *e, time_t now)
{
    if (e && e->key[0] && now >= e->locked_until &&
        now - e->last_failure >= WEB_THROTTLE_FORGET_S)
        memset(e, 0, sizeof(*e));
}

int web_throttle_check(web_throttle_t *t, const char *key, time_t now)
{
    if (!t || !key) return 0;
    web_throttle_entry_t *e = throttle_find(t, key);
    if (!e) return 0;
    throttle_age(e, now);
    if (!e->key[0] || now >= e->locked_until) return 0;
    return (int)(e->locked_until - now);
}

int web_throttle_fail(web_throttle_t *t, const char *key, time_t now)
{
    if (!t || !key) return 0;

    web_throttle_entry_t *e = throttle_find(t, key);
    if (e) throttle_age(e, now);
    if (!e || !e->key[0]) {
        /* New entry: a free slot, else the one quiet for longest that is
         * not locked, else the one whose lock ends soonest. */
        int slot = -1;
        for (int i = 0; i < WEB_THROTTLE_SLOTS; i++) {
            throttle_age(&t->e[i], now);
            if (t->e[i].key[0] == '\0') { slot = i; break; }
        }
        if (slot < 0) {
            slot = 0;
            for (int i = 1; i < WEB_THROTTLE_SLOTS; i++) {
                web_throttle_entry_t *a = &t->e[i], *b = &t->e[slot];
                int a_locked = now < a->locked_until;
                int b_locked = now < b->locked_until;
                if (a_locked != b_locked) { if (!a_locked) slot = i; continue; }
                if (a_locked ? a->locked_until < b->locked_until
                             : a->last_failure < b->last_failure)
                    slot = i;
            }
        }
        e = &t->e[slot];
        memset(e, 0, sizeof(*e));
        size_t klen = strlen(key);
        if (klen >= sizeof(e->key)) klen = sizeof(e->key) - 1;
        memcpy(e->key, key, klen);
        e->key[klen] = '\0';
    }

    e->last_failure = now;
    if (++e->failures < WEB_THROTTLE_MAX_FAILS) return 0;

    int lock = WEB_THROTTLE_LOCK_S;
    for (int i = 0; i < e->lockouts && lock < WEB_THROTTLE_LOCK_MAX_S; i++)
        lock *= 2;
    if (lock > WEB_THROTTLE_LOCK_MAX_S) lock = WEB_THROTTLE_LOCK_MAX_S;
    e->lockouts++;
    e->failures = 0;
    e->locked_until = now + lock;
    return lock;
}

void web_throttle_success(web_throttle_t *t, const char *key)
{
    if (!t || !key) return;
    web_throttle_entry_t *e = throttle_find(t, key);
    if (e) memset(e, 0, sizeof(*e));
}

int web_bearer_matches(const char *hdr, size_t len, const char *key)
{
    if (!hdr || !key) return 0;
    size_t klen = strlen(key);
    if (klen < WEB_PTT_KEY_MIN_LEN || klen > WEB_PTT_KEY_MAX_LEN) return 0;

    size_t i = 0;
    while (i < len && hdr[i] == ' ') i++;
    static const char scheme[] = "bearer";
    for (size_t j = 0; j < sizeof(scheme) - 1; j++, i++) {
        if (i >= len) return 0;
        char c = hdr[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c != scheme[j]) return 0;
    }
    if (i >= len || hdr[i] != ' ') return 0;
    while (i < len && hdr[i] == ' ') i++;

    size_t end = len;
    while (end > i && (hdr[end - 1] == ' ' || hdr[end - 1] == '\r' ||
                       hdr[end - 1] == '\n'))
        end--;
    size_t tlen = end - i;

    /* Compare over the configured key's length whatever was sent, so
     * timing does not reveal how much of the key matched. */
    unsigned diff = (unsigned)(tlen ^ klen);
    for (size_t j = 0; j < klen; j++) {
        char c = (j < tlen) ? hdr[i + j] : 0;
        diff |= (unsigned)(unsigned char)(c ^ key[j]);
    }
    return diff == 0;
}
