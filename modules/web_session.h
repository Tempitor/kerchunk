/*
 * web_session.h — Cookie login sessions and failed-login throttling
 * for the mod_web admin interface.
 *
 * Pure logic: no I/O, no mongoose, no globals. The caller supplies the
 * current time and the random bytes, which keeps this unit-testable.
 * Not thread-safe; mod_web only touches it from the web thread.
 */

#ifndef WEB_SESSION_H
#define WEB_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define WEB_SESSION_COOKIE      "kerchunk_session"
#define WEB_SESSION_RAND_BYTES  32
#define WEB_SESSION_TOKEN_LEN   (WEB_SESSION_RAND_BYTES * 2)   /* hex chars */
#define WEB_SESSION_MAX         16
#define WEB_SESSION_TTL_MAX_S   (30 * 86400)                   /* 30 days */

typedef struct {
    char   token[WEB_SESSION_TOKEN_LEN + 1];   /* "" = free slot */
    time_t expires;
} web_session_t;

typedef struct {
    web_session_t s[WEB_SESSION_MAX];
} web_session_store_t;

void web_session_init(web_session_store_t *st);

/* Create a session that expires ttl_s seconds after now. rnd must hold
 * WEB_SESSION_RAND_BYTES bytes of cryptographic randomness. Writes the
 * hex token into out (WEB_SESSION_TOKEN_LEN + 1 bytes). When the store
 * is full the session closest to expiry is replaced. Returns 0, or -1
 * on bad arguments. */
int  web_session_create(web_session_store_t *st, time_t now, int ttl_s,
                        const uint8_t *rnd, char *out);

/* 1 if token names a live session, else 0. Expired sessions are freed.
 * The comparison is constant-time per slot. */
int  web_session_valid(web_session_store_t *st, const char *token, time_t now);

/* Remove one session (logout). No-op if not found. */
void web_session_revoke(web_session_store_t *st, const char *token);

/* Remove every session (password change, restart). */
void web_session_revoke_all(web_session_store_t *st);

/* Count of live sessions at time now. */
int  web_session_count(const web_session_store_t *st, time_t now);

/* Find WEB_SESSION_COOKIE in a Cookie header value (len bytes, not
 * necessarily NUL-terminated). Copies the value into out and returns 1
 * if it is exactly WEB_SESSION_TOKEN_LEN hex chars; else returns 0. */
int  web_session_cookie_token(const char *hdr, size_t len, char *out);

/* Parse a session lifetime: bare digits are seconds; otherwise a
 * compound of <n>d, <n>h, <n>m, <n>s (e.g. "7d", "12h", "1d12h").
 * "0", "off" or empty means disabled (returns 0). Values above
 * WEB_SESSION_TTL_MAX_S are clamped to it. Returns -1 if invalid. */
int  web_session_parse_ttl(const char *str);

/* ── Failed-login throttle (per client address) ── */

#define WEB_THROTTLE_SLOTS        64
#define WEB_THROTTLE_MAX_FAILS    5      /* failures before a lockout */
#define WEB_THROTTLE_LOCK_S       60     /* first lockout */
#define WEB_THROTTLE_LOCK_MAX_S   900    /* lockouts double up to this */
#define WEB_THROTTLE_FORGET_S     3600   /* idle entries are dropped */

typedef struct {
    char   key[48];         /* client address; "" = free slot */
    int    failures;        /* failures since last lockout / success */
    int    lockouts;        /* consecutive lockouts (for back-off) */
    time_t last_failure;
    time_t locked_until;
} web_throttle_entry_t;

typedef struct {
    web_throttle_entry_t e[WEB_THROTTLE_SLOTS];
} web_throttle_t;

void web_throttle_init(web_throttle_t *t);

/* Seconds the client must still wait, or 0 if it may try a password. */
int  web_throttle_check(web_throttle_t *t, const char *key, time_t now);

/* Record a wrong password. Returns the lockout length in seconds if
 * this failure triggered one, else 0. */
int  web_throttle_fail(web_throttle_t *t, const char *key, time_t now);

/* Record a correct password: forget the client's failures. */
void web_throttle_success(web_throttle_t *t, const char *key);

/* ── PTT app key (Authorization: Bearer) ── */

#define WEB_PTT_KEY_MIN_LEN  16
#define WEB_PTT_KEY_MAX_LEN  128

/* 1 if an Authorization header value (len bytes, not necessarily
 * NUL-terminated) is "Bearer <key>" with exactly the configured key,
 * else 0. The scheme is matched case-insensitively and surrounding
 * spaces are ignored. The key comparison is constant-time over the
 * configured key's length. An empty or too-short key never matches. */
int  web_bearer_matches(const char *hdr, size_t len, const char *key);

#endif /* WEB_SESSION_H */
