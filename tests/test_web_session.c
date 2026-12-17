/*
 * test_web_session.c — Unit tests for mod_web cookie sessions and the
 * failed-login throttle (modules/web_session.c).
 */

#include <stdio.h>
#include <string.h>

#include "web_session.h"

static int g_pass, g_fail;

#define CHECK(cond, name) do {                                   \
    if (cond) { g_pass++; }                                      \
    else { g_fail++; printf("  FAIL: %s (line %d)\n", name, __LINE__); } \
} while (0)

static void fill_rnd(uint8_t *rnd, uint8_t seed)
{
    for (int i = 0; i < WEB_SESSION_RAND_BYTES; i++)
        rnd[i] = (uint8_t)(seed * 31 + i * 7);
}

static void test_parse_ttl(void)
{
    printf("parse_ttl\n");
    CHECK(web_session_parse_ttl(NULL) == 0, "NULL = disabled");
    CHECK(web_session_parse_ttl("") == 0, "empty = disabled");
    CHECK(web_session_parse_ttl("0") == 0, "0 = disabled");
    CHECK(web_session_parse_ttl("off") == 0, "off = disabled");
    CHECK(web_session_parse_ttl("3600") == 3600, "bare digits = seconds");
    CHECK(web_session_parse_ttl("7d") == 7 * 86400, "7d");
    CHECK(web_session_parse_ttl("12h") == 12 * 3600, "12h");
    CHECK(web_session_parse_ttl("90m") == 90 * 60, "90m");
    CHECK(web_session_parse_ttl("45s") == 45, "45s");
    CHECK(web_session_parse_ttl("1d12h") == 86400 + 12 * 3600, "1d12h");
    CHECK(web_session_parse_ttl("1d 12h") == 86400 + 12 * 3600, "1d 12h");
    CHECK(web_session_parse_ttl("365d") == WEB_SESSION_TTL_MAX_S, "clamped to max");
    CHECK(web_session_parse_ttl("99999999999999") == WEB_SESSION_TTL_MAX_S,
          "huge digits clamped");
    CHECK(web_session_parse_ttl("99999999999999d") == WEB_SESSION_TTL_MAX_S,
          "huge days clamped");
    CHECK(web_session_parse_ttl("7w") == -1, "unknown unit");
    CHECK(web_session_parse_ttl("d") == -1, "unit without number");
    CHECK(web_session_parse_ttl("7") == 7, "7 = seconds");
    CHECK(web_session_parse_ttl("1.5h") == -1, "fractions rejected");
}

static void test_sessions(void)
{
    printf("sessions\n");
    web_session_store_t st;
    uint8_t rnd[WEB_SESSION_RAND_BYTES];
    char a[WEB_SESSION_TOKEN_LEN + 1], b[WEB_SESSION_TOKEN_LEN + 1];
    time_t t0 = 1000000;

    web_session_init(&st);
    fill_rnd(rnd, 1);
    CHECK(web_session_create(&st, t0, 0, rnd, a) == -1, "ttl 0 refused");
    CHECK(web_session_create(&st, t0, 100, rnd, a) == 0, "create");
    CHECK(strlen(a) == WEB_SESSION_TOKEN_LEN, "token length");
    CHECK(web_session_valid(&st, a, t0), "valid at creation");
    CHECK(web_session_valid(&st, a, t0 + 99), "valid before expiry");
    CHECK(!web_session_valid(&st, a, t0 + 100), "expired at ttl");
    CHECK(web_session_count(&st, t0) == 0, "expired session freed");

    fill_rnd(rnd, 2);
    web_session_create(&st, t0, 100, rnd, a);
    fill_rnd(rnd, 3);
    web_session_create(&st, t0, 100, rnd, b);
    CHECK(strcmp(a, b) != 0, "different randomness, different tokens");
    CHECK(web_session_count(&st, t0) == 2, "two sessions");

    char wrong[WEB_SESSION_TOKEN_LEN + 1];
    memcpy(wrong, a, sizeof(wrong));
    wrong[10] = (wrong[10] == 'a') ? 'b' : 'a';
    CHECK(!web_session_valid(&st, wrong, t0), "one changed char rejected");
    CHECK(!web_session_valid(&st, "", t0), "empty rejected");
    CHECK(!web_session_valid(&st, "abc", t0), "short rejected");

    char upper[WEB_SESSION_TOKEN_LEN + 1];
    memcpy(upper, a, sizeof(upper));
    for (int i = 0; upper[i]; i++)
        if (upper[i] >= 'a' && upper[i] <= 'f') { upper[i] -= 32; break; }
    CHECK(!web_session_valid(&st, upper, t0), "uppercase hex rejected");

    web_session_revoke(&st, a);
    CHECK(!web_session_valid(&st, a, t0), "revoked session rejected");
    CHECK(web_session_valid(&st, b, t0), "other session kept");

    web_session_revoke_all(&st);
    CHECK(!web_session_valid(&st, b, t0), "revoke_all");
    CHECK(web_session_count(&st, t0) == 0, "store empty");

    /* Full store: the session closest to expiry is replaced. */
    char first[WEB_SESSION_TOKEN_LEN + 1], last[WEB_SESSION_TOKEN_LEN + 1];
    for (int i = 0; i < WEB_SESSION_MAX; i++) {
        fill_rnd(rnd, (uint8_t)(10 + i));
        web_session_create(&st, t0 + i, 100, rnd, i == 0 ? first : a);
    }
    CHECK(web_session_count(&st, t0 + 20) == WEB_SESSION_MAX, "store full");
    fill_rnd(rnd, 200);
    web_session_create(&st, t0 + 20, 100, rnd, last);
    CHECK(!web_session_valid(&st, first, t0 + 20), "oldest evicted");
    CHECK(web_session_valid(&st, last, t0 + 20), "new session valid");
    CHECK(web_session_valid(&st, a, t0 + 20), "newer sessions kept");
}

static void test_cookie(void)
{
    printf("cookie parsing\n");
    char tok[WEB_SESSION_TOKEN_LEN + 1];
    const char *t64 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    char hdr[256];

    snprintf(hdr, sizeof(hdr), "kerchunk_session=%s", t64);
    CHECK(web_session_cookie_token(hdr, strlen(hdr), tok) && strcmp(tok, t64) == 0,
          "single cookie");

    snprintf(hdr, sizeof(hdr), "theme=dark; kerchunk_session=%s; lang=en", t64);
    CHECK(web_session_cookie_token(hdr, strlen(hdr), tok) && strcmp(tok, t64) == 0,
          "among others");

    snprintf(hdr, sizeof(hdr), "kerchunk_session=bogus; kerchunk_session=%s", t64);
    CHECK(web_session_cookie_token(hdr, strlen(hdr), tok) && strcmp(tok, t64) == 0,
          "skips malformed duplicate");

    snprintf(hdr, sizeof(hdr), "x_kerchunk_session=%s", t64);
    CHECK(!web_session_cookie_token(hdr, strlen(hdr), tok), "suffix name not matched");

    snprintf(hdr, sizeof(hdr), "kerchunk_sessionx=%s", t64);
    CHECK(!web_session_cookie_token(hdr, strlen(hdr), tok), "prefix name not matched");

    snprintf(hdr, sizeof(hdr), "kerchunk_session=%sff", t64);
    CHECK(!web_session_cookie_token(hdr, strlen(hdr), tok), "too long rejected");

    snprintf(hdr, sizeof(hdr), "kerchunk_session=");
    CHECK(!web_session_cookie_token(hdr, strlen(hdr), tok), "empty value");

    CHECK(!web_session_cookie_token("", 0, tok), "empty header");
    CHECK(!web_session_cookie_token(";;; ", 4, tok), "separators only");

    /* Header not NUL-terminated at len */
    snprintf(hdr, sizeof(hdr), "kerchunk_session=%sGARBAGE", t64);
    size_t len = strlen("kerchunk_session=") + WEB_SESSION_TOKEN_LEN;
    CHECK(web_session_cookie_token(hdr, len, tok) && strcmp(tok, t64) == 0,
          "respects len");
}

static void test_throttle(void)
{
    printf("throttle\n");
    web_throttle_t t;
    time_t now = 5000;
    web_throttle_init(&t);

    CHECK(web_throttle_check(&t, "10.0.0.5", now) == 0, "unknown client allowed");
    for (int i = 1; i < WEB_THROTTLE_MAX_FAILS; i++)
        CHECK(web_throttle_fail(&t, "10.0.0.5", now) == 0, "below limit, no lock");
    CHECK(web_throttle_check(&t, "10.0.0.5", now) == 0, "still allowed");
    CHECK(web_throttle_fail(&t, "10.0.0.5", now) == WEB_THROTTLE_LOCK_S,
          "fifth failure locks");
    CHECK(web_throttle_check(&t, "10.0.0.5", now) == WEB_THROTTLE_LOCK_S, "locked");
    CHECK(web_throttle_check(&t, "10.0.0.5", now + 30) == WEB_THROTTLE_LOCK_S - 30,
          "remaining time");
    CHECK(web_throttle_check(&t, "10.0.0.6", now) == 0, "other client unaffected");
    CHECK(web_throttle_check(&t, "10.0.0.5", now + WEB_THROTTLE_LOCK_S) == 0,
          "lock ends");

    /* Second lockout doubles. */
    now += WEB_THROTTLE_LOCK_S;
    int lock = 0;
    for (int i = 0; i < WEB_THROTTLE_MAX_FAILS; i++)
        lock = web_throttle_fail(&t, "10.0.0.5", now);
    CHECK(lock == 2 * WEB_THROTTLE_LOCK_S, "second lockout doubles");

    /* Back-off is capped. */
    for (int k = 0; k < 10; k++) {
        now += WEB_THROTTLE_LOCK_MAX_S;
        for (int i = 0; i < WEB_THROTTLE_MAX_FAILS; i++)
            lock = web_throttle_fail(&t, "10.0.0.5", now);
    }
    CHECK(lock == WEB_THROTTLE_LOCK_MAX_S, "back-off capped");

    /* Success clears everything. */
    web_throttle_success(&t, "10.0.0.5");
    now += WEB_THROTTLE_LOCK_MAX_S;
    for (int i = 0; i < WEB_THROTTLE_MAX_FAILS; i++)
        lock = web_throttle_fail(&t, "10.0.0.5", now);
    CHECK(lock == WEB_THROTTLE_LOCK_S, "success resets back-off");

    /* Old failures are forgotten. */
    web_throttle_init(&t);
    for (int i = 0; i < WEB_THROTTLE_MAX_FAILS - 1; i++)
        web_throttle_fail(&t, "10.0.0.7", now);
    now += WEB_THROTTLE_FORGET_S;
    CHECK(web_throttle_fail(&t, "10.0.0.7", now) == 0, "stale failures forgotten");

    /* A full table still tracks new clients, and keeps locked ones. */
    web_throttle_init(&t);
    for (int i = 0; i < WEB_THROTTLE_MAX_FAILS; i++)
        web_throttle_fail(&t, "192.168.1.1", now);
    char key[48];
    for (int i = 0; i < WEB_THROTTLE_SLOTS + 10; i++) {
        snprintf(key, sizeof(key), "10.1.%d.%d", i / 256, i % 256);
        web_throttle_fail(&t, key, now + 1);
    }
    CHECK(web_throttle_check(&t, "192.168.1.1", now + 2) > 0,
          "locked client survives table pressure");
}

static void test_bearer(void)
{
    const char *key = "0123456789abcdefXYZ";
#define B(h) web_bearer_matches((h), strlen(h), key)
    CHECK(B("Bearer 0123456789abcdefXYZ") == 1, "exact bearer key matches");
    CHECK(B("bearer 0123456789abcdefXYZ") == 1, "scheme is case-insensitive");
    CHECK(B("  Bearer   0123456789abcdefXYZ  ") == 1, "surrounding spaces ignored");
    CHECK(B("Bearer 0123456789abcdefXY") == 0, "short key rejected");
    CHECK(B("Bearer 0123456789abcdefXYZZ") == 0, "long key rejected");
    CHECK(B("Bearer 0123456789abcdefXYz") == 0, "key is case-sensitive");
    CHECK(B("Basic 0123456789abcdefXYZ") == 0, "other scheme rejected");
    CHECK(B("Bearer0123456789abcdefXYZ") == 0, "missing space rejected");
    CHECK(B("Bearer ") == 0, "empty token rejected");
    CHECK(B("") == 0, "empty header rejected");
#undef B
    CHECK(web_bearer_matches("Bearer short", 12, "short") == 0,
          "configured key under the minimum never matches");
    CHECK(web_bearer_matches("Bearer ", 7, "") == 0, "empty key never matches");
    CHECK(web_bearer_matches(NULL, 0, key) == 0, "NULL header");
    /* Header not NUL-terminated: len bounds the read. */
    char buf[64];
    memcpy(buf, "Bearer 0123456789abcdefXYZ!!!!", 30);
    CHECK(web_bearer_matches(buf, 26, key) == 1, "length-bounded header");
}

int main(void)
{
    test_bearer();
    test_parse_ttl();
    test_sessions();
    test_cookie();
    test_throttle();
    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
