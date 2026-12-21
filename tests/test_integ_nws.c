/*
 * test_integ_nws.c — Integration tests for mod_nws
 *
 * Includes mod_nws.c directly. Checks that unsolicited transmissions
 * (new-alert announce, reminders, "has expired") all honour
 * auto_announce, and that *96# still reads alerts on demand.
 */

#include "test_integ_mock.h"

#include "../modules/mod_nws.c"

static int g_tts_calls;
static char g_tts_last[512];

static int count_tts(const char *text, int pri)
{
    (void)pri;
    g_tts_calls++;
    snprintf(g_tts_last, sizeof(g_tts_last), "%s", text);
    return 0;
}

static const char *ALERT_JSON =
    "{\"features\":[{\"id\":\"x\",\"properties\":{"
    "\"id\":\"urn:test:1\",\"areaDesc\":\"Somewhere\","
    "\"effective\":\"2026-01-01T00:00:00-06:00\","
    "\"expires\":\"2099-01-01T00:00:00-06:00\","
    "\"status\":\"Actual\",\"severity\":\"Severe\","
    "\"event\":\"Winter Storm Warning\","
    "\"headline\":\"Winter Storm Warning issued by NWS Test\"}}]}";

static const char *EMPTY_JSON = "{\"features\":[]}";

static void nws_reset_state(void)
{
    for (int i = 0; i < MAX_ALERTS; i++) g_alerts[i].active = 0;
    g_alert_count = 0;
    g_tts_calls = 0;
    g_tts_last[0] = '\0';
}

/* Force the one tracked alert's stored expiry into the past so the
 * next empty poll drops it. */
static void nws_expire_all(void)
{
    for (int i = 0; i < MAX_ALERTS; i++)
        if (g_alerts[i].active) g_alerts[i].expires = 1;
}

void test_integ_nws(void)
{
    kerchevt_init();
    mock_reset();
    mock_init_core();
    g_mock_core.tts_speak = count_tts;

    mod_nws.load(&g_mock_core);
    g_enabled = 1;
    g_min_severity = SEV_MODERATE;
    g_reannounce_ms = 900000;

    /* 1. auto_announce on: new alert is spoken */
    test_begin("nws: new alert announced when auto_announce on");
    nws_reset_state();
    g_auto_announce = 1;
    process_alerts(ALERT_JSON);
    test_assert(g_alert_count == 1, "alert not tracked");
    test_assert(g_tts_calls == 1, "new alert not announced");
    test_assert(strstr(g_tts_last, "Winter Storm Warning") != NULL,
                "announcement text missing event");
    test_end();

    /* 2. auto_announce on: reminder after the interval */
    test_begin("nws: reminder fires after interval when auto_announce on");
    g_tts_calls = 0;
    for (int i = 0; i < MAX_ALERTS; i++)
        if (g_alerts[i].active) g_alerts[i].last_announced = time(NULL) - 901;
    reannounce_timer_cb(NULL);
    test_assert(g_tts_calls == 1, "reminder did not fire");
    test_assert(strstr(g_tts_last, "Reminder.") != NULL, "not a reminder");
    test_end();

    /* 3. auto_announce off: nothing unsolicited for a new alert */
    test_begin("nws: new alert silent when auto_announce off");
    nws_reset_state();
    g_auto_announce = 0;
    process_alerts(ALERT_JSON);
    test_assert(g_alert_count == 1, "alert not tracked");
    test_assert(g_tts_calls == 0, "announced with auto_announce off");
    test_end();

    /* 4. auto_announce off: reminder timer stays silent */
    test_begin("nws: no reminders when auto_announce off");
    g_tts_calls = 0;
    reannounce_timer_cb(NULL);
    reannounce_timer_cb(NULL);
    test_assert(g_tts_calls == 0, "reminder spoke with auto_announce off");
    test_end();

    /* 5. turning auto_announce on later doesn't "remind" about an
     *    alert that was never announced */
    test_begin("nws: no reminder for never-announced alert");
    g_auto_announce = 1;
    g_tts_calls = 0;
    reannounce_timer_cb(NULL);
    test_assert(g_tts_calls == 0, "reminded about unannounced alert");
    g_auto_announce = 0;
    test_end();

    /* 6. *96# still reads the alert on demand */
    test_begin("nws: *96# reads alert with auto_announce off");
    g_tts_calls = 0;
    on_nws_dtmf(NULL, NULL);
    test_assert(g_tts_calls == 1, "*96# did not read alert");
    test_assert(strstr(g_tts_last, "SEVERE alert.") != NULL,
                "*96# text wrong");
    test_end();

    /* 7. expiry of an unannounced alert is silent */
    test_begin("nws: expiry silent when auto_announce off");
    g_tts_calls = 0;
    nws_expire_all();
    process_alerts(EMPTY_JSON);
    test_assert(g_alert_count == 0, "alert not removed");
    test_assert(g_tts_calls == 0, "expiry spoken with auto_announce off");
    test_end();

    /* 8. expiry of an announced alert is spoken */
    test_begin("nws: expiry announced when auto_announce on");
    nws_reset_state();
    g_auto_announce = 1;
    process_alerts(ALERT_JSON);
    g_tts_calls = 0;
    nws_expire_all();
    process_alerts(EMPTY_JSON);
    test_assert(g_alert_count == 0, "alert not removed");
    test_assert(g_tts_calls == 1, "expiry not announced");
    test_assert(strstr(g_tts_last, "has expired") != NULL,
                "expiry text wrong");
    test_end();

    mod_nws.unload();
    g_mock_core.tts_speak = NULL;
}
