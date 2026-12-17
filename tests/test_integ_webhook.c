/*
 * test_integ_webhook.c — Integration tests for mod_webhook
 *
 * Tests: [webhook] sources filter for announcement events (parsing,
 *        allow-list, empty = all, non-announcement events unaffected).
 *
 * The worker thread is not started: events are checked by what lands
 * in the outbound queue.
 */

#include "test_integ_mock.h"

/* Pull in the module source */
#include "../modules/mod_webhook.c"

static void fire_announcement(const char *source)
{
    kerchevt_t e = {
        .type = KERCHEVT_ANNOUNCEMENT,
        .announcement = { .source = source, .description = "test" },
    };
    kerchevt_fire(&e);
}

static void webhook_test_reset(const char *events, const char *sources)
{
    unsubscribe_all();
    pthread_mutex_lock(&g_queue_mutex);
    g_queue_head = g_queue_tail = g_queue_count = 0;
    pthread_mutex_unlock(&g_queue_mutex);
    g_total_filtered = 0;
    g_enabled = 1;
    g_worker_tid = 0;   /* pretend the worker runs; nothing drains */
    subscribe_events(events);
    parse_sources(sources);
}

void test_integ_webhook(void)
{
    kerchevt_init();
    mock_reset();
    mock_init_core();
    mod_webhook.load(&g_mock_core);

    /* 1. Parsing trims spaces and skips empty entries */
    test_begin("webhook: sources list parsed");
    parse_sources(" asr , nws,,time ");
    test_assert(g_source_count == 3, "expected 3 sources");
    test_assert(strcmp(g_sources[0], "asr") == 0, "source 0 not 'asr'");
    test_assert(strcmp(g_sources[1], "nws") == 0, "source 1 not 'nws'");
    test_assert(strcmp(g_sources[2], "time") == 0, "source 2 not 'time'");
    parse_sources(NULL);
    test_assert(g_source_count == 0, "NULL must clear the list");
    test_end();

    /* 2. Empty sources = every announcement is sent (old behaviour) */
    test_begin("webhook: no sources sends all announcements");
    webhook_test_reset("announcement", "");
    fire_announcement("asr");
    fire_announcement("cwid");
    fire_announcement("weather");
    test_assert(g_queue_count == 3, "all 3 announcements should queue");
    test_assert(g_total_filtered == 0, "nothing should be filtered");
    test_end();

    /* 3. sources = asr keeps only transcripts */
    test_begin("webhook: sources=asr filters other announcements");
    webhook_test_reset("announcement", "asr");
    fire_announcement("cwid");
    fire_announcement("asr");
    fire_announcement("time");
    fire_announcement(NULL);
    test_assert(g_queue_count == 1, "only the asr announcement should queue");
    test_assert(g_total_filtered == 3, "3 announcements should be filtered");
    test_assert(strstr(g_queue[0], "\"asr\"") != NULL,
                "queued payload should be the asr announcement");
    test_end();

    /* 4. Non-announcement events are never filtered */
    test_begin("webhook: sources does not filter other events");
    webhook_test_reset("cor_assert,announcement", "asr");
    mock_fire_simple(KERCHEVT_COR_ASSERT);
    fire_announcement("nws");
    test_assert(g_queue_count == 1, "cor_assert should queue");
    test_assert(g_total_filtered == 1, "nws announcement should be filtered");
    test_end();

    /* 5. Several sources */
    test_begin("webhook: multiple sources allowed");
    webhook_test_reset("announcement", "asr,nws");
    fire_announcement("nws");
    fire_announcement("asr");
    fire_announcement("weather");
    test_assert(g_queue_count == 2, "asr and nws should queue");
    test_assert(g_total_filtered == 1, "weather should be filtered");
    test_end();

    unsubscribe_all();
    g_enabled = 0;
    g_worker_tid = -1;
    g_source_count = 0;
    kerchevt_shutdown();
}
