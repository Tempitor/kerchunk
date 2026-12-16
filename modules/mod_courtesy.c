/*
 * mod_courtesy.c — Courtesy tones
 *
 * Plays a short tone when COR drops (user unkeys).
 * Can be caller-specific if caller is identified.
 */

#include "kerchunk.h"
#include "kerchunk_module.h"
#include "kerchunk_log.h"
#include "kerchunk_queue.h"   /* kerchunk_queue_add_tone_src — source tag */
#include <stdio.h>
#include <string.h>
#include <time.h>

static uint64_t courtesy_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

#define LOG_MOD "courtesy"

static kerchunk_core_t *g_core;

/* Repeater-state qualification ([courtesy] use_repeater_debounce, default on).
 * A COR cycle only counts if mod_repeater entered RECEIVING during it
 * (passed cor_debounce / rekey_debounce). Short COR blips are ignored.
 * Values match kerchunk_rx_state_name(): 1 = RECEIVING. */
#define RPTQ_RX_RECEIVING 1
static int  g_use_rpt_debounce = 1;
static int  g_rx_state;      /* last mod_repeater state seen */
static int  g_rx_qualified;  /* RECEIVING seen during this COR cycle */
static int  g_rx_seen;       /* mod_repeater has reported a state */

static void on_rx_state_change(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    g_rx_seen  = 1;
    g_rx_state = evt->state.new_state;
    if (g_rx_state == RPTQ_RX_RECEIVING)
        g_rx_qualified = 1;
}

/* Call at COR assert: mod_repeater may already be in RECEIVING. */
static void begin_rx_qualify(void)
{
    g_rx_qualified = (g_rx_state == RPTQ_RX_RECEIVING);
}

/* Call at COR drop: 1 if this cycle should count; resets the flag. */
static int take_rx_qualified(void)
{
    int q = g_rx_qualified;
    g_rx_qualified = 0;
    /* No mod_repeater loaded: nothing to qualify against. */
    return !g_use_rpt_debounce || !g_rx_seen || q;
}

static void read_rpt_debounce_cfg(const kerchunk_config_t *cfg)
{
    const char *v = kerchunk_config_get(cfg, "courtesy", "use_repeater_debounce");
    g_use_rpt_debounce = !(v && strcmp(v, "off") == 0);
}

static int g_enabled = 1;          /* master enable (default on for compat) */

/* Default courtesy tone: 800 Hz, 100ms */
static int g_default_freq = 800;
static int g_default_dur  = 100;
static int16_t g_default_amp = 4000;
static int g_queue_courtesy = 0;  /* Also play after queue playback */

/* Current caller info (set by CALLER_IDENTIFIED) */
static int g_caller_id = 0;
static uint64_t g_last_courtesy_us;  /* timestamp of last courtesy queue */

/* Tag the courtesy tone's queue item with source "courtesy" so other
 * modules (notably mod_recorder) can recognise and skip it. Without
 * this tag the recorder would catch every courtesy tone as its own
 * spurious TX recording right after a real transmission. */
static void queue_tone(const char *reason)
{
    if (!g_enabled) return;
    kerchunk_queue_add_silence_src(50, KERCHUNK_PRI_NORMAL, "courtesy");
    kerchunk_queue_add_tone_src(g_default_freq, g_default_dur, g_default_amp,
                                KERCHUNK_PRI_NORMAL, "courtesy");
    g_last_courtesy_us = courtesy_now_us();
    g_core->log(KERCHUNK_LOG_DEBUG, LOG_MOD, "courtesy tone queued (%s)", reason);

    kerchevt_t ae = { .type = KERCHEVT_ANNOUNCEMENT,
        .announcement = { .source = "courtesy", .description = reason } };
    kerchevt_fire(&ae);
}

static void on_cor_assert(const kerchevt_t *evt, void *ud)
{
    (void)evt; (void)ud;
    begin_rx_qualify();
}

static void on_cor_drop(const kerchevt_t *evt, void *ud)
{
    (void)evt; (void)ud;
    /* No courtesy tone (or announcement event) for a COR blip that the
     * repeater filtered out — it would key the transmitter for nothing. */
    if (!take_rx_qualified()) return;
    queue_tone(g_caller_id ? "cor_drop, caller" : "cor_drop");
}

static void on_link_rx_drop(const kerchevt_t *evt, void *ud)
{
    (void)evt; (void)ud;
    /* Remote audio finished playing through the local TX. Same UX
     * affordance as a local unkey — confirms end-of-transmission to
     * the listener. */
    queue_tone("link_rx_drop");
}

static void on_vcor_drop(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    /* Virtual COR drop — PoC client unkey, web PTT release, phone
     * hangup. mod_poc passes its audio with QUEUE_FLAG_NO_TAIL so
     * the queue_complete path won't fire courtesy; we have to do
     * it explicitly here. */
    char reason[64];
    snprintf(reason, sizeof(reason), "vcor_drop:%s",
             (evt->vcor.source && evt->vcor.source[0]) ? evt->vcor.source : "?");
    queue_tone(reason);
}

static void on_queue_complete(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    /* Prevent chaining: if the queue contained ONLY our courtesy tone
     * (no other audio between queue and complete), skip. The tone is
     * 50ms silence + 100ms tone = ~150ms. If QUEUE_COMPLETE fires
     * within 500ms of queuing, it was just our tone — don't re-queue. */
    if (g_last_courtesy_us > 0) {
        uint64_t elapsed_us = evt->timestamp_us - g_last_courtesy_us;
        if (elapsed_us < 500000) {  /* 500ms */
            g_last_courtesy_us = 0;
            return;
        }
    }
    g_last_courtesy_us = 0;
    if (g_queue_courtesy && !(kerchunk_queue_drain_flags() & QUEUE_FLAG_NO_TAIL))
        queue_tone("queue_complete");
}

static void on_caller_identified(const kerchevt_t *evt, void *ud)
{
    (void)ud;
    g_caller_id = evt->caller.user_id;
}

static void on_caller_cleared(const kerchevt_t *evt, void *ud)
{
    (void)evt; (void)ud;
    g_caller_id = 0;
}

static int courtesy_load(kerchunk_core_t *core)
{
    g_core = core;
    core->subscribe(KERCHEVT_COR_ASSERT, on_cor_assert, NULL);
    core->subscribe(KERCHEVT_COR_DROP, on_cor_drop, NULL);
    core->subscribe(KERCHEVT_RX_STATE_CHANGE, on_rx_state_change, NULL);
    core->subscribe(KERCHEVT_LINK_RX_DROP, on_link_rx_drop, NULL);
    core->subscribe(KERCHEVT_VCOR_DROP, on_vcor_drop, NULL);
    core->subscribe(KERCHEVT_QUEUE_COMPLETE, on_queue_complete, NULL);
    core->subscribe(KERCHEVT_CALLER_IDENTIFIED, on_caller_identified, NULL);
    core->subscribe(KERCHEVT_CALLER_CLEARED, on_caller_cleared, NULL);
    return 0;
}

static int courtesy_configure(const kerchunk_config_t *cfg)
{
    read_rpt_debounce_cfg(cfg);
    const char *en = kerchunk_config_get(cfg, "courtesy", "enabled");
    g_enabled = (!en || strcmp(en, "off") != 0);  /* default on, "off" disables */

    g_default_freq = kerchunk_config_get_int(cfg, "courtesy", "freq", 800);
    g_default_dur  = kerchunk_config_get_duration_ms(cfg, "courtesy", "duration", 100);
    g_default_amp  = (int16_t)kerchunk_config_get_int(cfg, "courtesy", "amplitude", 4000);

    const char *qc = kerchunk_config_get(cfg, "courtesy", "queue_courtesy");
    g_queue_courtesy = (qc && strcmp(qc, "on") == 0);

    g_core->log(KERCHUNK_LOG_INFO, LOG_MOD, "courtesy tone %s (%d Hz, %d ms)",
                g_enabled ? "enabled" : "disabled", g_default_freq, g_default_dur);
    return 0;
}

static void courtesy_unload(void)
{
    g_core->unsubscribe(KERCHEVT_COR_ASSERT, on_cor_assert);
    g_core->unsubscribe(KERCHEVT_COR_DROP, on_cor_drop);
    g_core->unsubscribe(KERCHEVT_RX_STATE_CHANGE, on_rx_state_change);
    g_core->unsubscribe(KERCHEVT_LINK_RX_DROP, on_link_rx_drop);
    g_core->unsubscribe(KERCHEVT_VCOR_DROP, on_vcor_drop);
    g_core->unsubscribe(KERCHEVT_QUEUE_COMPLETE, on_queue_complete);
    g_core->unsubscribe(KERCHEVT_CALLER_IDENTIFIED, on_caller_identified);
    g_core->unsubscribe(KERCHEVT_CALLER_CLEARED, on_caller_cleared);
}

static kerchunk_module_def_t mod_courtesy = {
    .name        = "mod_courtesy",
    .version     = "1.0.0",
    .description = "Courtesy tones",
    .load        = courtesy_load,
    .configure   = courtesy_configure,
    .unload      = courtesy_unload,
};

KERCHUNK_MODULE_DEFINE(mod_courtesy);
