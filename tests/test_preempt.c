/*
 * test_preempt.c — unit tests for kerchunk_preempt_tick.
 *
 * Pure-function tests: when does an incoming key-up flush the queue
 * (CW ID, TTS) in "debounced" vs "immediate" mode.
 */

#include "../include/kerchunk_preempt.h"
#include <stddef.h>

extern void test_begin(const char *name);
extern void test_assert(int cond, const char *msg);
extern void test_end(void);

static int tick(kerchunk_preempt_t *p, kerchunk_preempt_mode_t m,
                int begin, int end, int busy, int accepted)
{
    kerchunk_preempt_in_t in = {
        .tx_begin = begin, .tx_end = end,
        .queue_busy = busy, .rx_accepted = accepted,
    };
    return kerchunk_preempt_tick(p, m, &in);
}

void test_preempt(void)
{
    const kerchunk_preempt_mode_t D = KERCHUNK_PREEMPT_DEBOUNCED;
    const kerchunk_preempt_mode_t I = KERCHUNK_PREEMPT_IMMEDIATE;

    test_begin("preempt: immediate mode flushes on BEGIN");
    {
        kerchunk_preempt_t p = {0};
        test_assert(tick(&p, I, 1, 0, 1, 0) == 1, "should preempt");
        test_assert(p.pending == 0, "nothing left pending");
    }
    test_end();

    test_begin("preempt: nothing to do when queue idle");
    {
        kerchunk_preempt_t p = {0};
        test_assert(tick(&p, D, 1, 0, 0, 0) == 0, "no preempt");
        test_assert(tick(&p, I, 1, 0, 0, 1) == 0, "no preempt");
        test_assert(p.pending == 0, "not pending");
    }
    test_end();

    test_begin("preempt: debounced blip never chops the queue");
    {
        kerchunk_preempt_t p = {0};
        test_assert(tick(&p, D, 1, 0, 1, 0) == 0, "no preempt on BEGIN");
        test_assert(p.pending == 1, "should be pending");
        for (int i = 0; i < 10; i++)          /* 200 ms of COS */
            test_assert(tick(&p, D, 0, 0, 1, 0) == 0, "no preempt mid-blip");
        test_assert(tick(&p, D, 0, 1, 1, 0) == 0, "no preempt on END");
        test_assert(p.pending == 0, "pending cleared on END");
        test_assert(tick(&p, D, 0, 0, 1, 1) == 0, "no late preempt");
    }
    test_end();

    test_begin("preempt: debounced key-up flushes once repeater accepts");
    {
        kerchunk_preempt_t p = {0};
        test_assert(tick(&p, D, 1, 0, 1, 0) == 0, "wait on BEGIN");
        test_assert(tick(&p, D, 0, 0, 1, 0) == 0, "still debouncing");
        test_assert(tick(&p, D, 0, 0, 1, 1) == 1, "preempt at RECEIVING");
        test_assert(p.pending == 0, "pending cleared");
        test_assert(tick(&p, D, 0, 0, 1, 1) == 0, "only once");
    }
    test_end();

    test_begin("preempt: debounced flushes on BEGIN if already RECEIVING");
    {
        kerchunk_preempt_t p = {0};
        /* No debounce in mod_repeater, or no mod_repeater loaded
         * (gate stays open): behaves like immediate. */
        test_assert(tick(&p, D, 1, 0, 1, 1) == 1, "should preempt");
    }
    test_end();

    test_begin("preempt: pending dropped when queue finishes first");
    {
        kerchunk_preempt_t p = {0};
        tick(&p, D, 1, 0, 1, 0);
        test_assert(tick(&p, D, 0, 0, 0, 0) == 0, "queue done");
        test_assert(p.pending == 0, "pending cleared");
        test_assert(tick(&p, D, 0, 0, 1, 1) == 0,
                    "new queue audio not flushed by old key-up");
    }
    test_end();

    test_begin("preempt: NULL args are safe");
    {
        kerchunk_preempt_t p = {0};
        test_assert(kerchunk_preempt_tick(NULL, D, NULL) == 0, "NULL");
        test_assert(kerchunk_preempt_tick(&p, D, NULL) == 0, "NULL in");
    }
    test_end();
}
