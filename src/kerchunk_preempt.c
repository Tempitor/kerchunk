/*
 * kerchunk_preempt.c — queue preemption decision (see kerchunk_preempt.h)
 */

#include "kerchunk_preempt.h"
#include <stddef.h>

int kerchunk_preempt_tick(kerchunk_preempt_t *p,
                          kerchunk_preempt_mode_t mode,
                          const kerchunk_preempt_in_t *in)
{
    if (!p || !in) return 0;

    if (in->tx_end) {
        /* Key-up ended before the repeater accepted it: let the
         * queued audio finish untouched. */
        p->pending = 0;
        return 0;
    }

    if (in->tx_begin) {
        p->pending = 0;
        if (!in->queue_busy)
            return 0;
        if (mode == KERCHUNK_PREEMPT_IMMEDIATE || in->rx_accepted)
            return 1;
        p->pending = 1;
        return 0;
    }

    if (p->pending) {
        if (!in->queue_busy) {
            p->pending = 0;          /* queue finished on its own */
            return 0;
        }
        if (in->rx_accepted) {
            p->pending = 0;
            return 1;
        }
    }
    return 0;
}
