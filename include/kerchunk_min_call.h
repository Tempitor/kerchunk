/*
 * kerchunk_min_call.h — [repeater] min_call helpers
 *
 * min_call is the shortest key-up (COR assert to COR drop) that counts
 * as a call. Shorter key-ups are still relayed, but modules that use
 * repeater qualification (use_repeater_debounce) treat them like a
 * filtered COR blip: no RX recording, no CDR row, counted as a
 * kerchunk in stats, and no initial CW ID. 0 (default) = off.
 */

#ifndef KERCHUNK_MIN_CALL_H
#define KERCHUNK_MIN_CALL_H

#include "kerchunk_config.h"
#include <stdint.h>

#define KERCHUNK_MIN_CALL_MAX_MS 10000

/* Read and clamp [repeater] min_call (ms). */
static inline int kerchunk_min_call_read(const kerchunk_config_t *cfg)
{
    int ms = kerchunk_config_get_duration_ms(cfg, "repeater", "min_call", 0);
    if (ms < 0) ms = 0;
    if (ms > KERCHUNK_MIN_CALL_MAX_MS) ms = KERCHUNK_MIN_CALL_MAX_MS;
    return ms;
}

/* 1 if a key-up from start_us to end_us is long enough to count. */
static inline int kerchunk_min_call_ok(int min_ms, uint64_t start_us,
                                       uint64_t end_us)
{
    if (min_ms <= 0) return 1;
    if (end_us <= start_us) return 0;
    return (end_us - start_us) >= (uint64_t)min_ms * 1000u;
}

#endif /* KERCHUNK_MIN_CALL_H */
