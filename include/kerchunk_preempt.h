/*
 * kerchunk_preempt.h — when an incoming key-up may cut off queued audio
 *
 * A pure decision function, called once per main-loop tick. It says
 * whether the outbound queue (CW ID, TTS, announcements) should be
 * flushed now because a local user keyed up.
 *
 * "immediate" mode is the original behaviour: preempt on the first
 * tick the fused TX-activity detector reports BEGIN.
 *
 * "debounced" mode waits until mod_repeater accepts the key-up
 * (state RECEIVING, i.e. it passed cor_debounce or rekey_debounce).
 * A COS blip that the repeater filters out no longer chops a CW ID
 * half way and forces mod_cwid to queue the whole ID again. With
 * software relay the COS bit is read while we transmit, so this also
 * covers the receiver briefly hearing our own CW ID.
 */

#ifndef KERCHUNK_PREEMPT_H
#define KERCHUNK_PREEMPT_H

typedef enum {
    KERCHUNK_PREEMPT_DEBOUNCED = 0,   /* default */
    KERCHUNK_PREEMPT_IMMEDIATE = 1,
} kerchunk_preempt_mode_t;

typedef struct {
    int pending;   /* key-up seen while queue busy, waiting for RECEIVING */
} kerchunk_preempt_t;

typedef struct {
    int tx_begin;    /* fused detector fired BEGIN this tick */
    int tx_end;      /* fused detector fired END this tick */
    int queue_busy;  /* queue is draining or has items */
    int rx_accepted; /* mod_repeater is RECEIVING (or no repeater state yet) */
} kerchunk_preempt_in_t;

/* Returns 1 when the caller should flush the queue this tick. */
int kerchunk_preempt_tick(kerchunk_preempt_t *p,
                          kerchunk_preempt_mode_t mode,
                          const kerchunk_preempt_in_t *in);

#endif /* KERCHUNK_PREEMPT_H */
