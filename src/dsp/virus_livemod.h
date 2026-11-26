/* virus_livemod.h -- where the sound has Filter 1's cutoff now (Pung's
 * live_mod), for the Virus A, B and C firmware.
 *
 * Measured with src/tools/osirus_scan.cpp (target osirus_scan, never shipped), the
 * method of Pung's OsTIrus (native/ostirus, docs/NATIVE-MODULES.md):
 *
 * Virus A, B and C. The DSP program works out each voice's Filter 1 cutoff
 * (knob, key follow, filter envelope, LFOs, matrix) a voice at a time and
 * stores it in a scratch word the next voice overwrites, with the TI's own
 * instruction, `mac y0,x0,b  a,y:>ADDR`; the voice's record is in r0 (A, B:
 * $0F + $2D k; C: $16 + $2D k). Read from outside, the word is the voice
 * processed last, not the newest: a stub of ours in program memory the
 * firmware leaves free ($1F000) runs in place of the store and also writes
 * each (value, voice) pair into a ring at Y:$1E000 (memory below $20000 is
 * the emulator's own, not the firmware's). Every filter mode goes through that
 * store (the C's other site, P:$2A45F, is never run in a single). The value is
 * the knob's own law, 60 a step from a base, measured settled at note 60:
 * A 924 + 60 k (fully open, 7935, from knob 117), B and C 256 + 60 k to knob
 * 126 and 7935 at 127.
 */
#pragma once
#include <cmath>
#include <cstdint>

namespace vlive {

enum { MODEL_A = 0, MODEL_B = 1, MODEL_C = 2, MODEL_NONE = -1 };

/* the store and its target, the value's base, the voices' first record */
struct HookModel {
    uint32_t site;   /* P: the store, two words */
    uint32_t addr;   /* its target, Y:ADDR (the store's second word) */
    int base;        /* the value at knob 0 */
    uint32_t voice0; /* r0 of the first voice ($2D a voice) */
};
static const HookModel HOOK[3] = {
    {0x027bd8, 0x02ddc6, 924, 0x0f}, /* A */
    {0x03b8d8, 0x02e972, 256, 0x0f}, /* B */
    {0x03b6eb, 0x02db12, 256, 0x16}, /* C */
};
static const uint32_t ORIG0 = 0x5e70da;            /* mac y0,x0,b  a,y:>ADDR (first word) */
static const uint32_t STUB = 0x1f000;
static const uint32_t JSR[2] = {0x0bf080, STUB};   /* jsr >$1f000 */
static const uint32_t PTR = 0x1dff2;               /* Y: the ring's write pointer (r7 at -2, m7 at -1, the SR at +3) */
static const uint32_t RING = 0x1e000, WORDS = 0x2000; /* Y: (value, voice) pairs */
static const int VMAX = 7935;                      /* fully open */

/* the stub (OsTIrus's, as measured there: interrupts masked while r7 and m7
 * are borrowed, the SR given back before the moved instruction, the address
 * unit's pipeline waited out); `addr` the moved store's target */
static const unsigned STUB_LEN = 33;
static inline void stub(uint32_t *code, uint32_t addr) {
    const uint32_t c[] = {
        0x057079, 0x01dff5,           /* move sr,y:>$1dff5 */
        0x0003f8,                     /* ori #$3,mr          interrupts masked */
        0x000000, 0x000000, 0x000000, /* nop x3 */
        0x6f7000, 0x01dff0,           /* move r7,y:>$1dff0 */
        0x057067, 0x01dff1,           /* move m7,y:>$1dff1 */
        0x6ff000, 0x01dff2,           /* move y:>$1dff2,r7   the ring's pointer */
        0x05f427, 0x001fff,           /* move #>$1fff,m7     modulo $2000 */
        0x000000, 0x000000,           /* nop x2              (the address unit's pipeline) */
        0x5e5f00,                     /* move a,y:(r7)+      the cutoff */
        0x685f00,                     /* move r0,y:(r7)+     the voice */
        0x6f7000, 0x01dff2,           /* move r7,y:>$1dff2 */
        0x05f067, 0x01dff1,           /* move y:>$1dff1,m7 */
        0x6ff000, 0x01dff0,           /* move y:>$1dff0,r7 */
        0x000000, 0x000000,           /* nop x2 */
        0x05f079, 0x01dff5,           /* move y:>$1dff5,sr */
        0x000000, 0x000000,           /* nop x2 */
        ORIG0, addr,                  /* mac y0,x0,b  a,y:>ADDR   the instruction the jsr stands in for */
        0x00000c};                    /* rts */
    static_assert(sizeof(c) / sizeof(c[0]) == STUB_LEN, "the stub's length");
    for (unsigned i = 0; i < STUB_LEN; i++) code[i] = c[i];
}

/* a voice's record (r0) */
static inline bool is_voice(int model, uint32_t r0) {
    const uint32_t v0 = HOOK[model].voice0;
    return r0 >= v0 && r0 < v0 + 0x2d * 64 && (r0 - v0) % 0x2d == 0;
}

/* a value in knob units (0..127): 60 a step from the base; on the B and C
 * the last step, 126 to 127, runs to fully open */
static inline float hook_knob(int model, int32_t v) {
    const int base = HOOK[model].base, k126 = base + 60 * 126;
    float k;
    if (model != MODEL_A && v > k126) k = 126.0f + float(v - k126) / float(VMAX - k126);
    else k = float(v - base) / 60.0f;
    return k < 0 ? 0 : (k > 127 ? 127 : k);
}

} // namespace vlive
