/* Three fixed historical headers. Reuse a single layer between all three.
 * build.py takes the three .inc files verbatim from the pinned node kernel. */
#include "qwork.h"
#include "kernel.inc"

enum { n = 1024, m = 3584, samples = 3 };
static int16_t weights[3 * n * m];
static int16_t states[samples][n + m];
static int32_t scratch[2 * m + n];
static unsigned char io[32];

int16_t *buffer(void) { return weights; }

void start(unsigned sample, uint32_t nonce) {
    if (sample >= samples) __builtin_trap();
    /* The input seed occupies the first 32 bytes before layer 0 arrives. */
    qwork_expand((unsigned char *)weights, nonce, states[sample], n);
}

void layer(void) {
    const int16_t *G = weights, *U = G + n * m, *D = U + n * m;
    int32_t *g = scratch, *u = g + m, *d = u + m;
    for (int i = 0; i < samples; i++) {
        int16_t *x = states[i], *a = x + n;
#include "layer.inc"
    }
}

unsigned char *finish(unsigned sample) {
    if (sample >= samples) __builtin_trap();
    int16_t *x = states[sample];
    unsigned char *out = io;
    for (int i = 0; i < 32; i++) out[i] = 0;
#include "fold.inc"
    return out;
}
