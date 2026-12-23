/* The unmodified node kernel checks an already pinned table and exactly three
 * (seed, nonce) pairs on stdin. No nonce search, node, RPC or wallet. */
#include "qwork.h"
#include <stdio.h>

int main(int argc, char **argv) {
    qwork_table t;
    if (argc != 2 || qwork_open(argv[1], &t) != 0) return 1;
    int status = 1;
    if (t.fnv != UINT64_C(0x33a548a33925d201) ||
        t.layers != 24 || t.n != 1024 || t.m != 3584) goto done;
    for (int i = 0; i < 3; i++) {
        unsigned char seed[32], nonce[4], out[32];
        if (fread(seed, 1, 32, stdin) != 32 || fread(nonce, 1, 4, stdin) != 4) goto done;
        uint32_t value = nonce[0] | nonce[1] << 8 | nonce[2] << 16 | (uint32_t)nonce[3] << 24;
        qwork_eval(&t, seed, value, out);
        if (fwrite(out, 1, 32, stdout) != 32) goto done;
    }
    status = 0;
done:
    qwork_close(&t);
    return status;
}
