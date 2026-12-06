/* bip340.h: freestanding BIP340 Schnorr signature verifier over secp256k1.
 *
 * Pure freestanding C11 (no libc, no heap allocation). Supports arbitrary-length
 * messages for both standard 32-byte BIP340 vectors and Bitcoin/Qwencoin
 * CHECKSIGFROMSTACK (graph/covenant.py).
 */
#ifndef LEANIFY_BIP340_H
#define LEANIFY_BIP340_H

#include <stddef.h>
#include <stdint.h>

#define BIP340_MAGIC 0x30343342u /* "B340" little-endian */
#define BIP340_MAX_MSG 65536u
#define BIP340_HDR_BYTES 104u /* magic(4) + msg_len(4) + pk(32) + sig(64) */

enum {
  BIP340_OK = 0,
  BIP340_ERR_PK_RANGE = 1,
  BIP340_ERR_PK_CURVE = 2,
  BIP340_ERR_R_RANGE = 3,
  BIP340_ERR_S_RANGE = 4,
  BIP340_ERR_INF = 5,
  BIP340_ERR_RX_MISMATCH = 6,
  BIP340_ERR_RY_ODD = 7,
  BIP340_ERR_INPUT = 8
};

/* Compute SHA-256(data[0..len-1]) -> out[32]. */
void bip340_sha256(const uint8_t *data, uint32_t len, uint8_t out[32]);

/* Verify a BIP340 Schnorr signature (pk: 32B x-only, sig: 64B r||s, msg: arbitrary length).
 * Returns BIP340_OK (0) iff valid, else a non-zero BIP340_ERR_* code. */
int bip340_verify(const uint8_t pk[32], const uint8_t sig[64], const uint8_t *msg, uint32_t msg_len);

/* Human-readable reason string for a BIP340_* status code. */
const char *bip340_err_name(int rc);

/* Parse a B340 binary blob (either raw [magic, msg_len, pk, sig, msg] o
 * length-prefixed [word_count, magic, msg_len, pk, sig, msg]), verify it,
 * and emit a single-line verdict bound to SHA-256(pk || sig || msg) via putc_fn.
 * Returns 0 on OK, 1 on REJECT, 2 on malformed input. */
int bip340_run_blob(const uint8_t *blob, uint32_t blob_len, void (*putc_fn)(int));

#endif /* LEANIFY_BIP340_H */
