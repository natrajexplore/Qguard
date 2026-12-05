/*
 * qg_sha256.h - compact SHA-256 (FIPS 180-4) for policy attestation
 *
 * Used to fingerprint the active policy file so operators and auditors can
 * verify exactly which rule set the gateway enforces (shown in
 * /dev/qguard/stats, logged on every reload, and optionally pinned with
 * `qguardd -H <hex>` / `reload <file> sha256=<hex>`).
 *
 * Portable C11: no QNX headers. Verified against the FIPS test vectors in
 * tests/test_core.c.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_SHA256_H
#define QG_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define QG_SHA256_LEN     32
#define QG_SHA256_HEX_LEN 65          /* 64 hex digits + NUL */

typedef struct {
    uint32_t h[8];
    uint64_t nbytes;
    uint8_t  buf[64];
    size_t   used;
} qg_sha256_t;

void qg_sha256_init(qg_sha256_t *c);
void qg_sha256_update(qg_sha256_t *c, const void *data, size_t len);
void qg_sha256_final(qg_sha256_t *c, uint8_t out[QG_SHA256_LEN]);

/* One-shot convenience. */
void qg_sha256(const void *data, size_t len, uint8_t out[QG_SHA256_LEN]);

/* Lower-case hex; out must hold QG_SHA256_HEX_LEN bytes. */
void qg_sha256_hex(const uint8_t d[QG_SHA256_LEN], char out[QG_SHA256_HEX_LEN]);

/* Parse 64 hex digits (either case). Returns 0 on success, -1 otherwise. */
int qg_sha256_parse_hex(const char *hex, uint8_t out[QG_SHA256_LEN]);

/* Constant-time comparison: 1 if equal. */
int qg_sha256_equal(const uint8_t a[QG_SHA256_LEN], const uint8_t b[QG_SHA256_LEN]);

#endif /* QG_SHA256_H */
