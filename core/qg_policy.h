/*
 * qg_policy.h - zero-trust segmentation policy for the in-vehicle network
 *
 * Modelled on a TrustSec / SGACL matrix: every ECU belongs to a security
 * group; every group has an explicit allow-list of CAN identifiers it may
 * originate; every ECU is bound to the POSIX uid that the QNX kernel reports
 * for its process. Anything not explicitly allowed is denied.
 *
 * All lookups are O(1) over fixed-size tables, so the cost of a decision does
 * not depend on the size of the policy.
 *
 * Portable C11: no QNX headers. Unit-tested on the host.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_POLICY_H
#define QG_POLICY_H

#include <stddef.h>
#include <stdint.h>

#include "qg_sha256.h"

#define QG_MAX_GROUPS   16
#define QG_MAX_ECUS     64
#define QG_MAX_ECU_ID   255          /* ecu ids are 0..255 */
#define QG_CAN_IDS      2048         /* standard 11-bit identifiers */
#define QG_NAME_LEN     24
#define QG_UID_ANY      0xFFFFFFFFu
#define QG_POLICY_MAX_BYTES 16384    /* larger files are rejected            */

typedef struct {
    char     name[QG_NAME_LEN];
    uint16_t tag;                         /* SGT-style numeric tag          */
    uint32_t rate_hz;                     /* 0 = no group rate limit        */
    uint8_t  timing_alert;                /* timing anomalies alert, not drop */
    uint32_t allowed[QG_CAN_IDS / 32];    /* bitmap of CAN ids it may send  */
} qg_group_t;

typedef struct {
    uint16_t ecu_id;
    uint8_t  group;                       /* index into groups[]            */
    uint32_t uid;                         /* kernel-attested uid, or ANY    */
    uint32_t rate_hz;                     /* 0 = no per-ECU rate limit      */
    char     name[QG_NAME_LEN];
} qg_ecu_t;

typedef struct {
    qg_group_t groups[QG_MAX_GROUPS];
    int        ngroups;
    qg_ecu_t   ecus[QG_MAX_ECUS];
    int        necus;
    uint8_t    ecu_index[QG_MAX_ECU_ID + 1];   /* ecu_id -> slot+1, 0 = none */
    int        default_allow;                   /* 0 = deny (recommended)     */
    char       source[64];                      /* file name, informational   */
    int        has_digest;                      /* loaded from a file         */
    uint8_t    sha256[QG_SHA256_LEN];           /* digest of the file bytes   */
} qg_policy_t;

/* Parse policy text. Returns 0 on success, -1 on error with a message
 * ("line N: ...") written to err. On error the policy is left zeroed (no
 * groups, no ECUs), so a caller that ignores rc still denies everything.
 * Numbers are decimal or 0x-hex only (a leading 0 is NOT octal: "0100" is
 * rejected rather than silently read as 64). */
int qg_policy_parse(qg_policy_t *p, const char *text, char *err, size_t errlen);

/* Read and parse a policy file. The file must be a regular file of at most
 * QG_POLICY_MAX_BYTES with no NUL bytes. Its SHA-256 is recorded in p. */
int qg_policy_load_file(qg_policy_t *p, const char *path, char *err, size_t errlen);

/* Options for qg_policy_load_file_ex. */
typedef struct {
    int      strict_perms;   /* refuse files an untrusted user could modify:
                                world-writable, group-writable by a non-root
                                group, or owned by anyone but root/trusted_uid */
    uint32_t trusted_uid;    /* owner allowed besides root (the daemon's uid) */
    const uint8_t *expect_sha256;   /* NULL, or the digest the file must have */
} qg_policy_load_opts_t;

int qg_policy_load_file_ex(qg_policy_t *p, const char *path, const qg_policy_load_opts_t *o,
                           char *err, size_t errlen);

static inline const qg_ecu_t *qg_policy_find_ecu(const qg_policy_t *p, uint32_t ecu_id)
{
    if (ecu_id > QG_MAX_ECU_ID || p->ecu_index[ecu_id] == 0)
        return NULL;
    return &p->ecus[p->ecu_index[ecu_id] - 1];
}

static inline int qg_policy_id_allowed(const qg_policy_t *p, int group, uint32_t can_id)
{
    if (can_id >= QG_CAN_IDS || group < 0 || group >= p->ngroups)
        return 0;
    if (p->groups[group].allowed[can_id >> 5] & (1u << (can_id & 31)))
        return 1;
    return p->default_allow;
}

int qg_policy_find_group(const qg_policy_t *p, const char *name);

#endif /* QG_POLICY_H */
