/*
 * qg_payload.h - payload layout used by the ECU simulator (portable, so the
 * host scenario test replays exactly what ecu_sim sends on the target).
 *
 * byte0      rolling 4-bit counter
 * byte1      slowly varying signal, 10..70, 4 s period
 * byte2..n-2 id-specific constants
 * byte n-1   4-bit checksum over counter and signal high nibble
 *            (an AUTOSAR E2E-style layout)
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_PAYLOAD_H
#define QG_PAYLOAD_H

#include <math.h>
#include <stdint.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static inline void qg_sim_payload(uint8_t *d, int dlc, uint32_t can_id, uint32_t seq, double t_s)
{
    for (int i = 0; i < dlc; i++) {
        uint8_t b;
        if (i == 0)
            b = (uint8_t)(seq & 0x0F);
        else if (i == 1)
            b = (uint8_t)(40.0 + 30.0 * sin(2.0 * M_PI * t_s / 4.0));
        else if (i == dlc - 1)
            b = (uint8_t)((d[0] ^ (d[1] >> 4)) & 0x0F);
        else
            b = (uint8_t)(0x40 | ((can_id >> i) & 0x3F));
        d[i] = b;
    }
}

#endif /* QG_PAYLOAD_H */
