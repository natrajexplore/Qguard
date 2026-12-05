/*
 * qguard_proto.h - wire protocol between ECU processes and qguardd
 *
 * ECUs connect with name_open("qguard") and MsgSend() one qg_msg_frame_t per
 * CAN frame. qguardd replies with qg_msg_reply_t. Because QNX message passing
 * is synchronous and priority-ordered, a high-priority ECU's frame is received
 * ahead of queued low-priority frames, and qguardd runs at the sender's
 * priority while handling it (priority inheritance).
 *
 * The ecu_id field is a *claim*. qguardd never trusts it on its own: the uid
 * and pid used for authorization come from the kernel (ConnectClientInfo and
 * the MsgReceive info structure), not from this message.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QGUARD_PROTO_H
#define QGUARD_PROTO_H

#include <stdint.h>
#include <sys/iomsg.h>

#define QG_SERVICE_NAME   "qguard"
#define QG_PROTO_VERSION  1

/* Private message types must sit above the system I/O range. */
#define QG_MSG_FRAME      (_IO_MAX + 0x51)

typedef struct {
    uint16_t type;          /* QG_MSG_FRAME            */
    uint16_t version;       /* QG_PROTO_VERSION        */
    uint16_t ecu_id;        /* claimed identity        */
    uint16_t can_id;        /* 11-bit identifier       */
    uint8_t  dlc;
    uint8_t  reserved[3];
    uint8_t  data[8];
    uint32_t seq;
    uint64_t tx_ns;         /* CLOCK_MONOTONIC at send */
} qg_msg_frame_t;

typedef struct {
    int32_t  action;        /* qg_action_t             */
    int32_t  reason;        /* qg_reason_t             */
    uint64_t gw_ns;         /* send -> verdict, in ns  */
} qg_msg_reply_t;

#endif /* QGUARD_PROTO_H */
