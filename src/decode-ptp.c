/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author Sami Ben Mariem
 *
 * Decoder for PTP (IEEE 1588) messages, Ethernet type 0x88f7, as the
 * power profile of IEC 61850-9-3 and IEEE C37.238 sends them.
 *
 * The header is checked here. The body and the TLVs are checked by the
 * Rust PTP parser, which the logger uses as well.
 */

#include "suricata-common.h"
#include "decode.h"
#include "decode-ptp.h"
#include "decode-events.h"
#include "rust.h"

#include "util-unittest.h"

int DecodePTP(ThreadVars *tv, DecodeThreadVars *dtv, Packet *p, const uint8_t *pkt, uint32_t len)
{
    StatsCounterIncr(&tv->stats, dtv->counter_ptp);

    if (unlikely(len < PTP_HEADER_LEN)) {
        ENGINE_SET_INVALID_EVENT(p, PTP_PKT_TOO_SMALL);
        return TM_ECODE_FAILED;
    }

    if (!PacketIncreaseCheckLayers(p)) {
        return TM_ECODE_FAILED;
    }

    /* The messageLength covers the header, the body and the TLVs.
     * Ethernet padding may follow it. */
    const uint16_t ptp_len = SCNtohs(((const PTPHdr *)pkt)->length);
    if (ptp_len < PTP_HEADER_LEN || ptp_len > len) {
        ENGINE_SET_INVALID_EVENT(p, PTP_INVALID_LENGTH);
        return TM_ECODE_FAILED;
    }

    PacketSetPTP(p, pkt);

    switch (SCPtpCheckMessage(pkt, ptp_len)) {
        case PTP_CHECK_OK:
            break;
        case PTP_CHECK_UNSUPPORTED_VERSION:
            ENGINE_SET_EVENT(p, PTP_UNSUPPORTED_VERSION);
            break;
        case PTP_CHECK_UNKNOWN_MESSAGE_TYPE:
            ENGINE_SET_EVENT(p, PTP_UNKNOWN_MESSAGE_TYPE);
            break;
        default:
            ENGINE_SET_INVALID_EVENT(p, PTP_INVALID_MESSAGE);
            break;
    }

    return TM_ECODE_OK;
}

#ifdef UNITTESTS

/** Ethernet header and an Announce of a GNSS grandmaster: domain 0,
 *  priority1 128, clockClass 6, sequenceId 1. */
static uint8_t ptp_announce[] = {
    /* destination, source, type */
    0x01, 0x1b, 0x19, 0x00, 0x00, 0x00, 0x00, 0x1b, 0x19, 0x00, 0x00, 0x01, 0x88, 0xf7,
    /* messageType 0xb, version 2, messageLength 64, domain 0, flags */
    0x0b, 0x02, 0x00, 0x40, 0x00, 0x00, 0x00, 0x08,
    /* correctionField, messageTypeSpecific */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* sourcePortIdentity, sequenceId, controlField, logMessageInterval */
    0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x05, 0x00,
    /* originTimestamp, currentUtcOffset 37, reserved */
    0x00, 0x00, 0x6b, 0x25, 0x4c, 0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00,
    /* priority1, clockClass, clockAccuracy, offsetScaledLogVariance,
     * priority2 */
    0x80, 0x06, 0x21, 0x4e, 0x5d, 0x80,
    /* grandmasterIdentity, stepsRemoved, timeSource GNSS */
    0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20
};

#define PTP_TEST_TYPE_OFFSET    14
#define PTP_TEST_VERSION_OFFSET 15
#define PTP_TEST_LENGTH_OFFSET  17

static int DecodePTPFrame(uint8_t *frame, uint32_t len, Packet **out)
{
    Packet *p = PacketGetFromAlloc();
    if (p == NULL)
        return -1;
    ThreadVars tv;
    DecodeThreadVars dtv;
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&dtv, 0, sizeof(DecodeThreadVars));
    int r = DecodeEthernet(&tv, &dtv, p, frame, len);
    *out = p;
    return r;
}

/** \test a valid Announce, with Ethernet padding after it */
static int DecodePTPTest01(void)
{
    uint8_t frame[sizeof(ptp_announce) + 4];
    memset(frame, 0, sizeof(frame));
    memcpy(frame, ptp_announce, sizeof(ptp_announce));
    Packet *p = NULL;
    FAIL_IF(DecodePTPFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsPTP(p));
    const PTPHdr *ptph = PacketGetPTP(p);
    FAIL_IF(PTPGetMessageType(ptph) != PTP_MSG_ANNOUNCE);
    FAIL_IF(SCNtohs(ptph->sequence_id) != 1);
    const PTPAnnounce *ann = PTPGetAnnounce(ptph);
    FAIL_IF_NULL(ann);
    FAIL_IF(ann->priority1 != 128);
    FAIL_IF(ann->clock_class != 6);
    FAIL_IF(ann->time_source != 0x20);
    FAIL_IF(p->events.cnt != 0);
    PacketFree(p);
    PASS;
}

/** \test a frame shorter than the header */
static int DecodePTPTest02(void)
{
    Packet *p = NULL;
    (void)DecodePTPFrame(ptp_announce, ETHERNET_HEADER_LEN + 20, &p);
    FAIL_IF_NULL(p);
    FAIL_IF(PacketIsPTP(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, PTP_PKT_TOO_SMALL));
    PacketFree(p);
    PASS;
}

/** \test a messageLength past the end of the packet, then one smaller
 *        than the header */
static int DecodePTPTest03(void)
{
    uint8_t frame[sizeof(ptp_announce)];
    memcpy(frame, ptp_announce, sizeof(frame));
    frame[PTP_TEST_LENGTH_OFFSET] = 0xff;
    Packet *p = NULL;
    (void)DecodePTPFrame(frame, sizeof(frame), &p);
    FAIL_IF_NULL(p);
    FAIL_IF(PacketIsPTP(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, PTP_INVALID_LENGTH));
    PacketFree(p);

    frame[PTP_TEST_LENGTH_OFFSET] = 20;
    p = NULL;
    (void)DecodePTPFrame(frame, sizeof(frame), &p);
    FAIL_IF_NULL(p);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, PTP_INVALID_LENGTH));
    PacketFree(p);
    PASS;
}

/** \test an Announce cut short, a version 1 message and a reserved type */
static int DecodePTPTest04(void)
{
    uint8_t frame[sizeof(ptp_announce)];
    memcpy(frame, ptp_announce, sizeof(frame));
    frame[PTP_TEST_LENGTH_OFFSET] = 44;
    Packet *p = NULL;
    FAIL_IF(DecodePTPFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsPTP(p));
    FAIL_IF_NOT(PTPGetAnnounce(PacketGetPTP(p)) == NULL);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, PTP_INVALID_MESSAGE));
    PacketFree(p);

    memcpy(frame, ptp_announce, sizeof(frame));
    frame[PTP_TEST_VERSION_OFFSET] = 0x01;
    p = NULL;
    FAIL_IF(DecodePTPFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, PTP_UNSUPPORTED_VERSION));
    PacketFree(p);

    memcpy(frame, ptp_announce, sizeof(frame));
    frame[PTP_TEST_TYPE_OFFSET] = 0x05;
    p = NULL;
    FAIL_IF(DecodePTPFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, PTP_UNKNOWN_MESSAGE_TYPE));
    PacketFree(p);
    PASS;
}

#endif /* UNITTESTS */

void DecodePTPRegisterTests(void)
{
#ifdef UNITTESTS
    UtRegisterTest("DecodePTPTest01", DecodePTPTest01);
    UtRegisterTest("DecodePTPTest02", DecodePTPTest02);
    UtRegisterTest("DecodePTPTest03", DecodePTPTest03);
    UtRegisterTest("DecodePTPTest04", DecodePTPTest04);
#endif /* UNITTESTS */
}
