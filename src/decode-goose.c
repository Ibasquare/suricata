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
 * Decoder for IEC 61850-8-1 GOOSE, Ethernet type 0x88b8.
 *
 * The header is checked here. The BER encoded PDU is checked by the
 * Rust GOOSE parser, which the logger and the keywords use as well.
 */

#include "suricata-common.h"
#include "decode.h"
#include "decode-goose.h"
#include "decode-events.h"
#include "rust.h"

#include "util-unittest.h"

int DecodeGOOSE(ThreadVars *tv, DecodeThreadVars *dtv, Packet *p, const uint8_t *pkt, uint32_t len)
{
    StatsCounterIncr(&tv->stats, dtv->counter_goose);

    if (unlikely(len < GOOSE_HEADER_LEN)) {
        ENGINE_SET_INVALID_EVENT(p, GOOSE_PKT_TOO_SMALL);
        return TM_ECODE_FAILED;
    }

    if (!PacketIncreaseCheckLayers(p)) {
        return TM_ECODE_FAILED;
    }

    /* The Length covers the header and the PDU. Ethernet padding may
     * follow it. */
    const uint16_t goose_len = SCNtohs(((const GOOSEHdr *)pkt)->length);
    if (goose_len < GOOSE_HEADER_LEN || goose_len > len) {
        ENGINE_SET_INVALID_EVENT(p, GOOSE_INVALID_LENGTH);
        return TM_ECODE_FAILED;
    }

    PacketSetGOOSE(p, pkt);

    switch (SCGooseCheckPdu(pkt + GOOSE_HEADER_LEN, goose_len - GOOSE_HEADER_LEN)) {
        case GOOSE_CHECK_OK:
            break;
        case GOOSE_CHECK_UNSUPPORTED_PDU:
            ENGINE_SET_EVENT(p, GOOSE_UNSUPPORTED_PDU);
            break;
        case GOOSE_CHECK_ENTRIES_MISMATCH:
            ENGINE_SET_EVENT(p, GOOSE_DATASET_ENTRIES_MISMATCH);
            break;
        default:
            ENGINE_SET_INVALID_EVENT(p, GOOSE_INVALID_PDU);
            break;
    }

    return TM_ECODE_OK;
}

#ifdef UNITTESTS

/** Ethernet header and a GOOSE frame with three values in its data set. */
static uint8_t goose_frame[] = {
    /* destination, source, type */
    0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01, 0x02, 0x30, 0xa7, 0x00, 0x00, 0x01, 0x88, 0xb8,
    /* APPID 0x1001, Length 117, Reserved 1 and 2 */
    0x10, 0x01, 0x00, 0x75, 0x00, 0x00, 0x00, 0x00,
    /* goosePdu */
    0x61, 0x6b,
    /* gocbRef */
    0x80, 0x16, 'I', 'E', 'D', '1', 'C', 'T', 'R', 'L', '/', 'L', 'L', 'N', '0', '$', 'G', 'O', '$',
    'g', 'c', 'b', '0', '1',
    /* timeAllowedtoLive */
    0x81, 0x02, 0x07, 0xd0,
    /* datSet */
    0x82, 0x15, 'I', 'E', 'D', '1', 'C', 'T', 'R', 'L', '/', 'L', 'L', 'N', '0', '$', 'D', 'S', '_',
    'T', 'r', 'i', 'p',
    /* goID */
    0x83, 0x09, 'I', 'E', 'D', '1', '_', 'T', 'r', 'i', 'p',
    /* t */
    0x84, 0x08, 0x6b, 0x23, 0xb2, 0xa0, 0x80, 0x00, 0x00, 0x0a,
    /* stNum, sqNum, confRev, ndsCom, numDatSetEntries */
    0x85, 0x01, 0x01, 0x86, 0x01, 0x00, 0x88, 0x01, 0x01, 0x89, 0x01, 0x00, 0x8a, 0x01, 0x03,
    /* allData: a boolean, a bit string and a time stamp */
    0xab, 0x12, 0x83, 0x01, 0x00, 0x84, 0x03, 0x03, 0x00, 0x00, 0x91, 0x08, 0x6b, 0x23, 0xb2, 0xa0,
    0x80, 0x00, 0x00, 0x0a
};

/** Offset of numDatSetEntries' value in goose_frame. */
#define GOOSE_TEST_ENTRIES_OFFSET 110
/** Offset of the low byte of the Length in goose_frame. */
#define GOOSE_TEST_LENGTH_OFFSET 17

static int DecodeGOOSEFrame(uint8_t *frame, uint32_t len, Packet **out)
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

/** \test A valid frame is decoded as GOOSE without events. */
static int DecodeGOOSETest01(void)
{
    Packet *p = NULL;
    FAIL_IF(DecodeGOOSEFrame(goose_frame, sizeof(goose_frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsGOOSE(p));
    FAIL_IF(SCNtohs(PacketGetGOOSE(p)->appid) != 0x1001);
    FAIL_IF(p->events.cnt != 0);
    PacketFree(p);
    PASS;
}

/** \test Ethernet padding after the PDU is accepted. */
static int DecodeGOOSETest02(void)
{
    uint8_t frame[sizeof(goose_frame) + 4];
    memset(frame, 0, sizeof(frame));
    memcpy(frame, goose_frame, sizeof(goose_frame));
    Packet *p = NULL;
    FAIL_IF(DecodeGOOSEFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsGOOSE(p));
    FAIL_IF(p->events.cnt != 0);
    PacketFree(p);
    PASS;
}

/** \test A frame too short for the header. */
static int DecodeGOOSETest03(void)
{
    Packet *p = NULL;
    (void)DecodeGOOSEFrame(goose_frame, ETHERNET_HEADER_LEN + 4, &p);
    FAIL_IF_NULL(p);
    FAIL_IF(PacketIsGOOSE(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, GOOSE_PKT_TOO_SMALL));
    PacketFree(p);
    PASS;
}

/** \test A Length past the end of the frame. */
static int DecodeGOOSETest04(void)
{
    uint8_t frame[sizeof(goose_frame)];
    memcpy(frame, goose_frame, sizeof(frame));
    frame[GOOSE_TEST_LENGTH_OFFSET] = 0xff;
    Packet *p = NULL;
    (void)DecodeGOOSEFrame(frame, sizeof(frame), &p);
    FAIL_IF_NULL(p);
    FAIL_IF(PacketIsGOOSE(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, GOOSE_INVALID_LENGTH));
    PacketFree(p);
    PASS;
}

/** \test A truncated PDU. */
static int DecodeGOOSETest05(void)
{
    uint8_t frame[sizeof(goose_frame) - 10];
    memcpy(frame, goose_frame, sizeof(frame));
    frame[GOOSE_TEST_LENGTH_OFFSET] = (uint8_t)(sizeof(frame) - ETHERNET_HEADER_LEN);
    Packet *p = NULL;
    FAIL_IF(DecodeGOOSEFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsGOOSE(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, GOOSE_INVALID_PDU));
    PacketFree(p);
    PASS;
}

/** \test numDatSetEntries that differs from the values sent. */
static int DecodeGOOSETest06(void)
{
    uint8_t frame[sizeof(goose_frame)];
    memcpy(frame, goose_frame, sizeof(frame));
    FAIL_IF(frame[GOOSE_TEST_ENTRIES_OFFSET] != 3);
    frame[GOOSE_TEST_ENTRIES_OFFSET] = 4;
    Packet *p = NULL;
    FAIL_IF(DecodeGOOSEFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsGOOSE(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, GOOSE_DATASET_ENTRIES_MISMATCH));
    PacketFree(p);
    PASS;
}

#endif /* UNITTESTS */

void DecodeGOOSERegisterTests(void)
{
#ifdef UNITTESTS
    UtRegisterTest("DecodeGOOSETest01", DecodeGOOSETest01);
    UtRegisterTest("DecodeGOOSETest02", DecodeGOOSETest02);
    UtRegisterTest("DecodeGOOSETest03", DecodeGOOSETest03);
    UtRegisterTest("DecodeGOOSETest04", DecodeGOOSETest04);
    UtRegisterTest("DecodeGOOSETest05", DecodeGOOSETest05);
    UtRegisterTest("DecodeGOOSETest06", DecodeGOOSETest06);
#endif /* UNITTESTS */
}
