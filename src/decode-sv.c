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
 * Decoder for IEC 61850-9-2 Sampled Values, Ethernet type 0x88ba.
 *
 * The header is checked here. The BER encoded savPdu is checked by the
 * Rust Sampled Values parser, which the logger and the keywords use as
 * well.
 */

#include "suricata-common.h"
#include "decode.h"
#include "decode-sv.h"
#include "decode-events.h"
#include "rust.h"

#include "util-unittest.h"

int DecodeSV(ThreadVars *tv, DecodeThreadVars *dtv, Packet *p, const uint8_t *pkt, uint32_t len)
{
    StatsCounterIncr(&tv->stats, dtv->counter_sv);

    if (unlikely(len < SV_HEADER_LEN)) {
        ENGINE_SET_INVALID_EVENT(p, SV_PKT_TOO_SMALL);
        return TM_ECODE_FAILED;
    }

    if (!PacketIncreaseCheckLayers(p)) {
        return TM_ECODE_FAILED;
    }

    /* The Length covers the header and the PDU. Ethernet padding may
     * follow it. */
    const uint16_t sv_len = SCNtohs(((const SVHdr *)pkt)->length);
    if (sv_len < SV_HEADER_LEN || sv_len > len) {
        ENGINE_SET_INVALID_EVENT(p, SV_INVALID_LENGTH);
        return TM_ECODE_FAILED;
    }

    PacketSetSV(p, pkt);

    switch (SCSvCheckPdu(pkt + SV_HEADER_LEN, sv_len - SV_HEADER_LEN)) {
        case SV_CHECK_OK:
            break;
        case SV_CHECK_ASDU_COUNT_MISMATCH:
            ENGINE_SET_EVENT(p, SV_ASDU_COUNT_MISMATCH);
            break;
        default:
            ENGINE_SET_INVALID_EVENT(p, SV_INVALID_PDU);
            break;
    }

    return TM_ECODE_OK;
}

#ifdef UNITTESTS

/** Ethernet header and a frame of one 9-2LE ASDU: svID MU01, smpCnt
 *  291, confRev 1, smpSynch 2 and eight values with their quality. */
static uint8_t sv_frame[] = {
    /* destination, source, type */
    0x01, 0x0c, 0xcd, 0x04, 0x00, 0x01, 0x02, 0x30, 0xa7, 0x00, 0x00, 0x02, 0x88, 0xba,
    /* APPID 0x4000, Length 102, Reserved 1 and 2 */
    0x40, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00, 0x00,
    /* savPdu, noASDU 1, seqASDU, ASDU */
    0x60, 0x5c, 0x80, 0x01, 0x01, 0xa2, 0x57, 0x30, 0x55,
    /* svID, smpCnt, confRev, smpSynch */
    0x80, 0x04, 'M', 'U', '0', '1', 0x82, 0x02, 0x01, 0x23, 0x83, 0x04, 0x00, 0x00, 0x00, 0x01,
    0x85, 0x01, 0x02,
    /* seqData: eight values and their quality */
    0x87, 0x40, 0xff, 0xff, 0xf4, 0x48, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xf8, 0x30, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 0xfc, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x02, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0xd0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x0b, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xa0, 0x00, 0x00,
    0x00, 0x00
};

#define SV_TEST_LENGTH_OFFSET 17
#define SV_TEST_NOASDU_OFFSET 26

static int DecodeSVFrame(uint8_t *frame, uint32_t len, Packet **out)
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

/** \test a valid frame */
static int DecodeSVTest01(void)
{
    Packet *p = NULL;
    FAIL_IF(DecodeSVFrame(sv_frame, sizeof(sv_frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsSV(p));
    FAIL_IF(SCNtohs(PacketGetSV(p)->appid) != 0x4000);
    FAIL_IF(p->events.cnt != 0);
    PacketFree(p);
    PASS;
}

/** \test Ethernet padding after the PDU is ignored */
static int DecodeSVTest02(void)
{
    uint8_t frame[sizeof(sv_frame) + 4];
    memset(frame, 0, sizeof(frame));
    memcpy(frame, sv_frame, sizeof(sv_frame));
    Packet *p = NULL;
    FAIL_IF(DecodeSVFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsSV(p));
    FAIL_IF(p->events.cnt != 0);
    PacketFree(p);
    PASS;
}

/** \test a frame shorter than the header */
static int DecodeSVTest03(void)
{
    Packet *p = NULL;
    (void)DecodeSVFrame(sv_frame, ETHERNET_HEADER_LEN + 4, &p);
    FAIL_IF_NULL(p);
    FAIL_IF(PacketIsSV(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, SV_PKT_TOO_SMALL));
    PacketFree(p);
    PASS;
}

/** \test a Length past the end of the packet */
static int DecodeSVTest04(void)
{
    uint8_t frame[sizeof(sv_frame)];
    memcpy(frame, sv_frame, sizeof(frame));
    frame[SV_TEST_LENGTH_OFFSET] = 0xff;
    Packet *p = NULL;
    (void)DecodeSVFrame(frame, sizeof(frame), &p);
    FAIL_IF_NULL(p);
    FAIL_IF(PacketIsSV(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, SV_INVALID_LENGTH));
    PacketFree(p);
    PASS;
}

/** \test a savPdu cut short, then a wrong noASDU */
static int DecodeSVTest05(void)
{
    uint8_t frame[sizeof(sv_frame) - 10];
    memcpy(frame, sv_frame, sizeof(frame));
    frame[SV_TEST_LENGTH_OFFSET] = (uint8_t)(sizeof(frame) - ETHERNET_HEADER_LEN);
    Packet *p = NULL;
    FAIL_IF(DecodeSVFrame(frame, sizeof(frame), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsSV(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, SV_INVALID_PDU));
    PacketFree(p);

    uint8_t frame2[sizeof(sv_frame)];
    memcpy(frame2, sv_frame, sizeof(frame2));
    frame2[SV_TEST_NOASDU_OFFSET] = 2;
    p = NULL;
    FAIL_IF(DecodeSVFrame(frame2, sizeof(frame2), &p) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsSV(p));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, SV_ASDU_COUNT_MISMATCH));
    PacketFree(p);
    PASS;
}

#endif /* UNITTESTS */

void DecodeSVRegisterTests(void)
{
#ifdef UNITTESTS
    UtRegisterTest("DecodeSVTest01", DecodeSVTest01);
    UtRegisterTest("DecodeSVTest02", DecodeSVTest02);
    UtRegisterTest("DecodeSVTest03", DecodeSVTest03);
    UtRegisterTest("DecodeSVTest04", DecodeSVTest04);
    UtRegisterTest("DecodeSVTest05", DecodeSVTest05);
#endif /* UNITTESTS */
}
