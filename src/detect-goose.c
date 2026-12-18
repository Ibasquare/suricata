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
 * Keywords for IEC 61850-8-1 GOOSE packets:
 * - goose.gocbref, goose.datset and goose.goid: sticky buffers;
 * - goose.appid, goose.stnum and goose.sqnum: integers.
 */

#include "suricata-common.h"
#include "decode.h"

#include "detect.h"
#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-engine-buffer.h"
#include "detect-engine-mpm.h"
#include "detect-engine-prefilter.h"
#include "detect-engine-content-inspection.h"
#include "detect-engine-uint.h"
#include "detect-goose.h"

#include "rust.h"

#include "util-unittest.h"

static int g_goose_gocbref_buffer_id = 0;
static int g_goose_datset_buffer_id = 0;
static int g_goose_goid_buffer_id = 0;

typedef bool (*GooseGetBufferFunc)(const uint8_t *, uint32_t, const uint8_t **, uint32_t *);

static InspectionBuffer *GooseGetBuffer(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id,
        GooseGetBufferFunc GetBuffer)
{
    InspectionBuffer *buffer = SCInspectionBufferGet(det_ctx, list_id);
    if (buffer->inspect == NULL) {
        if (!PacketIsGOOSE(p)) {
            return NULL;
        }
        const GOOSEHdr *gooseh = PacketGetGOOSE(p);
        const uint8_t *data = NULL;
        uint32_t data_len = 0;
        /* The decoder checked that the Length is within the packet. */
        if (!GetBuffer((const uint8_t *)gooseh, SCNtohs(gooseh->length), &data, &data_len)) {
            return NULL;
        }
        SCInspectionBufferSetupAndApplyTransforms(
                det_ctx, list_id, buffer, data, data_len, transforms);
    }
    return buffer;
}

static InspectionBuffer *GetGocbRef(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    return GooseGetBuffer(det_ctx, transforms, p, list_id, SCGooseGetGocbRef);
}

static InspectionBuffer *GetDatSet(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    return GooseGetBuffer(det_ctx, transforms, p, list_id, SCGooseGetDatSet);
}

static InspectionBuffer *GetGoId(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    return GooseGetBuffer(det_ctx, transforms, p, list_id, SCGooseGetGoId);
}

/** \brief common setup: GOOSE keywords match on Ethernet packets */
static void GooseSetupSignature(Signature *s)
{
    s->init_data->proto.flags |= DETECT_PROTO_ETHERNET;
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
}

static int DetectGooseGocbRefSetup(DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    GooseSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_goose_gocbref_buffer_id);
}

static int DetectGooseDatSetSetup(DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    GooseSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_goose_datset_buffer_id);
}

static int DetectGooseGoIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    GooseSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_goose_goid_buffer_id);
}

static int DetectGooseAppIdMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsGOOSE(p)) {
        return 0;
    }
    return DetectU16Match(SCNtohs(PacketGetGOOSE(p)->appid), (const DetectU16Data *)ctx);
}

static int DetectGooseStNumMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsGOOSE(p)) {
        return 0;
    }
    const GOOSEHdr *gooseh = PacketGetGOOSE(p);
    uint32_t stnum;
    if (!SCGooseGetStNum((const uint8_t *)gooseh, SCNtohs(gooseh->length), &stnum)) {
        return 0;
    }
    return DetectU32Match(stnum, (const DetectU32Data *)ctx);
}

static int DetectGooseSqNumMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsGOOSE(p)) {
        return 0;
    }
    const GOOSEHdr *gooseh = PacketGetGOOSE(p);
    uint32_t sqnum;
    if (!SCGooseGetSqNum((const uint8_t *)gooseh, SCNtohs(gooseh->length), &sqnum)) {
        return 0;
    }
    return DetectU32Match(sqnum, (const DetectU32Data *)ctx);
}

static int DetectGooseAppIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    DetectU16Data *data = SCDetectU16Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (SCSigMatchAppendSMToList(
                de_ctx, s, DETECT_GOOSE_APPID, (SigMatchCtx *)data, DETECT_SM_LIST_MATCH) == NULL) {
        SCDetectU16Free(data);
        return -1;
    }
    GooseSetupSignature(s);
    return 0;
}

static int DetectGooseU32Setup(
        DetectEngineCtx *de_ctx, Signature *s, const char *str, uint16_t keyword)
{
    DetectU32Data *data = SCDetectU32Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (SCSigMatchAppendSMToList(de_ctx, s, keyword, (SigMatchCtx *)data, DETECT_SM_LIST_MATCH) ==
            NULL) {
        SCDetectU32Free(data);
        return -1;
    }
    GooseSetupSignature(s);
    return 0;
}

static int DetectGooseStNumSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectGooseU32Setup(de_ctx, s, str, DETECT_GOOSE_STNUM);
}

static int DetectGooseSqNumSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectGooseU32Setup(de_ctx, s, str, DETECT_GOOSE_SQNUM);
}

static void DetectGooseU16Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU16Free(ptr);
}

static void DetectGooseU32Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU32Free(ptr);
}

static int RegisterBuffer(const char *name, const char *description,
        InspectionBuffer *(*GetData)(
                DetectEngineThreadCtx *, const DetectEngineTransforms *, Packet *, const int))
{
    int buffer_id = DetectBufferTypeRegister(name);
    BUG_ON(buffer_id < 0);
    DetectBufferTypeSupportsPacket(name);
    DetectBufferTypeSetDescriptionByName(name, description);
    DetectPktMpmRegister(name, 2, PrefilterGenericMpmPktRegister, GetData);
    DetectPktInspectEngineRegister(name, GetData, DetectEngineInspectPktBufferGeneric);
    return buffer_id;
}

#ifdef UNITTESTS
static void DetectGooseRegisterTests(void);
#endif

void DetectGooseRegister(void)
{
    sigmatch_table[DETECT_GOOSE_GOCBREF].name = "goose.gocbref";
    sigmatch_table[DETECT_GOOSE_GOCBREF].desc =
            "sticky buffer to match on the reference of the GOOSE control block";
    sigmatch_table[DETECT_GOOSE_GOCBREF].url = "/rules/goose-keywords.html#goose-gocbref";
    sigmatch_table[DETECT_GOOSE_GOCBREF].Setup = DetectGooseGocbRefSetup;
    sigmatch_table[DETECT_GOOSE_GOCBREF].flags |= SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
#ifdef UNITTESTS
    sigmatch_table[DETECT_GOOSE_GOCBREF].RegisterTests = DetectGooseRegisterTests;
#endif
    g_goose_gocbref_buffer_id =
            RegisterBuffer("goose.gocbref", "GOOSE control block reference", GetGocbRef);

    sigmatch_table[DETECT_GOOSE_DATSET].name = "goose.datset";
    sigmatch_table[DETECT_GOOSE_DATSET].desc =
            "sticky buffer to match on the reference of the GOOSE data set";
    sigmatch_table[DETECT_GOOSE_DATSET].url = "/rules/goose-keywords.html#goose-datset";
    sigmatch_table[DETECT_GOOSE_DATSET].Setup = DetectGooseDatSetSetup;
    sigmatch_table[DETECT_GOOSE_DATSET].flags |= SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
    g_goose_datset_buffer_id =
            RegisterBuffer("goose.datset", "GOOSE data set reference", GetDatSet);

    sigmatch_table[DETECT_GOOSE_GOID].name = "goose.goid";
    sigmatch_table[DETECT_GOOSE_GOID].desc =
            "sticky buffer to match on the GOOSE message identifier";
    sigmatch_table[DETECT_GOOSE_GOID].url = "/rules/goose-keywords.html#goose-goid";
    sigmatch_table[DETECT_GOOSE_GOID].Setup = DetectGooseGoIdSetup;
    sigmatch_table[DETECT_GOOSE_GOID].flags |= SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
    g_goose_goid_buffer_id = RegisterBuffer("goose.goid", "GOOSE message identifier", GetGoId);

    sigmatch_table[DETECT_GOOSE_APPID].name = "goose.appid";
    sigmatch_table[DETECT_GOOSE_APPID].desc =
            "match on the application identifier of a GOOSE packet";
    sigmatch_table[DETECT_GOOSE_APPID].url = "/rules/goose-keywords.html#goose-appid";
    sigmatch_table[DETECT_GOOSE_APPID].Match = DetectGooseAppIdMatch;
    sigmatch_table[DETECT_GOOSE_APPID].Setup = DetectGooseAppIdSetup;
    sigmatch_table[DETECT_GOOSE_APPID].Free = DetectGooseU16Free;
    sigmatch_table[DETECT_GOOSE_APPID].flags = SIGMATCH_INFO_UINT16;

    sigmatch_table[DETECT_GOOSE_STNUM].name = "goose.stnum";
    sigmatch_table[DETECT_GOOSE_STNUM].desc = "match on the state number of a GOOSE packet";
    sigmatch_table[DETECT_GOOSE_STNUM].url = "/rules/goose-keywords.html#goose-stnum";
    sigmatch_table[DETECT_GOOSE_STNUM].Match = DetectGooseStNumMatch;
    sigmatch_table[DETECT_GOOSE_STNUM].Setup = DetectGooseStNumSetup;
    sigmatch_table[DETECT_GOOSE_STNUM].Free = DetectGooseU32Free;
    sigmatch_table[DETECT_GOOSE_STNUM].flags = SIGMATCH_INFO_UINT32;

    sigmatch_table[DETECT_GOOSE_SQNUM].name = "goose.sqnum";
    sigmatch_table[DETECT_GOOSE_SQNUM].desc = "match on the sequence number of a GOOSE packet";
    sigmatch_table[DETECT_GOOSE_SQNUM].url = "/rules/goose-keywords.html#goose-sqnum";
    sigmatch_table[DETECT_GOOSE_SQNUM].Match = DetectGooseSqNumMatch;
    sigmatch_table[DETECT_GOOSE_SQNUM].Setup = DetectGooseSqNumSetup;
    sigmatch_table[DETECT_GOOSE_SQNUM].Free = DetectGooseU32Free;
    sigmatch_table[DETECT_GOOSE_SQNUM].flags = SIGMATCH_INFO_UINT32;
}

#ifdef UNITTESTS
#include "detect-engine-alert.h"
#include "detect-engine-build.h"
#include "util-unittest-helper.h"

/** Ethernet header and a GOOSE frame: gocbRef IED1CTRL/LLN0$GO$gcb01,
 *  APPID 0x1001, stNum 1, sqNum 0. */
static uint8_t goose_frame[] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01, 0x02, 0x30, 0xa7, 0x00, 0x00,
    0x01, 0x88, 0xb8, 0x10, 0x01, 0x00, 0x75, 0x00, 0x00, 0x00, 0x00, 0x61, 0x6b, 0x80, 0x16, 'I',
    'E', 'D', '1', 'C', 'T', 'R', 'L', '/', 'L', 'L', 'N', '0', '$', 'G', 'O', '$', 'g', 'c', 'b',
    '0', '1', 0x81, 0x02, 0x07, 0xd0, 0x82, 0x15, 'I', 'E', 'D', '1', 'C', 'T', 'R', 'L', '/', 'L',
    'L', 'N', '0', '$', 'D', 'S', '_', 'T', 'r', 'i', 'p', 0x83, 0x09, 'I', 'E', 'D', '1', '_', 'T',
    'r', 'i', 'p', 0x84, 0x08, 0x6b, 0x23, 0xb2, 0xa0, 0x80, 0x00, 0x00, 0x0a, 0x85, 0x01, 0x01,
    0x86, 0x01, 0x00, 0x88, 0x01, 0x01, 0x89, 0x01, 0x00, 0x8a, 0x01, 0x03, 0xab, 0x12, 0x83, 0x01,
    0x00, 0x84, 0x03, 0x03, 0x00, 0x00, 0x91, 0x08, 0x6b, 0x23, 0xb2, 0xa0, 0x80, 0x00, 0x00,
    0x0a };

/** \test each keyword matches the frame, or not, as its value says */
static int DetectGooseTest01(void)
{
    ThreadVars tv;
    DecodeThreadVars dtv;
    memset(&tv, 0, sizeof(tv));
    StatsThreadInit(&tv.stats);
    memset(&dtv, 0, sizeof(dtv));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FAIL_IF(DecodeEthernet(&tv, &dtv, p, goose_frame, sizeof(goose_frame)) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsGOOSE(p));

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    static const char *sigs[] = {
        "alert ether any any -> any any (goose.gocbref; content:\"CTRL/LLN0$GO$gcb01\"; sid:1;)",
        "alert ether any any -> any any (goose.gocbref; content:\"IED2\"; sid:2;)",
        "alert ether any any -> any any (goose.datset; content:\"DS_Trip\"; endswith; sid:3;)",
        "alert ether any any -> any any (goose.goid; bsize:9; content:\"IED1_Trip\"; sid:4;)",
        "alert ether any any -> any any (goose.appid:0x1001; sid:5;)",
        "alert ether any any -> any any (goose.appid:>0x1001; sid:6;)",
        "alert ether any any -> any any (goose.stnum:1; goose.sqnum:0; sid:7;)",
        "alert ether any any -> any any (goose.stnum:>1; sid:8;)",
        "alert ip any any -> any any (msg:\"not ethernet\"; sid:9;)",
    };
    for (size_t i = 0; i < ARRAY_SIZE(sigs); i++) {
        FAIL_IF_NULL(DetectEngineAppendSig(de_ctx, sigs[i]));
    }
    SigGroupBuild(de_ctx);
    DetectEngineThreadCtx *det_ctx = NULL;
    DetectEngineThreadCtxInit(&tv, (void *)de_ctx, (void *)&det_ctx);

    SigMatchSignatures(&tv, de_ctx, det_ctx, p);
    FAIL_IF_NOT(PacketAlertCheck(p, 1));
    FAIL_IF(PacketAlertCheck(p, 2));
    FAIL_IF_NOT(PacketAlertCheck(p, 3));
    FAIL_IF_NOT(PacketAlertCheck(p, 4));
    FAIL_IF_NOT(PacketAlertCheck(p, 5));
    FAIL_IF(PacketAlertCheck(p, 6));
    FAIL_IF_NOT(PacketAlertCheck(p, 7));
    FAIL_IF(PacketAlertCheck(p, 8));
    FAIL_IF(PacketAlertCheck(p, 9));

    DetectEngineThreadCtxDeinit(&tv, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StatsThreadCleanup(&tv.stats);
    PacketFree(p);
    PASS;
}

/** \test the integer keywords reject values out of their range */
static int DetectGooseTest02(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;
    FAIL_IF_NOT_NULL(
            DetectEngineAppendSig(de_ctx, "alert ether any any -> any any (goose.appid:70000; "
                                          "sid:1;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (goose.stnum:5000000000; sid:2;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (goose.gocbref:foo; sid:3;)"));
    DetectEngineCtxFree(de_ctx);
    PASS;
}

static void DetectGooseRegisterTests(void)
{
    UtRegisterTest("DetectGooseTest01", DetectGooseTest01);
    UtRegisterTest("DetectGooseTest02", DetectGooseTest02);
}
#endif /* UNITTESTS */
