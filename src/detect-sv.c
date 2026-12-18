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
 * Keywords for IEC 61850-9-2 Sampled Values packets:
 * - sv.svid and sv.datset: sticky buffers on the first ASDU;
 * - sv.appid, sv.confrev, sv.smpsynch and sv.num_asdu: integers;
 * - sv.smpcnt: a multi-integer over the ASDUs.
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
#include "detect-sv.h"

#include "rust.h"

#include "util-unittest.h"

static int g_sv_svid_buffer_id = 0;
static int g_sv_datset_buffer_id = 0;

typedef bool (*SvGetBufferFunc)(const uint8_t *, uint32_t, const uint8_t **, uint32_t *);

static InspectionBuffer *SvGetBuffer(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id,
        SvGetBufferFunc GetBuffer)
{
    InspectionBuffer *buffer = SCInspectionBufferGet(det_ctx, list_id);
    if (buffer->inspect == NULL) {
        if (!PacketIsSV(p)) {
            return NULL;
        }
        const SVHdr *svh = PacketGetSV(p);
        const uint8_t *data = NULL;
        uint32_t data_len = 0;
        /* The decoder checked that the Length is within the packet. */
        if (!GetBuffer((const uint8_t *)svh, SCNtohs(svh->length), &data, &data_len)) {
            return NULL;
        }
        SCInspectionBufferSetupAndApplyTransforms(
                det_ctx, list_id, buffer, data, data_len, transforms);
    }
    return buffer;
}

static InspectionBuffer *GetSvId(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    return SvGetBuffer(det_ctx, transforms, p, list_id, SCSvGetSvId);
}

static InspectionBuffer *GetDatSet(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    return SvGetBuffer(det_ctx, transforms, p, list_id, SCSvGetDatSet);
}

/** \brief common setup: Sampled Values keywords match on Ethernet packets */
static void SvSetupSignature(Signature *s)
{
    s->init_data->proto.flags |= DETECT_PROTO_ETHERNET;
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
}

static int DetectSvSvIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    SvSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_sv_svid_buffer_id);
}

static int DetectSvDatSetSetup(DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    SvSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_sv_datset_buffer_id);
}

static int DetectSvAppIdMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsSV(p)) {
        return 0;
    }
    return DetectU16Match(SCNtohs(PacketGetSV(p)->appid), (const DetectU16Data *)ctx);
}

static int DetectSvNumAsduMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsSV(p)) {
        return 0;
    }
    const SVHdr *svh = PacketGetSV(p);
    uint16_t num;
    if (!SCSvGetNumAsdu((const uint8_t *)svh, SCNtohs(svh->length), &num)) {
        return 0;
    }
    return DetectU16Match(num, (const DetectU16Data *)ctx);
}

static int DetectSvConfRevMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsSV(p)) {
        return 0;
    }
    const SVHdr *svh = PacketGetSV(p);
    uint32_t confrev;
    if (!SCSvGetConfRev((const uint8_t *)svh, SCNtohs(svh->length), &confrev)) {
        return 0;
    }
    return DetectU32Match(confrev, (const DetectU32Data *)ctx);
}

static int DetectSvSmpSynchMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsSV(p)) {
        return 0;
    }
    const SVHdr *svh = PacketGetSV(p);
    uint8_t smpsynch;
    if (!SCSvGetSmpSynch((const uint8_t *)svh, SCNtohs(svh->length), &smpsynch)) {
        return 0;
    }
    return DetectU8Match(smpsynch, (const DetectU8Data *)ctx);
}

static int DetectSvSmpCntMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsSV(p)) {
        return 0;
    }
    const SVHdr *svh = PacketGetSV(p);
    return SCSvSmpCntMatch((const uint8_t *)svh, SCNtohs(svh->length), ctx);
}

static int DetectSvAppendMatch(DetectEngineCtx *de_ctx, Signature *s, uint16_t keyword, void *data)
{
    if (SCSigMatchAppendSMToList(de_ctx, s, keyword, (SigMatchCtx *)data, DETECT_SM_LIST_MATCH) ==
            NULL) {
        return -1;
    }
    SvSetupSignature(s);
    return 0;
}

static int DetectSvAppIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    DetectU16Data *data = SCDetectU16Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (DetectSvAppendMatch(de_ctx, s, DETECT_SV_APPID, data) < 0) {
        SCDetectU16Free(data);
        return -1;
    }
    return 0;
}

static int DetectSvNumAsduSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    DetectU16Data *data = SCDetectU16Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (DetectSvAppendMatch(de_ctx, s, DETECT_SV_NUM_ASDU, data) < 0) {
        SCDetectU16Free(data);
        return -1;
    }
    return 0;
}

static int DetectSvConfRevSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    DetectU32Data *data = SCDetectU32Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (DetectSvAppendMatch(de_ctx, s, DETECT_SV_CONFREV, data) < 0) {
        SCDetectU32Free(data);
        return -1;
    }
    return 0;
}

static int DetectSvSmpSynchSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    DetectU8Data *data = SCDetectU8Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (DetectSvAppendMatch(de_ctx, s, DETECT_SV_SMPSYNCH, data) < 0) {
        SCDetectU8Free(data);
        return -1;
    }
    return 0;
}

static int DetectSvSmpCntSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    void *data = SCSvSmpCntParse(str);
    if (data == NULL) {
        return -1;
    }
    if (DetectSvAppendMatch(de_ctx, s, DETECT_SV_SMPCNT, data) < 0) {
        SCSvSmpCntFree(data);
        return -1;
    }
    return 0;
}

static void DetectSvU8Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU8Free(ptr);
}

static void DetectSvU16Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU16Free(ptr);
}

static void DetectSvU32Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU32Free(ptr);
}

static void DetectSvSmpCntFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SCSvSmpCntFree(ptr);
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
static void DetectSvRegisterTests(void);
#endif

void DetectSvRegister(void)
{
    sigmatch_table[DETECT_SV_SVID].name = "sv.svid";
    sigmatch_table[DETECT_SV_SVID].desc =
            "sticky buffer to match on the identifier of the sampled value control block";
    sigmatch_table[DETECT_SV_SVID].url = "/rules/sv-keywords.html#sv-svid";
    sigmatch_table[DETECT_SV_SVID].Setup = DetectSvSvIdSetup;
    sigmatch_table[DETECT_SV_SVID].flags |= SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
#ifdef UNITTESTS
    sigmatch_table[DETECT_SV_SVID].RegisterTests = DetectSvRegisterTests;
#endif
    g_sv_svid_buffer_id = RegisterBuffer("sv.svid", "Sampled Values svID", GetSvId);

    sigmatch_table[DETECT_SV_DATSET].name = "sv.datset";
    sigmatch_table[DETECT_SV_DATSET].desc =
            "sticky buffer to match on the reference of the Sampled Values data set";
    sigmatch_table[DETECT_SV_DATSET].url = "/rules/sv-keywords.html#sv-datset";
    sigmatch_table[DETECT_SV_DATSET].Setup = DetectSvDatSetSetup;
    sigmatch_table[DETECT_SV_DATSET].flags |= SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
    g_sv_datset_buffer_id =
            RegisterBuffer("sv.datset", "Sampled Values data set reference", GetDatSet);

    sigmatch_table[DETECT_SV_APPID].name = "sv.appid";
    sigmatch_table[DETECT_SV_APPID].desc =
            "match on the application identifier of a Sampled Values packet";
    sigmatch_table[DETECT_SV_APPID].url = "/rules/sv-keywords.html#sv-appid";
    sigmatch_table[DETECT_SV_APPID].Match = DetectSvAppIdMatch;
    sigmatch_table[DETECT_SV_APPID].Setup = DetectSvAppIdSetup;
    sigmatch_table[DETECT_SV_APPID].Free = DetectSvU16Free;
    sigmatch_table[DETECT_SV_APPID].flags = SIGMATCH_INFO_UINT16;

    sigmatch_table[DETECT_SV_NUM_ASDU].name = "sv.num_asdu";
    sigmatch_table[DETECT_SV_NUM_ASDU].desc =
            "match on the number of ASDUs a Sampled Values packet announces";
    sigmatch_table[DETECT_SV_NUM_ASDU].url = "/rules/sv-keywords.html#sv-num-asdu";
    sigmatch_table[DETECT_SV_NUM_ASDU].Match = DetectSvNumAsduMatch;
    sigmatch_table[DETECT_SV_NUM_ASDU].Setup = DetectSvNumAsduSetup;
    sigmatch_table[DETECT_SV_NUM_ASDU].Free = DetectSvU16Free;
    sigmatch_table[DETECT_SV_NUM_ASDU].flags = SIGMATCH_INFO_UINT16;

    sigmatch_table[DETECT_SV_SMPCNT].name = "sv.smpcnt";
    sigmatch_table[DETECT_SV_SMPCNT].desc =
            "match on the sample counters of the ASDUs of a Sampled Values packet";
    sigmatch_table[DETECT_SV_SMPCNT].url = "/rules/sv-keywords.html#sv-smpcnt";
    sigmatch_table[DETECT_SV_SMPCNT].Match = DetectSvSmpCntMatch;
    sigmatch_table[DETECT_SV_SMPCNT].Setup = DetectSvSmpCntSetup;
    sigmatch_table[DETECT_SV_SMPCNT].Free = DetectSvSmpCntFree;
    sigmatch_table[DETECT_SV_SMPCNT].flags = SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_MULTI_UINT;

    sigmatch_table[DETECT_SV_CONFREV].name = "sv.confrev";
    sigmatch_table[DETECT_SV_CONFREV].desc =
            "match on the configuration revision of a Sampled Values packet";
    sigmatch_table[DETECT_SV_CONFREV].url = "/rules/sv-keywords.html#sv-confrev";
    sigmatch_table[DETECT_SV_CONFREV].Match = DetectSvConfRevMatch;
    sigmatch_table[DETECT_SV_CONFREV].Setup = DetectSvConfRevSetup;
    sigmatch_table[DETECT_SV_CONFREV].Free = DetectSvU32Free;
    sigmatch_table[DETECT_SV_CONFREV].flags = SIGMATCH_INFO_UINT32;

    sigmatch_table[DETECT_SV_SMPSYNCH].name = "sv.smpsynch";
    sigmatch_table[DETECT_SV_SMPSYNCH].desc =
            "match on the synchronisation of the samples of a Sampled Values packet";
    sigmatch_table[DETECT_SV_SMPSYNCH].url = "/rules/sv-keywords.html#sv-smpsynch";
    sigmatch_table[DETECT_SV_SMPSYNCH].Match = DetectSvSmpSynchMatch;
    sigmatch_table[DETECT_SV_SMPSYNCH].Setup = DetectSvSmpSynchSetup;
    sigmatch_table[DETECT_SV_SMPSYNCH].Free = DetectSvU8Free;
    sigmatch_table[DETECT_SV_SMPSYNCH].flags = SIGMATCH_INFO_UINT8;
}

#ifdef UNITTESTS
#include "detect-engine-alert.h"
#include "detect-engine-build.h"
#include "util-unittest-helper.h"

/** Ethernet header and a frame of two ASDUs: svID MU01, datSet
 *  MU01LD/LLN0$PhsMeas1, smpCnt 3998 and 3999, confRev 1, smpSynch 2,
 *  APPID 0x4000. */
static uint8_t sv_frame[] = {
    /* destination, source, type */
    0x01, 0x0c, 0xcd, 0x04, 0x00, 0x01, 0x02, 0x30, 0xa7, 0x00, 0x00, 0x02, 0x88, 0xba,
    /* APPID 0x4000, Length 99, Reserved 1 and 2 */
    0x40, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00, 0x00,
    /* savPdu, noASDU 2, seqASDU */
    0x60, 0x59, 0x80, 0x01, 0x02, 0xa2, 0x54,
    /* first ASDU: svID, datSet, smpCnt, confRev, smpSynch, seqData */
    0x30, 0x33, 0x80, 0x04, 'M', 'U', '0', '1', 0x81, 0x14, 'M', 'U', '0', '1', 'L', 'D', '/', 'L',
    'L', 'N', '0', '$', 'P', 'h', 's', 'M', 'e', 'a', 's', '1', 0x82, 0x02, 0x0f, 0x9e, 0x83, 0x04,
    0x00, 0x00, 0x00, 0x01, 0x85, 0x01, 0x02, 0x87, 0x08, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00,
    0x00,
    /* second ASDU: svID, smpCnt, confRev, smpSynch, seqData */
    0x30, 0x1d, 0x80, 0x04, 'M', 'U', '0', '1', 0x82, 0x02, 0x0f, 0x9f, 0x83, 0x04, 0x00, 0x00,
    0x00, 0x01, 0x85, 0x01, 0x02, 0x87, 0x08, 0x00, 0x00, 0x03, 0xe9, 0x00, 0x00, 0x00, 0x00
};

/** \test each keyword matches the frame, or not, as its value says */
static int DetectSvTest01(void)
{
    ThreadVars tv;
    DecodeThreadVars dtv;
    memset(&tv, 0, sizeof(tv));
    StatsThreadInit(&tv.stats);
    memset(&dtv, 0, sizeof(dtv));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FAIL_IF(DecodeEthernet(&tv, &dtv, p, sv_frame, sizeof(sv_frame)) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsSV(p));
    FAIL_IF(p->events.cnt != 0);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    static const char *sigs[] = {
        "alert ether any any -> any any (sv.svid; content:\"MU01\"; bsize:4; sid:1;)",
        "alert ether any any -> any any (sv.svid; content:\"MU02\"; sid:2;)",
        "alert ether any any -> any any (sv.datset; content:\"PhsMeas1\"; endswith; sid:3;)",
        "alert ether any any -> any any (sv.appid:0x4000; sv.num_asdu:2; sid:4;)",
        "alert ether any any -> any any (sv.appid:>0x4000; sid:5;)",
        "alert ether any any -> any any (sv.smpcnt:3999; sid:6;)",
        "alert ether any any -> any any (sv.smpcnt:3999,0; sid:7;)",
        "alert ether any any -> any any (sv.confrev:1; sv.smpsynch:2; sid:8;)",
        "alert ether any any -> any any (sv.smpsynch:0; sid:9;)",
        "alert ether any any -> any any (sv.smpcnt:>3999; sid:10;)",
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
    FAIL_IF(PacketAlertCheck(p, 5));
    FAIL_IF_NOT(PacketAlertCheck(p, 6));
    FAIL_IF(PacketAlertCheck(p, 7));
    FAIL_IF_NOT(PacketAlertCheck(p, 8));
    FAIL_IF(PacketAlertCheck(p, 9));
    FAIL_IF(PacketAlertCheck(p, 10));

    DetectEngineThreadCtxDeinit(&tv, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StatsThreadCleanup(&tv.stats);
    PacketFree(p);
    PASS;
}

/** \test the keywords reject values out of their range */
static int DetectSvTest02(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (sv.appid:70000; sid:1;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (sv.smpcnt:70000; sid:2;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (sv.smpsynch:300; sid:3;)"));
    FAIL_IF_NOT_NULL(
            DetectEngineAppendSig(de_ctx, "alert ether any any -> any any (sv.svid:foo; sid:4;)"));
    DetectEngineCtxFree(de_ctx);
    PASS;
}

static void DetectSvRegisterTests(void)
{
    UtRegisterTest("DetectSvTest01", DetectSvTest01);
    UtRegisterTest("DetectSvTest02", DetectSvTest02);
}
#endif /* UNITTESTS */
