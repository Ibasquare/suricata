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
 * Keywords for PTP (IEEE 1588) messages on Ethernet:
 * - ptp.clock_identity and ptp.grandmaster_identity: sticky buffers;
 * - ptp.message_type and ptp.time_source: integers or names;
 * - ptp.domain, ptp.flags, ptp.priority1, ptp.clock_class and
 *   ptp.steps_removed: integers.
 *
 * The keywords on the fields of an Announce message match only Announce
 * messages.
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
#include "detect-ptp.h"

#include "rust.h"

#include "util-unittest.h"

static int g_ptp_clock_identity_buffer_id = 0;
static int g_ptp_grandmaster_identity_buffer_id = 0;

static InspectionBuffer *GetClockIdentity(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    InspectionBuffer *buffer = SCInspectionBufferGet(det_ctx, list_id);
    if (buffer->inspect == NULL) {
        if (!PacketIsPTP(p)) {
            return NULL;
        }
        const PTPHdr *ptph = PacketGetPTP(p);
        SCInspectionBufferSetupAndApplyTransforms(det_ctx, list_id, buffer, ptph->clock_identity,
                sizeof(ptph->clock_identity), transforms);
    }
    return buffer;
}

static InspectionBuffer *GetGrandmasterIdentity(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Packet *p, const int list_id)
{
    InspectionBuffer *buffer = SCInspectionBufferGet(det_ctx, list_id);
    if (buffer->inspect == NULL) {
        if (!PacketIsPTP(p)) {
            return NULL;
        }
        const PTPAnnounce *ann = PTPGetAnnounce(PacketGetPTP(p));
        if (ann == NULL) {
            return NULL;
        }
        SCInspectionBufferSetupAndApplyTransforms(det_ctx, list_id, buffer,
                ann->grandmaster_identity, sizeof(ann->grandmaster_identity), transforms);
    }
    return buffer;
}

/** \brief common setup: PTP keywords match on Ethernet packets */
static void PtpSetupSignature(Signature *s)
{
    s->init_data->proto.flags |= DETECT_PROTO_ETHERNET;
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
}

static int DetectPtpClockIdentitySetup(DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    PtpSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_ptp_clock_identity_buffer_id);
}

static int DetectPtpGrandmasterIdentitySetup(
        DetectEngineCtx *de_ctx, Signature *s, const char *_unused)
{
    PtpSetupSignature(s);
    return SCDetectBufferSetActiveList(de_ctx, s, g_ptp_grandmaster_identity_buffer_id);
}

static int DetectPtpMessageTypeMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsPTP(p)) {
        return 0;
    }
    return DetectU8Match(PTPGetMessageType(PacketGetPTP(p)), (const DetectU8Data *)ctx);
}

static int DetectPtpDomainMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsPTP(p)) {
        return 0;
    }
    return DetectU8Match(PacketGetPTP(p)->domain, (const DetectU8Data *)ctx);
}

static int DetectPtpFlagsMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    if (!PacketIsPTP(p)) {
        return 0;
    }
    return DetectU16Match(SCNtohs(PacketGetPTP(p)->flags), (const DetectU16Data *)ctx);
}

static const PTPAnnounce *GetAnnounce(const Packet *p)
{
    if (!PacketIsPTP(p)) {
        return NULL;
    }
    return PTPGetAnnounce(PacketGetPTP(p));
}

static int DetectPtpPriority1Match(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    const PTPAnnounce *ann = GetAnnounce(p);
    if (ann == NULL) {
        return 0;
    }
    return DetectU8Match(ann->priority1, (const DetectU8Data *)ctx);
}

static int DetectPtpClockClassMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    const PTPAnnounce *ann = GetAnnounce(p);
    if (ann == NULL) {
        return 0;
    }
    return DetectU8Match(ann->clock_class, (const DetectU8Data *)ctx);
}

static int DetectPtpTimeSourceMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    const PTPAnnounce *ann = GetAnnounce(p);
    if (ann == NULL) {
        return 0;
    }
    return DetectU8Match(ann->time_source, (const DetectU8Data *)ctx);
}

static int DetectPtpStepsRemovedMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));
    const PTPAnnounce *ann = GetAnnounce(p);
    if (ann == NULL) {
        return 0;
    }
    return DetectU16Match(SCNtohs(ann->steps_removed), (const DetectU16Data *)ctx);
}

static int DetectPtpAppendMatch(DetectEngineCtx *de_ctx, Signature *s, uint16_t keyword, void *data)
{
    if (SCSigMatchAppendSMToList(de_ctx, s, keyword, (SigMatchCtx *)data, DETECT_SM_LIST_MATCH) ==
            NULL) {
        return -1;
    }
    PtpSetupSignature(s);
    return 0;
}

static int DetectPtpU8Setup(
        DetectEngineCtx *de_ctx, Signature *s, uint16_t keyword, DetectU8Data *data)
{
    if (data == NULL) {
        return -1;
    }
    if (DetectPtpAppendMatch(de_ctx, s, keyword, data) < 0) {
        SCDetectU8Free(data);
        return -1;
    }
    return 0;
}

static int DetectPtpU16Setup(
        DetectEngineCtx *de_ctx, Signature *s, uint16_t keyword, const char *str)
{
    DetectU16Data *data = SCDetectU16Parse(str);
    if (data == NULL) {
        return -1;
    }
    if (DetectPtpAppendMatch(de_ctx, s, keyword, data) < 0) {
        SCDetectU16Free(data);
        return -1;
    }
    return 0;
}

static int DetectPtpMessageTypeSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU8Setup(de_ctx, s, DETECT_PTP_MESSAGE_TYPE, SCPtpMessageTypeParse(str));
}

static int DetectPtpDomainSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU8Setup(de_ctx, s, DETECT_PTP_DOMAIN, SCDetectU8Parse(str));
}

static int DetectPtpFlagsSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU16Setup(de_ctx, s, DETECT_PTP_FLAGS, str);
}

static int DetectPtpPriority1Setup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU8Setup(de_ctx, s, DETECT_PTP_PRIORITY1, SCDetectU8Parse(str));
}

static int DetectPtpClockClassSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU8Setup(de_ctx, s, DETECT_PTP_CLOCK_CLASS, SCDetectU8Parse(str));
}

static int DetectPtpTimeSourceSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU8Setup(de_ctx, s, DETECT_PTP_TIME_SOURCE, SCPtpTimeSourceParse(str));
}

static int DetectPtpStepsRemovedSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    return DetectPtpU16Setup(de_ctx, s, DETECT_PTP_STEPS_REMOVED, str);
}

static void DetectPtpU8Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU8Free(ptr);
}

static void DetectPtpU16Free(DetectEngineCtx *de_ctx, void *ptr)
{
    SCDetectU16Free(ptr);
}

static void DetectPtpMessageTypeListValues(SCJsonBuilder *jsb)
{
    SCPtpMessageTypeListValues(jsb);
}

static void DetectPtpTimeSourceListValues(SCJsonBuilder *jsb)
{
    SCPtpTimeSourceListValues(jsb);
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

static void RegisterInteger(uint16_t keyword, const char *name, const char *desc, const char *url,
        int (*Match)(DetectEngineThreadCtx *, Packet *, const Signature *, const SigMatchCtx *),
        int (*Setup)(DetectEngineCtx *, Signature *, const char *),
        void (*Free)(DetectEngineCtx *, void *), uint32_t flags)
{
    sigmatch_table[keyword].name = name;
    sigmatch_table[keyword].desc = desc;
    sigmatch_table[keyword].url = url;
    sigmatch_table[keyword].Match = Match;
    sigmatch_table[keyword].Setup = Setup;
    sigmatch_table[keyword].Free = Free;
    sigmatch_table[keyword].flags = flags;
}

#ifdef UNITTESTS
static void DetectPtpRegisterTests(void);
#endif

void DetectPtpRegister(void)
{
    sigmatch_table[DETECT_PTP_CLOCK_IDENTITY].name = "ptp.clock_identity";
    sigmatch_table[DETECT_PTP_CLOCK_IDENTITY].desc =
            "sticky buffer to match on the clock identity of the port that sent a PTP message";
    sigmatch_table[DETECT_PTP_CLOCK_IDENTITY].url = "/rules/ptp-keywords.html#ptp-clock-identity";
    sigmatch_table[DETECT_PTP_CLOCK_IDENTITY].Setup = DetectPtpClockIdentitySetup;
    sigmatch_table[DETECT_PTP_CLOCK_IDENTITY].flags |= SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
#ifdef UNITTESTS
    sigmatch_table[DETECT_PTP_CLOCK_IDENTITY].RegisterTests = DetectPtpRegisterTests;
#endif
    g_ptp_clock_identity_buffer_id =
            RegisterBuffer("ptp.clock_identity", "PTP source clock identity", GetClockIdentity);

    sigmatch_table[DETECT_PTP_GRANDMASTER_IDENTITY].name = "ptp.grandmaster_identity";
    sigmatch_table[DETECT_PTP_GRANDMASTER_IDENTITY].desc =
            "sticky buffer to match on the grandmaster clock identity of a PTP Announce message";
    sigmatch_table[DETECT_PTP_GRANDMASTER_IDENTITY].url =
            "/rules/ptp-keywords.html#ptp-grandmaster-identity";
    sigmatch_table[DETECT_PTP_GRANDMASTER_IDENTITY].Setup = DetectPtpGrandmasterIdentitySetup;
    sigmatch_table[DETECT_PTP_GRANDMASTER_IDENTITY].flags |=
            SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
    g_ptp_grandmaster_identity_buffer_id = RegisterBuffer("ptp.grandmaster_identity",
            "PTP Announce grandmaster identity", GetGrandmasterIdentity);

    RegisterInteger(DETECT_PTP_MESSAGE_TYPE, "ptp.message_type",
            "match on the message type of a PTP message",
            "/rules/ptp-keywords.html#ptp-message-type", DetectPtpMessageTypeMatch,
            DetectPtpMessageTypeSetup, DetectPtpU8Free,
            SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT);
    sigmatch_table[DETECT_PTP_MESSAGE_TYPE].JsonAdditionalInfo = DetectPtpMessageTypeListValues;

    RegisterInteger(DETECT_PTP_DOMAIN, "ptp.domain", "match on the domain number of a PTP message",
            "/rules/ptp-keywords.html#ptp-domain", DetectPtpDomainMatch, DetectPtpDomainSetup,
            DetectPtpU8Free, SIGMATCH_INFO_UINT8);

    RegisterInteger(DETECT_PTP_FLAGS, "ptp.flags", "match on the flag field of a PTP message",
            "/rules/ptp-keywords.html#ptp-flags", DetectPtpFlagsMatch, DetectPtpFlagsSetup,
            DetectPtpU16Free, SIGMATCH_INFO_UINT16);

    RegisterInteger(DETECT_PTP_PRIORITY1, "ptp.priority1",
            "match on the grandmaster priority1 of a PTP Announce message",
            "/rules/ptp-keywords.html#ptp-priority1", DetectPtpPriority1Match,
            DetectPtpPriority1Setup, DetectPtpU8Free, SIGMATCH_INFO_UINT8);

    RegisterInteger(DETECT_PTP_CLOCK_CLASS, "ptp.clock_class",
            "match on the grandmaster clock class of a PTP Announce message",
            "/rules/ptp-keywords.html#ptp-clock-class", DetectPtpClockClassMatch,
            DetectPtpClockClassSetup, DetectPtpU8Free, SIGMATCH_INFO_UINT8);

    RegisterInteger(DETECT_PTP_TIME_SOURCE, "ptp.time_source",
            "match on the time source of a PTP Announce message",
            "/rules/ptp-keywords.html#ptp-time-source", DetectPtpTimeSourceMatch,
            DetectPtpTimeSourceSetup, DetectPtpU8Free,
            SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT);
    sigmatch_table[DETECT_PTP_TIME_SOURCE].JsonAdditionalInfo = DetectPtpTimeSourceListValues;

    RegisterInteger(DETECT_PTP_STEPS_REMOVED, "ptp.steps_removed",
            "match on the steps removed of a PTP Announce message",
            "/rules/ptp-keywords.html#ptp-steps-removed", DetectPtpStepsRemovedMatch,
            DetectPtpStepsRemovedSetup, DetectPtpU16Free, SIGMATCH_INFO_UINT16);
}

#ifdef UNITTESTS
#include "detect-engine-alert.h"
#include "detect-engine-build.h"
#include "util-unittest-helper.h"

/** Ethernet header and an Announce: domain 0, flags two-step and PTP
 *  timescale, priority1 128, clockClass 6, stepsRemoved 1, GNSS. */
static uint8_t ptp_announce[] = {
    /* destination, source, type */
    0x01, 0x1b, 0x19, 0x00, 0x00, 0x00, 0x00, 0x1b, 0x19, 0x00, 0x00, 0x02, 0x88, 0xf7,
    /* messageType 0xb, version 2, messageLength 64, domain 0, flags */
    0x0b, 0x02, 0x00, 0x40, 0x00, 0x00, 0x02, 0x08,
    /* correctionField, messageTypeSpecific */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* sourcePortIdentity, sequenceId, controlField, logMessageInterval */
    0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x07, 0x05, 0x00,
    /* originTimestamp, currentUtcOffset 37, reserved */
    0x00, 0x00, 0x6b, 0x25, 0x4c, 0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00,
    /* priority1, clockClass, clockAccuracy, offsetScaledLogVariance,
     * priority2 */
    0x80, 0x06, 0x21, 0x4e, 0x5d, 0x80,
    /* grandmasterIdentity, stepsRemoved, timeSource GNSS */
    0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x01, 0x00, 0x01, 0x20
};

/** \test each keyword matches the Announce, or not, as its value says */
static int DetectPtpTest01(void)
{
    ThreadVars tv;
    DecodeThreadVars dtv;
    memset(&tv, 0, sizeof(tv));
    StatsThreadInit(&tv.stats);
    memset(&dtv, 0, sizeof(dtv));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FAIL_IF(DecodeEthernet(&tv, &dtv, p, ptp_announce, sizeof(ptp_announce)) != TM_ECODE_OK);
    FAIL_IF_NOT(PacketIsPTP(p));
    FAIL_IF(p->events.cnt != 0);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    static const char *sigs[] = {
        "alert ether any any -> any any (ptp.message_type:announce; ptp.domain:0; sid:1;)",
        "alert ether any any -> any any (ptp.message_type:sync; sid:2;)",
        "alert ether any any -> any any (ptp.clock_identity; content:\"|00 1b 19 ff fe 00 00 "
        "02|\"; bsize:8; sid:3;)",
        "alert ether any any -> any any (ptp.grandmaster_identity; content:\"|00 00 01|\"; "
        "endswith; sid:4;)",
        "alert ether any any -> any any (ptp.priority1:<128; sid:5;)",
        "alert ether any any -> any any (ptp.clock_class:6; ptp.time_source:gnss; sid:6;)",
        "alert ether any any -> any any (ptp.steps_removed:1; ptp.priority1:128; sid:7;)",
        "alert ether any any -> any any (ptp.flags:&0x0200=0x0200; sid:8;)",
        "alert ether any any -> any any (ptp.flags:&0x0010=0x0010; sid:9;)",
        "alert ether any any -> any any (ptp.time_source:!gnss; sid:10;)",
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
    FAIL_IF_NOT(PacketAlertCheck(p, 7));
    FAIL_IF_NOT(PacketAlertCheck(p, 8));
    FAIL_IF(PacketAlertCheck(p, 9));
    FAIL_IF(PacketAlertCheck(p, 10));

    DetectEngineThreadCtxDeinit(&tv, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StatsThreadCleanup(&tv.stats);
    PacketFree(p);
    PASS;
}

/** \test the keywords reject values out of their range or unknown names */
static int DetectPtpTest02(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (ptp.domain:300; sid:1;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (ptp.message_type:hello; sid:2;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (ptp.steps_removed:70000; sid:3;)"));
    FAIL_IF_NOT_NULL(DetectEngineAppendSig(
            de_ctx, "alert ether any any -> any any (ptp.clock_identity:foo; sid:4;)"));
    DetectEngineCtxFree(de_ctx);
    PASS;
}

static void DetectPtpRegisterTests(void)
{
    UtRegisterTest("DetectPtpTest01", DetectPtpTest01);
    UtRegisterTest("DetectPtpTest02", DetectPtpTest02);
}
#endif /* UNITTESTS */
