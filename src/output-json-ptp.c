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
 * Implement JSON/eve logging for PTP (IEEE 1588) messages on Ethernet.
 */

#include "suricata-common.h"
#include "decode.h"

#include "output.h"
#include "output-json.h"
#include "output-json-ptp.h"

#include "rust.h"

static int JsonPtpLogger(ThreadVars *tv, void *thread_data, const Packet *p)
{
    OutputJsonThreadCtx *thread = thread_data;
    const PTPHdr *ptph = PacketGetPTP(p);

    SCJsonBuilder *jb = CreateEveHeader(p, LOG_DIR_PACKET, "ptp", NULL, thread->ctx);
    if (unlikely(jb == NULL)) {
        return TM_ECODE_OK;
    }

    SCJbOpenObject(jb, "ptp");
    if (PacketIsEthernet(p)) {
        const EthernetHdr *ethh = PacketGetEthernet(p);
        JSONFormatAndAddMACAddr(jb, "src_mac", ethh->eth_src, false);
        JSONFormatAndAddMACAddr(jb, "dest_mac", ethh->eth_dst, false);
    }
    /* The decoder checked that the messageLength is within the packet. */
    SCPtpLogJson((const uint8_t *)ptph, SCNtohs(ptph->length), jb);
    SCJbClose(jb); /* ptp */

    OutputJsonBuilderBuffer(tv, p, p->flow, jb, thread);
    SCJbFree(jb);

    return TM_ECODE_OK;
}

static bool JsonPtpLogCondition(ThreadVars *tv, void *thread_data, const Packet *p)
{
    return PacketIsPTP(p);
}

void JsonPtpLogRegister(void)
{
    OutputPacketLoggerFunctions output_logger_functions = {
        .LogFunc = JsonPtpLogger,
        .ConditionFunc = JsonPtpLogCondition,
        .ThreadInitFunc = JsonLogThreadInit,
        .ThreadDeinitFunc = JsonLogThreadDeinit,
        .ThreadExitPrintStatsFunc = NULL,
    };

    OutputRegisterPacketSubModule(LOGGER_JSON_PTP, "eve-log", "JsonPtpLog", "eve-log.ptp",
            OutputJsonLogInitSub, &output_logger_functions);

    SCLogDebug("PTP JSON logger registered.");
}
