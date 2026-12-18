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
 * Implement JSON/eve logging for IEC 61850-9-2 Sampled Values.
 */

#include "suricata-common.h"
#include "decode.h"

#include "output.h"
#include "output-json.h"
#include "output-json-sv.h"

#include "rust.h"

static int JsonSvLogger(ThreadVars *tv, void *thread_data, const Packet *p)
{
    OutputJsonThreadCtx *thread = thread_data;
    const SVHdr *svh = PacketGetSV(p);

    SCJsonBuilder *jb = CreateEveHeader(p, LOG_DIR_PACKET, "sv", NULL, thread->ctx);
    if (unlikely(jb == NULL)) {
        return TM_ECODE_OK;
    }

    SCJbOpenObject(jb, "sv");
    if (PacketIsEthernet(p)) {
        /* The source address identifies the publisher. */
        const EthernetHdr *ethh = PacketGetEthernet(p);
        JSONFormatAndAddMACAddr(jb, "src_mac", ethh->eth_src, false);
        JSONFormatAndAddMACAddr(jb, "dest_mac", ethh->eth_dst, false);
    }
    /* The decoder checked that the Length is within the packet. */
    SCSvLogJson((const uint8_t *)svh, SCNtohs(svh->length), jb);
    SCJbClose(jb); /* sv */

    OutputJsonBuilderBuffer(tv, p, p->flow, jb, thread);
    SCJbFree(jb);

    return TM_ECODE_OK;
}

static bool JsonSvLogCondition(ThreadVars *tv, void *thread_data, const Packet *p)
{
    return PacketIsSV(p);
}

void JsonSvLogRegister(void)
{
    OutputPacketLoggerFunctions output_logger_functions = {
        .LogFunc = JsonSvLogger,
        .ConditionFunc = JsonSvLogCondition,
        .ThreadInitFunc = JsonLogThreadInit,
        .ThreadDeinitFunc = JsonLogThreadDeinit,
        .ThreadExitPrintStatsFunc = NULL,
    };

    OutputRegisterPacketSubModule(LOGGER_JSON_SV, "eve-log", "JsonSvLog", "eve-log.sv",
            OutputJsonLogInitSub, &output_logger_functions);

    SCLogDebug("Sampled Values JSON logger registered.");
}
