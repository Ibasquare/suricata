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
 * Implement JSON/eve logging for IEC 61850-8-1 GOOSE.
 */

#include "suricata-common.h"
#include "decode.h"

#include "output.h"
#include "output-json.h"
#include "output-json-goose.h"

#include "rust.h"

static int JsonGooseLogger(ThreadVars *tv, void *thread_data, const Packet *p)
{
    OutputJsonThreadCtx *thread = thread_data;
    const GOOSEHdr *gooseh = PacketGetGOOSE(p);

    SCJsonBuilder *jb = CreateEveHeader(p, LOG_DIR_PACKET, "goose", NULL, thread->ctx);
    if (unlikely(jb == NULL)) {
        return TM_ECODE_OK;
    }

    SCJbOpenObject(jb, "goose");
    if (PacketIsEthernet(p)) {
        /* The source address identifies the publisher. */
        const EthernetHdr *ethh = PacketGetEthernet(p);
        JSONFormatAndAddMACAddr(jb, "src_mac", ethh->eth_src, false);
        JSONFormatAndAddMACAddr(jb, "dest_mac", ethh->eth_dst, false);
    }
    /* The decoder checked that the Length is within the packet. */
    SCGooseLogJson((const uint8_t *)gooseh, SCNtohs(gooseh->length), jb);
    SCJbClose(jb); /* goose */

    OutputJsonBuilderBuffer(tv, p, p->flow, jb, thread);
    SCJbFree(jb);

    return TM_ECODE_OK;
}

static bool JsonGooseLogCondition(ThreadVars *tv, void *thread_data, const Packet *p)
{
    return PacketIsGOOSE(p);
}

void JsonGooseLogRegister(void)
{
    OutputPacketLoggerFunctions output_logger_functions = {
        .LogFunc = JsonGooseLogger,
        .ConditionFunc = JsonGooseLogCondition,
        .ThreadInitFunc = JsonLogThreadInit,
        .ThreadDeinitFunc = JsonLogThreadDeinit,
        .ThreadExitPrintStatsFunc = NULL,
    };

    OutputRegisterPacketSubModule(LOGGER_JSON_GOOSE, "eve-log", "JsonGooseLog", "eve-log.goose",
            OutputJsonLogInitSub, &output_logger_functions);

    SCLogDebug("GOOSE JSON logger registered.");
}
