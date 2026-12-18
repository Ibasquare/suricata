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
 * IEC 61850-9-2 Sampled Values, mapped directly on Ethernet.
 */

#ifndef SURICATA_DECODE_SV_H
#define SURICATA_DECODE_SV_H

/** APPID, Length, Reserved 1 and Reserved 2, as for GOOSE. */
#define SV_HEADER_LEN 8

typedef struct SVHdr_ {
    uint16_t appid;
    /** octets from the start of APPID to the end of the PDU */
    uint16_t length;
    uint16_t reserved1;
    uint16_t reserved2;
} __attribute__((__packed__)) SVHdr;

void DecodeSVRegisterTests(void);

#endif /* SURICATA_DECODE_SV_H */
