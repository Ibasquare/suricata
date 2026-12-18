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
 * PTP (IEEE 1588) messages mapped directly on Ethernet.
 */

#ifndef SURICATA_DECODE_PTP_H
#define SURICATA_DECODE_PTP_H

/** The common header of every PTP message. */
#define PTP_HEADER_LEN 34

/** PTP message types: IEEE 1588-2019 Table 36. */
#define PTP_MSG_ANNOUNCE 0x0b

typedef struct PTPHdr_ {
    /** majorSdoId (transportSpecific in 2008) and messageType */
    uint8_t sdo_id_type;
    /** minorVersionPTP and versionPTP */
    uint8_t version;
    /** octets of the whole message, from this header on */
    uint16_t length;
    uint8_t domain;
    uint8_t minor_sdo_id;
    uint16_t flags;
    uint8_t correction[8];
    uint8_t type_specific[4];
    uint8_t clock_identity[8];
    uint16_t port_number;
    uint16_t sequence_id;
    uint8_t control;
    int8_t log_message_interval;
} __attribute__((__packed__)) PTPHdr;

/** The body of an Announce message: IEEE 1588-2019 Table 43. */
typedef struct PTPAnnounce_ {
    uint8_t origin_timestamp[10];
    int16_t current_utc_offset;
    uint8_t reserved;
    uint8_t priority1;
    uint8_t clock_class;
    uint8_t clock_accuracy;
    uint16_t offset_scaled_log_variance;
    uint8_t priority2;
    uint8_t grandmaster_identity[8];
    uint16_t steps_removed;
    uint8_t time_source;
} __attribute__((__packed__)) PTPAnnounce;

static inline uint8_t PTPGetMessageType(const PTPHdr *ptph)
{
    return ptph->sdo_id_type & 0x0f;
}

/** \brief get the body of an Announce message, or NULL if the message is
 *         not an Announce or is too short for one */
static inline const PTPAnnounce *PTPGetAnnounce(const PTPHdr *ptph)
{
    if (PTPGetMessageType(ptph) != PTP_MSG_ANNOUNCE ||
            SCNtohs(ptph->length) < PTP_HEADER_LEN + sizeof(PTPAnnounce)) {
        return NULL;
    }
    return (const PTPAnnounce *)((const uint8_t *)ptph + PTP_HEADER_LEN);
}

void DecodePTPRegisterTests(void);

#endif /* SURICATA_DECODE_PTP_H */
