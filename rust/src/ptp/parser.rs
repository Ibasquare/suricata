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

// Author: Sami Ben Mariem

//! Parser of PTP messages: IEEE 1588-2008 (version 2) and IEEE 1588-2019
//! (version 2.1), clause 13.

use crate::detect::EnumString;
use suricata_derive::{EnumStringU16, EnumStringU8};

/// The common header of every message.
pub const PTP_HEADER_LEN: usize = 34;
/// A Timestamp: 48 bit seconds and 32 bit nanoseconds.
const TIMESTAMP_LEN: usize = 10;
/// A PortIdentity: an 8 octet clockIdentity and a 16 bit port number.
const PORT_IDENTITY_LEN: usize = 10;
/// The body of an Announce message.
const ANNOUNCE_BODY_LEN: usize = 30;
/// The most TLVs of a message that are kept. The others are checked but
/// not kept.
pub const PTP_MAX_TLVS: usize = 64;

/// The messageType of the common header: IEEE 1588-2019 Table 36.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum MessageType {
    Sync = 0x0,
    DelayReq = 0x1,
    PdelayReq = 0x2,
    PdelayResp = 0x3,
    FollowUp = 0x8,
    DelayResp = 0x9,
    PdelayRespFollowUp = 0xa,
    Announce = 0xb,
    Signaling = 0xc,
    Management = 0xd,
}

/// The timeSource of an Announce message: IEEE 1588-2019 Table 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum TimeSource {
    AtomicClock = 0x10,
    Gnss = 0x20,
    TerrestrialRadio = 0x30,
    SerialTimeCode = 0x39,
    Ptp = 0x40,
    Ntp = 0x50,
    HandSet = 0x60,
    Other = 0x90,
    InternalOscillator = 0xa0,
}

/// The tlvType of a TLV: IEEE 1588-2019 Table 52.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU16)]
#[repr(u16)]
pub enum TlvType {
    Management = 0x0001,
    ManagementErrorStatus = 0x0002,
    OrganizationExtension = 0x0003,
    RequestUnicastTransmission = 0x0004,
    GrantUnicastTransmission = 0x0005,
    CancelUnicastTransmission = 0x0006,
    AcknowledgeCancelUnicastTransmission = 0x0007,
    PathTrace = 0x0008,
    AlternateTimeOffsetIndicator = 0x0009,
    OrganizationExtensionPropagate = 0x4000,
    EnhancedAccuracyMetrics = 0x4001,
    OrganizationExtensionDoNotPropagate = 0x8000,
    L1Sync = 0x8001,
    PortCommunicationAvailability = 0x8002,
    ProtocolAddress = 0x8003,
    SlaveRxSyncTimingData = 0x8004,
    SlaveRxSyncComputedData = 0x8005,
    SlaveTxEventTimestamps = 0x8006,
    CumulativeRateRatio = 0x8007,
    Pad = 0x8008,
    Authentication = 0x8009,
}

/// Names of the bits of the flagField, from bit 0 of the second octet
/// up, then from bit 0 of the first octet up: IEEE 1588-2019 Table 37.
pub const FLAGS: [(u16, &str); 13] = [
    (0x0001, "leap61"),
    (0x0002, "leap59"),
    (0x0004, "current_utc_offset_valid"),
    (0x0008, "ptp_timescale"),
    (0x0010, "time_traceable"),
    (0x0020, "frequency_traceable"),
    (0x0040, "synchronization_uncertain"),
    (0x0100, "alternate_master"),
    (0x0200, "two_step"),
    (0x0400, "unicast"),
    (0x2000, "profile_specific_1"),
    (0x4000, "profile_specific_2"),
    (0x8000, "security"),
];

/// Read the common header fields as they are on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// majorSdoId (transportSpecific in 2008), the high nibble of octet 0.
    pub major_sdo_id: u8,
    pub message_type: u8,
    /// minorVersionPTP (2019; reserved in 2008), the high nibble of octet 1.
    pub minor_version: u8,
    pub version: u8,
    pub length: u16,
    pub domain: u8,
    pub minor_sdo_id: u8,
    pub flags: u16,
    /// Nanoseconds multiplied by 2^16.
    pub correction: i64,
    pub clock_identity: [u8; 8],
    pub port_number: u16,
    pub sequence_id: u16,
    pub log_message_interval: i8,
}

impl Header {
    pub fn message_type(&self) -> Option<MessageType> {
        MessageType::from_u(self.message_type)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    /// 48 bits.
    pub seconds: u64,
    pub nanoseconds: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortIdentity {
    pub clock_identity: [u8; 8],
    pub port_number: u16,
}

/// The body of an Announce message: IEEE 1588-2019 Table 43.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Announce {
    pub origin_timestamp: Timestamp,
    pub current_utc_offset: i16,
    pub priority1: u8,
    pub clock_class: u8,
    pub clock_accuracy: u8,
    pub offset_scaled_log_variance: u16,
    pub priority2: u8,
    pub grandmaster_identity: [u8; 8],
    pub steps_removed: u16,
    pub time_source: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Sync, Delay_Req, Follow_Up and Pdelay_Req: the origin timestamp.
    Timestamp(Timestamp),
    /// Delay_Resp, Pdelay_Resp and Pdelay_Resp_Follow_Up: a timestamp and
    /// the port of the request.
    Response(Timestamp, PortIdentity),
    Announce(Announce),
    /// Signaling: the target port.
    Signaling(PortIdentity),
    /// Management: the target port, the hops and the action.
    Management {
        target: PortIdentity,
        starting_boundary_hops: u8,
        boundary_hops: u8,
        action: u8,
    },
    /// A reserved message type: the body is not read.
    Unknown,
}

/// A TLV after the body of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tlv_type: u16,
    pub value: &'a [u8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub header: Header,
    pub body: Body,
    /// The first PTP_MAX_TLVS TLVs.
    pub tlvs: Vec<Tlv<'a>>,
    /// The number of TLVs of the message.
    pub tlv_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than the common header, or than the messageLength.
    TooShort,
    /// The messageLength is smaller than the common header.
    InvalidLength,
    /// The body is shorter than the message type requires, or a TLV
    /// goes past the end of the message.
    InvalidBody,
}

/// The management actionField: IEEE 1588-2019 Table 57.
pub fn management_action(action: u8) -> Option<&'static str> {
    match action & 0x0f {
        0 => Some("get"),
        1 => Some("set"),
        2 => Some("response"),
        3 => Some("command"),
        4 => Some("acknowledge"),
        _ => None,
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn identity(b: &[u8]) -> [u8; 8] {
    let mut id = [0u8; 8];
    id.copy_from_slice(&b[..8]);
    id
}

fn timestamp(b: &[u8]) -> Timestamp {
    let mut s = [0u8; 8];
    s[2..].copy_from_slice(&b[..6]);
    Timestamp {
        seconds: u64::from_be_bytes(s),
        nanoseconds: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
    }
}

fn port_identity(b: &[u8]) -> PortIdentity {
    PortIdentity {
        clock_identity: identity(b),
        port_number: be16(&b[8..]),
    }
}

/// Parse the common header. `input` must hold at least the header.
pub fn parse_header(input: &[u8]) -> Option<Header> {
    let h = input.get(..PTP_HEADER_LEN)?;
    let mut correction = [0u8; 8];
    correction.copy_from_slice(&h[8..16]);
    Some(Header {
        major_sdo_id: h[0] >> 4,
        message_type: h[0] & 0x0f,
        minor_version: h[1] >> 4,
        version: h[1] & 0x0f,
        length: be16(&h[2..]),
        domain: h[4],
        minor_sdo_id: h[5],
        flags: be16(&h[6..]),
        correction: i64::from_be_bytes(correction),
        clock_identity: identity(&h[20..]),
        port_number: be16(&h[28..]),
        sequence_id: be16(&h[30..]),
        log_message_interval: h[33] as i8,
    })
}

/// The length of the body of a message type, before any TLV.
fn body_len(message_type: Option<MessageType>) -> usize {
    match message_type {
        Some(MessageType::Sync) | Some(MessageType::DelayReq) | Some(MessageType::FollowUp) => {
            TIMESTAMP_LEN
        }
        Some(MessageType::PdelayReq)
        | Some(MessageType::PdelayResp)
        | Some(MessageType::DelayResp)
        | Some(MessageType::PdelayRespFollowUp) => TIMESTAMP_LEN + PORT_IDENTITY_LEN,
        Some(MessageType::Announce) => ANNOUNCE_BODY_LEN,
        Some(MessageType::Signaling) => PORT_IDENTITY_LEN,
        Some(MessageType::Management) => PORT_IDENTITY_LEN + 4,
        None => 0,
    }
}

fn parse_body(message_type: Option<MessageType>, b: &[u8]) -> Body {
    match message_type {
        Some(MessageType::Sync)
        | Some(MessageType::DelayReq)
        | Some(MessageType::FollowUp)
        | Some(MessageType::PdelayReq) => Body::Timestamp(timestamp(b)),
        Some(MessageType::PdelayResp)
        | Some(MessageType::DelayResp)
        | Some(MessageType::PdelayRespFollowUp) => {
            Body::Response(timestamp(b), port_identity(&b[TIMESTAMP_LEN..]))
        }
        Some(MessageType::Announce) => Body::Announce(Announce {
            origin_timestamp: timestamp(b),
            current_utc_offset: be16(&b[10..]) as i16,
            priority1: b[13],
            clock_class: b[14],
            clock_accuracy: b[15],
            offset_scaled_log_variance: be16(&b[16..]),
            priority2: b[18],
            grandmaster_identity: identity(&b[19..]),
            steps_removed: be16(&b[27..]),
            time_source: b[29],
        }),
        Some(MessageType::Signaling) => Body::Signaling(port_identity(b)),
        Some(MessageType::Management) => Body::Management {
            target: port_identity(b),
            starting_boundary_hops: b[10],
            boundary_hops: b[11],
            action: b[12],
        },
        None => Body::Unknown,
    }
}

/// Parse a message from its first octet. Octets past the messageLength,
/// such as Ethernet padding, are ignored.
pub fn parse_message(input: &[u8]) -> Result<Message<'_>, ParseError> {
    let header = parse_header(input).ok_or(ParseError::TooShort)?;
    let length = header.length as usize;
    if length < PTP_HEADER_LEN {
        return Err(ParseError::InvalidLength);
    }
    let input = input.get(..length).ok_or(ParseError::TooShort)?;
    let message_type = header.message_type();
    let rest = &input[PTP_HEADER_LEN..];
    let blen = body_len(message_type);
    if rest.len() < blen {
        return Err(ParseError::InvalidBody);
    }
    let body = parse_body(message_type, rest);
    let mut tlvs = Vec::new();
    let mut tlv_count = 0;
    if message_type.is_some() {
        let mut t = &rest[blen..];
        while !t.is_empty() {
            if t.len() < 4 {
                return Err(ParseError::InvalidBody);
            }
            let tlv_len = be16(&t[2..]) as usize;
            let value = t.get(4..4 + tlv_len).ok_or(ParseError::InvalidBody)?;
            if tlvs.len() < PTP_MAX_TLVS {
                tlvs.push(Tlv {
                    tlv_type: be16(t),
                    value,
                });
            }
            tlv_count += 1;
            t = &t[4 + tlv_len..];
        }
    }
    Ok(Message {
        header,
        body,
        tlvs,
        tlv_count,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const CLOCK: [u8; 8] = [0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x01];

    /// A common header of version 2, domain 0, two-step, with the
    /// messageLength left to [`message`].
    pub fn header(message_type: u8, sequence_id: u16) -> Vec<u8> {
        let mut h = vec![message_type, 0x02, 0, 0, 0, 0, 0x02, 0x08];
        h.extend_from_slice(&[0; 8]); // correctionField
        h.extend_from_slice(&[0; 4]);
        h.extend_from_slice(&CLOCK);
        h.extend_from_slice(&1u16.to_be_bytes());
        h.extend_from_slice(&sequence_id.to_be_bytes());
        h.extend_from_slice(&[0x05, 0x00]);
        h
    }

    /// A message: header, body and TLVs, with its messageLength set.
    pub fn message(message_type: u8, sequence_id: u16, body: &[u8]) -> Vec<u8> {
        let mut m = header(message_type, sequence_id);
        m.extend_from_slice(body);
        let len = m.len() as u16;
        m[2..4].copy_from_slice(&len.to_be_bytes());
        m
    }

    /// The body of an Announce of a GNSS grandmaster of class 6,
    /// priority 128.
    pub fn announce_body(priority1: u8, gm: &[u8; 8]) -> Vec<u8> {
        let mut b = vec![0, 0, 0x6b, 0x25, 0x4c, 0xce, 0, 0, 0, 0];
        b.extend_from_slice(&37i16.to_be_bytes());
        b.push(0);
        b.extend_from_slice(&[priority1, 6, 0x21]);
        b.extend_from_slice(&0x4e5du16.to_be_bytes());
        b.push(128);
        b.extend_from_slice(gm);
        b.extend_from_slice(&0u16.to_be_bytes());
        b.push(0x20);
        b
    }

    #[test]
    fn test_sync() {
        let body = [0, 0, 0x6b, 0x25, 0x4c, 0xce, 0x07, 0x5b, 0xcd, 0x15];
        let m = message(0x0, 7, &body);
        let msg = parse_message(&m).unwrap();
        assert_eq!(msg.header.message_type(), Some(MessageType::Sync));
        assert_eq!(msg.header.version, 2);
        assert_eq!(msg.header.flags, 0x0208);
        assert_eq!(msg.header.clock_identity, CLOCK);
        assert_eq!(msg.header.port_number, 1);
        assert_eq!(msg.header.sequence_id, 7);
        assert_eq!(
            msg.body,
            Body::Timestamp(Timestamp {
                seconds: 0x6b254cce,
                nanoseconds: 123456789
            })
        );
        assert!(msg.tlvs.is_empty());
    }

    #[test]
    fn test_announce_with_tlv() {
        let gm = [0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x09];
        let mut body = announce_body(128, &gm);
        // An ORGANIZATION_EXTENSION TLV of 6 octets.
        body.extend_from_slice(&[0x00, 0x03, 0x00, 0x06, 0x1c, 0x12, 0x9d, 0x00, 0x00, 0x01]);
        let m = message(0xb, 1, &body);
        let msg = parse_message(&m).unwrap();
        match msg.body {
            Body::Announce(a) => {
                assert_eq!(a.current_utc_offset, 37);
                assert_eq!(a.priority1, 128);
                assert_eq!(a.clock_class, 6);
                assert_eq!(a.clock_accuracy, 0x21);
                assert_eq!(a.offset_scaled_log_variance, 0x4e5d);
                assert_eq!(a.priority2, 128);
                assert_eq!(a.grandmaster_identity, gm);
                assert_eq!(a.time_source, TimeSource::Gnss as u8);
            }
            _ => panic!("not an announce"),
        }
        assert_eq!(msg.tlvs.len(), 1);
        assert_eq!(msg.tlvs[0].tlv_type, 3);
        assert_eq!(msg.tlvs[0].value, &[0x1c, 0x12, 0x9d, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn test_padding_ignored() {
        let mut m = message(0x8, 3, &[0; 10]);
        m.extend_from_slice(&[0; 16]);
        let msg = parse_message(&m).unwrap();
        assert!(msg.tlvs.is_empty());
    }

    #[test]
    fn test_errors() {
        let m = message(0x0, 1, &[0; 10]);
        assert_eq!(parse_message(&m[..20]), Err(ParseError::TooShort));
        // A messageLength past the end of the input.
        assert_eq!(parse_message(&m[..40]), Err(ParseError::TooShort));
        let mut bad = m.clone();
        bad[3] = 10;
        assert_eq!(parse_message(&bad), Err(ParseError::InvalidLength));
        // An Announce without its body.
        let a = message(0xb, 1, &[0; 10]);
        assert_eq!(parse_message(&a), Err(ParseError::InvalidBody));
        // A TLV longer than the message.
        let mut body = vec![0; 10];
        body.extend_from_slice(&[0x00, 0x08, 0x00, 0x20, 0x00]);
        let t = message(0x0, 1, &body);
        assert_eq!(parse_message(&t), Err(ParseError::InvalidBody));
        // A truncated TLV header.
        let mut body = vec![0; 10];
        body.extend_from_slice(&[0x00, 0x08]);
        let t = message(0x0, 1, &body);
        assert_eq!(parse_message(&t), Err(ParseError::InvalidBody));
    }

    #[test]
    fn test_tlv_limit() {
        let mut body = vec![0; 10];
        for _ in 0..PTP_MAX_TLVS + 3 {
            body.extend_from_slice(&[0x00, 0x08, 0x00, 0x00]);
        }
        let m = message(0x0, 1, &body);
        let msg = parse_message(&m).unwrap();
        assert_eq!(msg.tlvs.len(), PTP_MAX_TLVS);
        assert_eq!(msg.tlv_count, PTP_MAX_TLVS + 3);
        // A TLV past the end of the message after the limit is still
        // found.
        body.extend_from_slice(&[0x00, 0x08, 0x00, 0x10]);
        assert_eq!(
            parse_message(&message(0x0, 1, &body)),
            Err(ParseError::InvalidBody)
        );
    }

    #[test]
    fn test_reserved_type() {
        let m = message(0x5, 1, &[1, 2, 3]);
        let msg = parse_message(&m).unwrap();
        assert_eq!(msg.header.message_type(), None);
        assert_eq!(msg.body, Body::Unknown);
        assert!(msg.tlvs.is_empty());
    }

    #[test]
    fn test_responses_and_management() {
        let mut body = vec![0; 10];
        body.extend_from_slice(&CLOCK);
        body.extend_from_slice(&2u16.to_be_bytes());
        let msg_bytes = message(0x9, 4, &body);
        let msg = parse_message(&msg_bytes).unwrap();
        match msg.body {
            Body::Response(_, port) => {
                assert_eq!(port.clock_identity, CLOCK);
                assert_eq!(port.port_number, 2);
            }
            _ => panic!("not a response"),
        }
        // A management GET with an empty management TLV.
        let mut body = vec![0xff; 8];
        body.extend_from_slice(&[0xff, 0xff, 1, 1, 0, 0]);
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 0x20, 0x00]);
        let msg_bytes = message(0xd, 5, &body);
        let msg = parse_message(&msg_bytes).unwrap();
        match msg.body {
            Body::Management { action, .. } => assert_eq!(management_action(action), Some("get")),
            _ => panic!("not management"),
        }
        assert_eq!(msg.tlvs[0].tlv_type, 1);
    }
}
