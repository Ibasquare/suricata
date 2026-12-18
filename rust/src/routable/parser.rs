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

//! The session protocol of IEC 61850-90-5 over UDP: a CLTP unit data
//! header, the session header, and a payload of GOOSE or Sampled Values
//! APDUs, optionally followed by padding and a signature.
//!
//! Version 1 of the session header carries the encryption and signature
//! algorithms; version 2 carries an initialization vector instead. The
//! APDUs can only be read when the payload is not encrypted.

use crate::goose;
use crate::sv;
use std::ops::Range;

/// The TPDU code of a CLTP unit data TPDU, in the high nibble.
const CLTP_UD: u8 = 0x4;
const COMMON_HEADER_TAG: u8 = 0x80;
const PADDING_TAG: u8 = 0xaf;

pub const SPDU_ID_TUNNELLED: u8 = 0xa0;
pub const SPDU_ID_GOOSE: u8 = 0xa1;
pub const SPDU_ID_SV: u8 = 0xa2;
pub const SPDU_ID_MANAGEMENT: u8 = 0xa3;

pub const APDU_GOOSE: u8 = 0x81;
pub const APDU_SV: u8 = 0x82;
pub const APDU_TUNNELLED: u8 = 0x83;
pub const APDU_MANAGEMENT: u8 = 0x84;

/// Type, simulation, APPID and length, before each APDU.
const APDU_HEADER_LEN: usize = 6;

/// The number of APDUs kept for a message.
pub const MAX_APDUS: usize = 64;

/// What the header says of the security of the payload.
#[derive(Debug, PartialEq, Eq)]
pub enum Security {
    V1 {
        encryption_algorithm: u8,
        signature_algorithm: u8,
    },
    V2 {
        iv_length: u8,
    },
}

impl Security {
    /// Whether the header rules out an encrypted payload.
    fn clear(&self) -> bool {
        match self {
            Security::V1 {
                encryption_algorithm,
                ..
            } => *encryption_algorithm == 0,
            Security::V2 { iv_length } => *iv_length == 0,
        }
    }
}

/// One APDU of the payload.
#[derive(Debug, PartialEq, Eq)]
pub struct Apdu {
    pub apdu_type: u8,
    pub simulation: bool,
    pub appid: u16,
    pub length: u16,
    /// Where the APDU is in the message, cut at the end of the payload.
    pub range: Range<usize>,
}

/// The header after the version, and the payload. Only versions 1 and 2
/// are read this far.
#[derive(Debug, PartialEq, Eq)]
pub struct Session {
    pub time_of_current_key: u32,
    pub time_to_next_key: i16,
    pub key_id: u32,
    pub security: Security,
    pub payload_length: u32,
    /// The first [`MAX_APDUS`] APDUs that could be read.
    pub apdus: Vec<Apdu>,
    pub apdu_count: usize,
    /// Every APDU of the payload is a GOOSE or Sampled Values APDU that
    /// could be read.
    pub payload_decoded: bool,
    pub padding_length: Option<u8>,
    /// The octets after the payload and the padding.
    pub signature_length: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Spdu {
    pub spdu_id: u8,
    pub spdu_length: u32,
    pub spdu_number: u32,
    pub version: u16,
    pub session: Option<Session>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ParseError {
    /// Not a CLTP unit data TPDU.
    InvalidTransportHeader,
    /// No session header up to the version.
    InvalidSessionHeader,
}

/// Problems with a message that could still be read in part.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Issue {
    /// The header of a version 1 or 2 message ends early.
    TruncatedHeader,
    UnsupportedVersion,
    /// The payload length goes past the end of the message.
    InvalidPayloadLength,
    /// A payload that is not encrypted holds something other than
    /// GOOSE or Sampled Values APDUs that can be read.
    InvalidPayload,
}

fn be_u16(i: &[u8], off: usize) -> Option<u16> {
    i.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn be_u32(i: &[u8], off: usize) -> Option<u32> {
    i.get(off..off + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// The offset of the session identifier: after the CLTP header, which
/// is its length indicator and what it counts.
fn session_offset(i: &[u8]) -> Result<usize, ParseError> {
    let li = *i.first().ok_or(ParseError::InvalidTransportHeader)? as usize;
    // The length indicator counts the TPDU code; 255 is reserved.
    if li == 0 || li == 255 || i.len() <= li + 1 {
        return Err(ParseError::InvalidTransportHeader);
    }
    if i[1] >> 4 != CLTP_UD {
        return Err(ParseError::InvalidTransportHeader);
    }
    Ok(li + 1)
}

/// The SPDU identifier of what looks like a session protocol message,
/// or None.
pub fn probe(i: &[u8]) -> Option<u8> {
    let off = session_offset(i).ok()?;
    let spdu_id = *i.get(off)?;
    // The session header length, then the common header.
    if *i.get(off + 2)? != COMMON_HEADER_TAG {
        return None;
    }
    match spdu_id {
        SPDU_ID_TUNNELLED..=SPDU_ID_MANAGEMENT => Some(spdu_id),
        _ => None,
    }
}

fn check_goose(apdu: &[u8]) -> bool {
    goose::parser::parse_pdu(apdu).is_ok()
}

fn check_sv(apdu: &[u8]) -> bool {
    match sv::parser::parse_pdu(apdu) {
        Ok((_, pdu)) => sv::parser::SvAsduIter::new(pdu.seq_asdu).all(|a| a.is_ok()),
        Err(_) => false,
    }
}

/// The size of the BER encoding at the start of `i`, tag, length and
/// value, if it fits in `i`.
fn ber_size(i: &[u8]) -> Option<usize> {
    let first = *i.get(1)? as usize;
    let size = if first < 0x80 {
        2 + first
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let len = i
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (2 + n).checked_add(len)?
    };
    (size <= i.len()).then_some(size)
}

/// Read the APDUs of a payload that starts at `base` in the message.
/// An APDU ends with its BER encoding, which must fit in the APDU
/// length before it: libiec61850 counts two octets more in that length
/// than the APDU has, and Wireshark also reads the APDU by its BER
/// length.
fn parse_payload(payload: &[u8], base: usize) -> (Vec<Apdu>, usize, bool) {
    let mut apdus = Vec::new();
    let mut count = 0;
    let mut off = 0;
    while off < payload.len() {
        let Some(h) = payload.get(off..off + APDU_HEADER_LEN) else {
            return (apdus, count, false);
        };
        let apdu_type = h[0];
        let length = u16::from_be_bytes([h[4], h[5]]);
        let start = off + APDU_HEADER_LEN;
        let Some(size) = ber_size(&payload[start..]).filter(|&size| size <= length as usize) else {
            return (apdus, count, false);
        };
        let end = start + size;
        let ok = match apdu_type {
            APDU_GOOSE => check_goose(&payload[start..end]),
            APDU_SV => check_sv(&payload[start..end]),
            _ => false,
        };
        if !ok {
            return (apdus, count, false);
        }
        count += 1;
        if apdus.len() < MAX_APDUS {
            apdus.push(Apdu {
                apdu_type,
                simulation: h[1] != 0,
                appid: u16::from_be_bytes([h[2], h[3]]),
                length,
                range: base + start..base + end,
            });
        }
        off = end;
    }
    (apdus, count, true)
}

/// Read the header after the version, from `off`, and the payload.
fn parse_session(i: &[u8], mut off: usize, version: u16) -> Option<(Session, Vec<Issue>)> {
    let time_of_current_key = be_u32(i, off)?;
    let time_to_next_key = be_u16(i, off + 4)? as i16;
    off += 6;
    let (security, key_id) = if version == 1 {
        let algorithms = i.get(off..off + 2)?;
        let key_id = be_u32(i, off + 2)?;
        off += 6;
        (
            Security::V1 {
                encryption_algorithm: algorithms[0],
                signature_algorithm: algorithms[1],
            },
            key_id,
        )
    } else {
        let key_id = be_u32(i, off)?;
        let iv_length = *i.get(off + 4)?;
        off += 5 + iv_length as usize;
        (Security::V2 { iv_length }, key_id)
    };
    let payload_length = be_u32(i, off)?;
    off += 4;

    let mut issues = Vec::new();
    let mut session = Session {
        time_of_current_key,
        time_to_next_key,
        key_id,
        security,
        payload_length,
        apdus: Vec::new(),
        apdu_count: 0,
        payload_decoded: false,
        padding_length: None,
        signature_length: 0,
    };
    let Some(end) = off
        .checked_add(payload_length as usize)
        .filter(|&end| end <= i.len())
    else {
        issues.push(Issue::InvalidPayloadLength);
        return Some((session, issues));
    };
    let (apdus, count, decoded) = parse_payload(&i[off..end], off);
    session.apdus = apdus;
    session.apdu_count = count;
    session.payload_decoded = decoded;
    if !decoded && session.security.clear() {
        issues.push(Issue::InvalidPayload);
    }

    let mut trailer = &i[end..];
    if trailer.len() >= 2 && trailer[0] == PADDING_TAG {
        let padding = std::cmp::min(trailer[1] as usize, trailer.len() - 2);
        session.padding_length = Some(trailer[1]);
        trailer = &trailer[2 + padding..];
    }
    session.signature_length = trailer.len();
    Some((session, issues))
}

/// Parse a message, from the start of its CLTP header.
pub fn parse_spdu(i: &[u8]) -> Result<(Spdu, Vec<Issue>), ParseError> {
    let off = session_offset(i)?;
    // Session identifier, session header length, then the common
    // header: its tag and length, the SPDU length and number, and the
    // version.
    let h = i
        .get(off..off + 14)
        .ok_or(ParseError::InvalidSessionHeader)?;
    if h[2] != COMMON_HEADER_TAG {
        return Err(ParseError::InvalidSessionHeader);
    }
    let mut spdu = Spdu {
        spdu_id: h[0],
        spdu_length: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        spdu_number: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        version: u16::from_be_bytes([h[12], h[13]]),
        session: None,
    };
    if spdu.version != 1 && spdu.version != 2 {
        return Ok((spdu, vec![Issue::UnsupportedVersion]));
    }
    match parse_session(i, off + 14, spdu.version) {
        Some((session, issues)) => {
            spdu.session = Some(session);
            Ok((spdu, issues))
        }
        None => Ok((spdu, vec![Issue::TruncatedHeader])),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The GOOSE APDU of the signed R-GOOSE capture of the tests: 112
    /// octets from its [APPLICATION 1] tag.
    pub(crate) fn goose_apdu() -> Vec<u8> {
        let mut pdu = Vec::new();
        let mut tlv = |tag: u8, v: &[u8]| {
            pdu.push(tag);
            pdu.push(v.len() as u8);
            pdu.extend_from_slice(v);
        };
        tlv(0x80, b"SUB1PROT/LLN0$GO$gcbTrip");
        tlv(0x81, &[0x07, 0xd0]);
        tlv(0x82, b"SUB1PROT/LLN0$dsTrip");
        tlv(0x83, b"SUB1_TRIP");
        tlv(0x84, &[0x6b, 0x23, 0xb2, 0xa0, 0x80, 0x00, 0x00, 0x0a]);
        tlv(0x85, &[0x02]);
        tlv(0x86, &[0x00]);
        tlv(0x87, &[0x00]);
        tlv(0x88, &[0x02]);
        tlv(0x89, &[0x00]);
        tlv(0x8a, &[0x01]);
        tlv(0xab, &[0x83, 0x01, 0x01]);
        let mut apdu = vec![0x61, pdu.len() as u8];
        apdu.extend_from_slice(&pdu);
        apdu
    }

    /// A savPdu with one ASDU.
    pub(crate) fn sv_apdu(smpcnt: u16) -> Vec<u8> {
        let mut asdu = Vec::new();
        let mut tlv = |tag: u8, v: &[u8]| {
            asdu.push(tag);
            asdu.push(v.len() as u8);
            asdu.extend_from_slice(v);
        };
        tlv(0x80, b"SUB1MU01/LLN0$MS$smv1");
        tlv(0x82, &smpcnt.to_be_bytes());
        tlv(0x83, &[0, 0, 0, 1]);
        tlv(0x85, &[0x02]);
        tlv(0x87, &[0, 0, 0x03, 0xe8, 0, 0, 0, 0]);
        let mut seq = vec![0x30, asdu.len() as u8];
        seq.extend_from_slice(&asdu);
        let mut body = vec![0x80, 0x01, 0x01, 0xa2, seq.len() as u8];
        body.extend_from_slice(&seq);
        let mut apdu = vec![0x60, body.len() as u8];
        apdu.extend_from_slice(&body);
        apdu
    }

    /// One APDU with its header, the length as libiec61850 sends it:
    /// two more than the APDU.
    pub(crate) fn element(apdu_type: u8, appid: u16, apdu: &[u8]) -> Vec<u8> {
        let mut e = vec![apdu_type, 0x00];
        e.extend_from_slice(&appid.to_be_bytes());
        e.extend_from_slice(&(apdu.len() as u16 + 2).to_be_bytes());
        e.extend_from_slice(apdu);
        e
    }

    /// A version 2 message as libiec61850 sends it, with a signature
    /// after the payload.
    pub(crate) fn message_v2(spdu_id: u8, payload: &[u8], init_vector: &[u8]) -> Vec<u8> {
        let mut m = vec![0x01, 0x40, spdu_id, 24, 0x80, 18];
        m.extend_from_slice(&(20 + payload.len() as u32).to_be_bytes());
        m.extend_from_slice(&5u32.to_be_bytes()); // SPDU number
        m.extend_from_slice(&2u16.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // key times
        m.extend_from_slice(&7u32.to_be_bytes());
        m.push(init_vector.len() as u8);
        m.extend_from_slice(init_vector);
        m.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        m.extend_from_slice(payload);
        m.extend_from_slice(&[0x85, 0x10]);
        m.extend_from_slice(&[0xee; 16]);
        m
    }

    /// Where the payload length is in a version 2 message with no
    /// initialization vector.
    const PAYLOAD_LENGTH_AT: usize = 27;

    #[test]
    fn test_parse_goose_v2() {
        let apdu = goose_apdu();
        let m = message_v2(SPDU_ID_GOOSE, &element(APDU_GOOSE, 0x3001, &apdu), &[]);
        assert_eq!(probe(&m), Some(SPDU_ID_GOOSE));
        let (spdu, issues) = parse_spdu(&m).unwrap();
        assert!(issues.is_empty());
        assert_eq!(spdu.spdu_id, SPDU_ID_GOOSE);
        assert_eq!(spdu.spdu_number, 5);
        assert_eq!(spdu.version, 2);
        let s = spdu.session.unwrap();
        assert_eq!(s.key_id, 7);
        assert_eq!(s.security, Security::V2 { iv_length: 0 });
        assert_eq!(s.payload_length as usize, 6 + apdu.len());
        assert!(s.payload_decoded);
        assert_eq!(s.apdu_count, 1);
        assert_eq!(s.apdus[0].appid, 0x3001);
        assert_eq!(s.apdus[0].length as usize, apdu.len() + 2);
        assert_eq!(&m[s.apdus[0].range.clone()], &apdu[..]);
        assert_eq!(s.padding_length, None);
        assert_eq!(s.signature_length, 18);
    }

    #[test]
    fn test_parse_sv_and_encrypted() {
        let payload = element(APDU_SV, 0x4001, &sv_apdu(3));
        let m = message_v2(SPDU_ID_SV, &payload, &[]);
        let (spdu, issues) = parse_spdu(&m).unwrap();
        assert!(issues.is_empty());
        assert!(spdu.session.as_ref().unwrap().payload_decoded);

        // With an initialization vector the payload is not readable,
        // and that is no error.
        let mut cipher = payload.clone();
        cipher.iter_mut().for_each(|b| *b ^= 0x5a);
        let m = message_v2(SPDU_ID_SV, &cipher, &[0x11; 12]);
        let (spdu, issues) = parse_spdu(&m).unwrap();
        assert!(issues.is_empty());
        let s = spdu.session.unwrap();
        assert_eq!(s.security, Security::V2 { iv_length: 12 });
        assert!(!s.payload_decoded);
        assert!(s.apdus.is_empty());

        // Without one, it is.
        let m = message_v2(SPDU_ID_SV, &cipher, &[]);
        let (_, issues) = parse_spdu(&m).unwrap();
        assert_eq!(issues, vec![Issue::InvalidPayload]);
    }

    #[test]
    fn test_apdu_lengths() {
        // Two APDUs, with lengths as libiec61850 writes them: two octets
        // more than the APDU.
        let mut payload = element(APDU_GOOSE, 0x3001, &goose_apdu());
        payload.extend_from_slice(&element(APDU_SV, 0x4001, &sv_apdu(3)));
        let (apdus, count, decoded) = parse_payload(&payload, 0);
        assert!(decoded);
        assert_eq!(count, 2);
        assert_eq!(apdus[1].appid, 0x4001);
        assert_eq!(apdus[1].length as usize, sv_apdu(3).len() + 2);
        assert_eq!(&payload[apdus[1].range.clone()], sv_apdu(3).as_slice());

        // A length shorter than the APDU.
        let mut short = element(APDU_GOOSE, 0x3001, &goose_apdu());
        let len = (goose_apdu().len() - 1) as u16;
        short[4..6].copy_from_slice(&len.to_be_bytes());
        assert_eq!(parse_payload(&short, 0), (Vec::new(), 0, false));

        // BER lengths in long form, and cut short.
        assert_eq!(ber_size(&[0x61, 0x81, 0x01, 0x00]), Some(4));
        assert_eq!(ber_size(&[0x61, 0x82, 0x00, 0x01, 0x00]), Some(5));
        assert_eq!(ber_size(&[0x61, 0x82, 0x00, 0x02, 0x00]), None);
        assert_eq!(ber_size(&[0x61, 0x80]), None);
        assert_eq!(ber_size(&[0x61]), None);
    }

    #[test]
    fn test_parse_v1_two_apdus_and_padding() {
        let apdu = goose_apdu();
        let payload_len = 2 * (APDU_HEADER_LEN + apdu.len());
        let mut m = vec![0x01, 0x40, SPDU_ID_GOOSE, 24, 0x80, 22];
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&9u32.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0x3c, 0x00, 0x0a]);
        m.extend_from_slice(&[0, 2]); // no encryption, HMAC-SHA256-128
        m.extend_from_slice(&3u32.to_be_bytes());
        m.extend_from_slice(&(payload_len as u32).to_be_bytes());
        for appid in [0x3001u16, 0x3002] {
            m.extend_from_slice(&[APDU_GOOSE, 0x01]);
            m.extend_from_slice(&appid.to_be_bytes());
            m.extend_from_slice(&(apdu.len() as u16).to_be_bytes());
            m.extend_from_slice(&apdu);
        }
        m.extend_from_slice(&[PADDING_TAG, 2, 0, 0]);
        m.extend_from_slice(&[0xee; 16]);
        let (spdu, issues) = parse_spdu(&m).unwrap();
        assert!(issues.is_empty());
        assert_eq!(spdu.version, 1);
        let s = spdu.session.unwrap();
        assert_eq!(s.time_of_current_key, 0x3c);
        assert_eq!(s.time_to_next_key, 10);
        assert_eq!(
            s.security,
            Security::V1 {
                encryption_algorithm: 0,
                signature_algorithm: 2
            }
        );
        assert_eq!(s.key_id, 3);
        assert_eq!(s.apdu_count, 2);
        assert!(s.apdus.iter().all(|a| a.simulation));
        assert_eq!(s.apdus[1].appid, 0x3002);
        assert_eq!(s.padding_length, Some(2));
        assert_eq!(s.signature_length, 16);
    }

    #[test]
    fn test_parse_errors() {
        let m = message_v2(SPDU_ID_GOOSE, &element(APDU_GOOSE, 1, &goose_apdu()), &[]);
        assert_eq!(parse_spdu(&[]), Err(ParseError::InvalidTransportHeader));
        assert_eq!(
            parse_spdu(&[0x01, 0x20, 0xa1]),
            Err(ParseError::InvalidTransportHeader)
        );
        assert_eq!(
            parse_spdu(&[0xff, 0x40, 0xa1]),
            Err(ParseError::InvalidTransportHeader)
        );
        assert_eq!(parse_spdu(&m[..10]), Err(ParseError::InvalidSessionHeader));
        assert_eq!(probe(&m[..4]), None);

        // Up to the version, then nothing.
        let (spdu, issues) = parse_spdu(&m[..18]).unwrap();
        assert_eq!(issues, vec![Issue::TruncatedHeader]);
        assert_eq!(spdu.version, 2);
        assert!(spdu.session.is_none());

        let mut v3 = m.clone();
        v3[15] = 3;
        let (spdu, issues) = parse_spdu(&v3).unwrap();
        assert_eq!(issues, vec![Issue::UnsupportedVersion]);
        assert_eq!(spdu.version, 3);

        // A payload longer than the message.
        let (spdu, issues) = parse_spdu(&m[..40]).unwrap();
        assert_eq!(issues, vec![Issue::InvalidPayloadLength]);
        assert!(!spdu.session.unwrap().payload_decoded);

        // An APDU header cut short.
        let mut short = m.clone();
        short[PAYLOAD_LENGTH_AT..PAYLOAD_LENGTH_AT + 4].copy_from_slice(&3u32.to_be_bytes());
        let (_, issues) = parse_spdu(&short).unwrap();
        assert_eq!(issues, vec![Issue::InvalidPayload]);
    }

    #[test]
    fn test_max_apdus() {
        // APDU lengths that are those of the APDUs.
        let apdu = goose_apdu();
        let mut one = element(APDU_GOOSE, 0x3001, &apdu);
        one[4..6].copy_from_slice(&(apdu.len() as u16).to_be_bytes());
        let payload = one.repeat(70);
        let m = message_v2(SPDU_ID_GOOSE, &payload, &[]);
        let (spdu, issues) = parse_spdu(&m).unwrap();
        assert!(issues.is_empty());
        let s = spdu.session.unwrap();
        assert!(s.payload_decoded);
        assert_eq!(s.apdu_count, 70);
        assert_eq!(s.apdus.len(), MAX_APDUS);

        // With the lengths of libiec61850, two more than the APDU.
        let payload = element(APDU_GOOSE, 0x3001, &apdu).repeat(2);
        let m = message_v2(SPDU_ID_GOOSE, &payload, &[]);
        let (spdu, issues) = parse_spdu(&m).unwrap();
        assert!(issues.is_empty());
        assert_eq!(spdu.session.unwrap().apdu_count, 2);
    }
}
