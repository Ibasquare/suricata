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

//! Parser for the GOOSE header and the BER encoded IECGoosePdu of
//! IEC 61850-8-1.
//!
//! The parser works on a single frame and borrows from it: nothing is
//! allocated. The values of the data set (allData) are not decoded up
//! front; they are walked on demand with [`parse_data`].

use nom8::bytes::complete::take;
use nom8::error::{make_error, ErrorKind};
use nom8::number::complete::{be_u16, be_u8};
use nom8::{Err, IResult, Parser};

/// Length of the header in front of the PDU: APPID, Length, Reserved 1
/// and Reserved 2.
pub const GOOSE_HEADER_LEN: usize = 8;

/// Maximum nesting of structures and arrays in the data set.
pub const GOOSE_MAX_DATA_DEPTH: u32 = 16;

/// Bit 15 of Reserved 1 is the simulation flag (IEC 61850-8-1 Ed. 2).
pub const GOOSE_RESERVED1_SIMULATION: u16 = 0x8000;

/// Tag of the GSE management PDU, [APPLICATION 0].
pub const GOOSE_TAG_MNGT_PDU: u8 = 0x60;
/// Tag of the GOOSE PDU, [APPLICATION 1] IMPLICIT SEQUENCE.
pub const GOOSE_TAG_PDU: u8 = 0x61;

const TAG_GOCBREF: u8 = 0x80;
const TAG_TAL: u8 = 0x81;
const TAG_DATSET: u8 = 0x82;
const TAG_GOID: u8 = 0x83;
const TAG_T: u8 = 0x84;
const TAG_STNUM: u8 = 0x85;
const TAG_SQNUM: u8 = 0x86;
const TAG_SIMULATION: u8 = 0x87;
const TAG_CONFREV: u8 = 0x88;
const TAG_NDSCOM: u8 = 0x89;
const TAG_NUMDATSETENTRIES: u8 = 0x8a;
const TAG_ALLDATA: u8 = 0xab;
/// Optional security field of the first edition, [12] ANY.
const TAG_SECURITY: u8 = 0x8c;
const TAG_SECURITY_CONSTRUCTED: u8 = 0xac;

/// Length of an IEC 61850 UtcTime: seconds, fraction and quality.
pub const GOOSE_UTCTIME_LEN: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub struct GooseHeader {
    pub appid: u16,
    /// Length from the start of APPID to the end of the PDU.
    pub length: u16,
    pub reserved1: u16,
    pub reserved2: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GoosePdu<'a> {
    pub gocbref: &'a [u8],
    pub time_allowed_to_live: u32,
    pub datset: &'a [u8],
    pub goid: Option<&'a [u8]>,
    /// UtcTime of the last state change, 8 bytes.
    pub t: &'a [u8],
    pub stnum: u32,
    pub sqnum: u32,
    pub simulation: bool,
    pub confrev: u32,
    pub ndscom: bool,
    pub num_dataset_entries: u32,
    /// Encoded content of allData, a SEQUENCE OF Data.
    pub all_data: &'a [u8],
}

/// One value of the data set, as the MMS Data CHOICE of ISO 9506-2.
/// Arrays and structures keep their encoded content, which is walked
/// with [`parse_data`] in turn.
#[derive(Debug, PartialEq)]
pub enum GooseData<'a> {
    Array(&'a [u8]),
    Structure(&'a [u8]),
    Boolean(bool),
    BitString {
        unused: u8,
        bits: &'a [u8],
    },
    Integer(i64),
    Unsigned(u64),
    FloatingPoint(f64),
    OctetString(&'a [u8]),
    VisibleString(&'a [u8]),
    BinaryTime(&'a [u8]),
    Bcd(i64),
    BooleanArray {
        unused: u8,
        bits: &'a [u8],
    },
    ObjId(&'a [u8]),
    MmsString(&'a [u8]),
    UtcTime(&'a [u8]),
    /// A tag this parser does not know, with its encoded value.
    Unknown {
        tag: u8,
        value: &'a [u8],
    },
}

pub(crate) fn fail<T>(i: &[u8], kind: ErrorKind) -> IResult<&[u8], T> {
    Err(Err::Error(make_error(i, kind)))
}

pub fn parse_header(i: &[u8]) -> IResult<&[u8], GooseHeader> {
    let (i, appid) = be_u16(i)?;
    let (i, length) = be_u16(i)?;
    let (i, reserved1) = be_u16(i)?;
    let (i, reserved2) = be_u16(i)?;
    Ok((
        i,
        GooseHeader {
            appid,
            length,
            reserved1,
            reserved2,
        },
    ))
}

/// BER definite length, short or long form. The indefinite form is not
/// allowed in GOOSE.
fn parse_ber_length(i: &[u8]) -> IResult<&[u8], usize> {
    let (i, first) = be_u8(i)?;
    if first < 0x80 {
        return Ok((i, first as usize));
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 4 {
        return fail(i, ErrorKind::LengthValue);
    }
    let (i, bytes) = take(n).parse(i)?;
    let len = bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
    Ok((i, len))
}

/// A BER tag, length and value. GOOSE only uses single octet tags.
pub(crate) fn parse_tlv(i: &[u8]) -> IResult<&[u8], (u8, &[u8])> {
    let (i, tag) = be_u8(i)?;
    if tag & 0x1f == 0x1f {
        return fail(i, ErrorKind::Tag);
    }
    let (i, len) = parse_ber_length(i)?;
    let (i, value) = take(len).parse(i)?;
    Ok((i, (tag, value)))
}

pub(crate) fn expect_tlv(i: &[u8], tag: u8) -> IResult<&[u8], &[u8]> {
    let (rem, (t, value)) = parse_tlv(i)?;
    if t != tag {
        return fail(i, ErrorKind::Tag);
    }
    Ok((rem, value))
}

pub(crate) fn optional_tlv(i: &[u8], tag: u8) -> IResult<&[u8], Option<&[u8]>> {
    if i.first() == Some(&tag) {
        let (i, value) = expect_tlv(i, tag)?;
        return Ok((i, Some(value)));
    }
    Ok((i, None))
}

/// Two's complement content of a BER INTEGER, at most 8 bytes.
pub fn ber_integer(v: &[u8]) -> Option<i64> {
    if v.is_empty() || v.len() > 8 {
        return None;
    }
    let init: i64 = if v[0] & 0x80 != 0 { -1 } else { 0 };
    Some(v.iter().fold(init, |acc, b| (acc << 8) | *b as i64))
}

/// Content of a BER INTEGER that holds an unsigned value of up to 64
/// bits, so at most 9 bytes with a leading zero.
pub fn ber_unsigned(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 9 || v[0] & 0x80 != 0 {
        return None;
    }
    if v.len() == 9 && v[0] != 0 {
        return None;
    }
    Some(v.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
}

fn ber_u32(v: &[u8]) -> Option<u32> {
    ber_unsigned(v).and_then(|n| u32::try_from(n).ok())
}

fn ber_boolean(v: &[u8]) -> Option<bool> {
    if v.len() != 1 {
        return None;
    }
    Some(v[0] != 0)
}

/// Parse the IECGoosePdu, starting at its [APPLICATION 1] tag.
pub fn parse_pdu(i: &[u8]) -> IResult<&[u8], GoosePdu<'_>> {
    let (rem, pdu) = expect_tlv(i, GOOSE_TAG_PDU)?;

    let (p, gocbref) = expect_tlv(pdu, TAG_GOCBREF)?;
    let (p, tal) = expect_tlv(p, TAG_TAL)?;
    let Some(time_allowed_to_live) = ber_u32(tal) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, datset) = expect_tlv(p, TAG_DATSET)?;
    let (p, goid) = optional_tlv(p, TAG_GOID)?;
    let (p, t) = expect_tlv(p, TAG_T)?;
    if t.len() != GOOSE_UTCTIME_LEN {
        return fail(p, ErrorKind::LengthValue);
    }
    let (p, stnum) = expect_tlv(p, TAG_STNUM)?;
    let Some(stnum) = ber_u32(stnum) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, sqnum) = expect_tlv(p, TAG_SQNUM)?;
    let Some(sqnum) = ber_u32(sqnum) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, simulation) = optional_tlv(p, TAG_SIMULATION)?;
    let simulation = match simulation {
        Some(v) => match ber_boolean(v) {
            Some(b) => b,
            None => return fail(p, ErrorKind::Verify),
        },
        None => false,
    };
    let (p, confrev) = expect_tlv(p, TAG_CONFREV)?;
    let Some(confrev) = ber_u32(confrev) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, ndscom) = optional_tlv(p, TAG_NDSCOM)?;
    let ndscom = match ndscom {
        Some(v) => match ber_boolean(v) {
            Some(b) => b,
            None => return fail(p, ErrorKind::Verify),
        },
        None => false,
    };
    let (p, entries) = expect_tlv(p, TAG_NUMDATSETENTRIES)?;
    let Some(num_dataset_entries) = ber_u32(entries) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, all_data) = expect_tlv(p, TAG_ALLDATA)?;
    // The first edition allows a trailing security field.
    let p = match p.first() {
        Some(&TAG_SECURITY) => expect_tlv(p, TAG_SECURITY)?.0,
        Some(&TAG_SECURITY_CONSTRUCTED) => expect_tlv(p, TAG_SECURITY_CONSTRUCTED)?.0,
        _ => p,
    };
    if !p.is_empty() {
        return fail(p, ErrorKind::Eof);
    }

    Ok((
        rem,
        GoosePdu {
            gocbref,
            time_allowed_to_live,
            datset,
            goid,
            t,
            stnum,
            sqnum,
            simulation,
            confrev,
            ndscom,
            num_dataset_entries,
            all_data,
        },
    ))
}

/// Parse a frame from the start of the GOOSE header. Bytes past the
/// Length of the header, such as Ethernet padding, are ignored.
pub fn parse_frame(i: &[u8]) -> IResult<&[u8], (GooseHeader, GoosePdu<'_>)> {
    let (_, hdr) = parse_header(i)?;
    let len = hdr.length as usize;
    if len < GOOSE_HEADER_LEN || len > i.len() {
        return fail(i, ErrorKind::LengthValue);
    }
    let (_, pdu) = parse_pdu(&i[GOOSE_HEADER_LEN..len])?;
    Ok((&i[len..], (hdr, pdu)))
}

fn bit_string(v: &[u8]) -> Option<(u8, &[u8])> {
    let (&unused, bits) = v.split_first()?;
    if unused > 7 || (bits.is_empty() && unused != 0) {
        return None;
    }
    Some((unused, bits))
}

/// FloatingPoint of IEC 61850-8-1: the exponent width, then an IEEE 754
/// single or double precision value.
fn floating_point(v: &[u8]) -> Option<f64> {
    match v {
        [8, a, b, c, d] => Some(f32::from_be_bytes([*a, *b, *c, *d]) as f64),
        [11, rest @ ..] if rest.len() == 8 => {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(rest);
            Some(f64::from_be_bytes(bytes))
        }
        _ => None,
    }
}

/// Parse one value of the data set.
pub fn parse_data(i: &[u8]) -> IResult<&[u8], GooseData<'_>> {
    let (rem, (tag, v)) = parse_tlv(i)?;
    let data = match tag {
        0xa1 => GooseData::Array(v),
        0xa2 => GooseData::Structure(v),
        0x83 => match ber_boolean(v) {
            Some(b) => GooseData::Boolean(b),
            None => return fail(i, ErrorKind::Verify),
        },
        0x84 => match bit_string(v) {
            Some((unused, bits)) => GooseData::BitString { unused, bits },
            None => return fail(i, ErrorKind::Verify),
        },
        0x85 => match ber_integer(v) {
            Some(n) => GooseData::Integer(n),
            None => return fail(i, ErrorKind::Verify),
        },
        0x86 => match ber_unsigned(v) {
            Some(n) => GooseData::Unsigned(n),
            None => return fail(i, ErrorKind::Verify),
        },
        0x87 => match floating_point(v) {
            Some(f) => GooseData::FloatingPoint(f),
            None => return fail(i, ErrorKind::Verify),
        },
        0x89 => GooseData::OctetString(v),
        0x8a => GooseData::VisibleString(v),
        0x8c => GooseData::BinaryTime(v),
        0x8d => match ber_integer(v) {
            Some(n) => GooseData::Bcd(n),
            None => return fail(i, ErrorKind::Verify),
        },
        0x8e => match bit_string(v) {
            Some((unused, bits)) => GooseData::BooleanArray { unused, bits },
            None => return fail(i, ErrorKind::Verify),
        },
        0x8f => GooseData::ObjId(v),
        0x90 => GooseData::MmsString(v),
        0x91 => {
            if v.len() != GOOSE_UTCTIME_LEN {
                return fail(i, ErrorKind::LengthValue);
            }
            GooseData::UtcTime(v)
        }
        _ => GooseData::Unknown { tag, value: v },
    };
    Ok((rem, data))
}

/// Walk a list of values and the arrays and structures inside it.
/// Returns the number of values at the top of the list, or None if a
/// value is malformed or the nesting is deeper than
/// [`GOOSE_MAX_DATA_DEPTH`].
pub fn check_data_list(mut i: &[u8], depth: u32) -> Option<u32> {
    if depth >= GOOSE_MAX_DATA_DEPTH {
        return None;
    }
    let mut count: u32 = 0;
    while !i.is_empty() {
        let (rem, data) = parse_data(i).ok()?;
        match data {
            GooseData::Array(v) | GooseData::Structure(v) => {
                check_data_list(v, depth + 1)?;
            }
            _ => {}
        }
        count = count.saturating_add(1);
        i = rem;
    }
    Some(count)
}

/// UtcTime as seconds, microseconds and the quality octet.
pub fn utc_time(t: &[u8]) -> Option<(u32, u32, u8)> {
    if t.len() != GOOSE_UTCTIME_LEN {
        return None;
    }
    let secs = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
    let fraction = u32::from_be_bytes([0, t[4], t[5], t[6]]);
    let usecs = ((fraction as u64 * 1_000_000) >> 24) as u32;
    Some((secs, usecs, t[7]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GOOSE frame from the start of its header: a trip data set
    /// with a boolean, its quality and its time stamp.
    const FRAME: &str = "1001007500000000616b8016494544314354524c2f4c4c4e3024474f246763623031\
810207d08215494544314354524c2f4c4c4e302444535f547269708309494544315f54726970\
84086b23b2a08000000a8501018601008801018901008a0103ab12830100840303000091086b\
23b2a08000000a";

    fn frame() -> Vec<u8> {
        (0..FRAME.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&FRAME[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_parse_frame() {
        let buf = frame();
        let (rem, (hdr, pdu)) = parse_frame(&buf).unwrap();
        assert!(rem.is_empty());
        assert_eq!(
            hdr,
            GooseHeader {
                appid: 0x1001,
                length: 117,
                reserved1: 0,
                reserved2: 0
            }
        );
        assert_eq!(pdu.gocbref, b"IED1CTRL/LLN0$GO$gcb01");
        assert_eq!(pdu.time_allowed_to_live, 2000);
        assert_eq!(pdu.datset, b"IED1CTRL/LLN0$DS_Trip");
        assert_eq!(pdu.goid, Some(&b"IED1_Trip"[..]));
        assert_eq!(utc_time(pdu.t), Some((1797501600, 500000, 0x0a)));
        assert_eq!(pdu.stnum, 1);
        assert_eq!(pdu.sqnum, 0);
        assert!(!pdu.simulation);
        assert_eq!(pdu.confrev, 1);
        assert!(!pdu.ndscom);
        assert_eq!(pdu.num_dataset_entries, 3);
        assert_eq!(check_data_list(pdu.all_data, 0), Some(3));

        let (i, data) = parse_data(pdu.all_data).unwrap();
        assert_eq!(data, GooseData::Boolean(false));
        let (i, data) = parse_data(i).unwrap();
        assert_eq!(
            data,
            GooseData::BitString {
                unused: 3,
                bits: &[0, 0]
            }
        );
        let (i, data) = parse_data(i).unwrap();
        assert!(matches!(data, GooseData::UtcTime(_)));
        assert!(i.is_empty());
    }

    #[test]
    fn test_parse_frame_padding() {
        // Ethernet padding after the PDU is not part of the frame.
        let mut buf = frame();
        buf.extend_from_slice(&[0, 0, 0, 0]);
        let (rem, (hdr, _)) = parse_frame(&buf).unwrap();
        assert_eq!(hdr.length, 117);
        assert_eq!(rem, &[0, 0, 0, 0]);
    }

    #[test]
    fn test_parse_frame_bad_length() {
        let mut buf = frame();
        // Length past the end of the frame.
        buf[3] = 0xff;
        assert!(parse_frame(&buf).is_err());
        // Length shorter than the header.
        buf[3] = 4;
        assert!(parse_frame(&buf).is_err());
    }

    #[test]
    fn test_parse_pdu_truncated() {
        let buf = frame();
        for n in GOOSE_HEADER_LEN..buf.len() {
            assert!(parse_pdu(&buf[GOOSE_HEADER_LEN..n]).is_err());
        }
    }

    #[test]
    fn test_parse_pdu_wrong_tag() {
        let mut buf = frame();
        // stNum tag replaced by another one.
        let pos = buf
            .windows(3)
            .position(|w| w == [0x85, 0x01, 0x01])
            .unwrap();
        buf[pos] = 0x95;
        assert!(parse_pdu(&buf[GOOSE_HEADER_LEN..]).is_err());
    }

    #[test]
    fn test_ber_length() {
        assert_eq!(parse_ber_length(&[0x05]).unwrap().1, 5);
        assert_eq!(parse_ber_length(&[0x81, 0x80]).unwrap().1, 0x80);
        assert_eq!(parse_ber_length(&[0x82, 0x01, 0x00]).unwrap().1, 0x100);
        // Indefinite length.
        assert!(parse_ber_length(&[0x80]).is_err());
        // Too many length octets.
        assert!(parse_ber_length(&[0x85, 1, 2, 3, 4, 5]).is_err());
    }

    #[test]
    fn test_ber_integers() {
        assert_eq!(ber_integer(&[0x7f]), Some(127));
        assert_eq!(ber_integer(&[0xff]), Some(-1));
        assert_eq!(ber_integer(&[0xd6]), Some(-42));
        assert_eq!(ber_integer(&[]), None);
        assert_eq!(ber_integer(&[0; 9]), None);
        assert_eq!(
            ber_unsigned(&[0x00, 0xee, 0x6b, 0x28, 0x00]),
            Some(4000000000)
        );
        assert_eq!(ber_unsigned(&[0x80]), None);
        assert_eq!(
            ber_unsigned(&[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Some(u64::MAX)
        );
        assert_eq!(ber_unsigned(&[1, 0, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(ber_u32(&[0x01, 0x00, 0x00, 0x00, 0x00]), None);
    }

    #[test]
    fn test_parse_data_types() {
        // Float 50.0 as single precision.
        let (_, d) = parse_data(&[0x87, 0x05, 0x08, 0x42, 0x48, 0x00, 0x00]).unwrap();
        assert_eq!(d, GooseData::FloatingPoint(50.0));
        // Float with a bad exponent width.
        assert!(parse_data(&[0x87, 0x05, 0x09, 0x42, 0x48, 0x00, 0x00]).is_err());
        // Boolean of two bytes.
        assert!(parse_data(&[0x83, 0x02, 0x00, 0x00]).is_err());
        // Bit string with more than 7 unused bits.
        assert!(parse_data(&[0x84, 0x02, 0x08, 0x00]).is_err());
        // Unknown tags are kept.
        let (_, d) = parse_data(&[0x95, 0x01, 0x07]).unwrap();
        assert_eq!(
            d,
            GooseData::Unknown {
                tag: 0x95,
                value: &[0x07]
            }
        );
    }

    #[test]
    fn test_check_data_list_depth() {
        // Structures nested one level deeper than allowed.
        let mut buf: Vec<u8> = vec![0x83, 0x01, 0x00];
        for _ in 0..GOOSE_MAX_DATA_DEPTH {
            let mut outer = vec![0xa2, buf.len() as u8];
            outer.extend_from_slice(&buf);
            buf = outer;
        }
        assert_eq!(check_data_list(&buf, 0), None);
        // One level less is fine.
        assert_eq!(check_data_list(&buf[2..], 0), Some(1));
    }
}
