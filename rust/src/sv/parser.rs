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

//! Parser for the BER encoded savPdu of IEC 61850-9-2 Sampled Values.
//!
//! The 8 byte header in front of it is the same as for GOOSE. The
//! parser borrows from the frame and allocates nothing: the ASDUs are
//! walked one after the other with [`SvAsduIter`].

use nom8::error::ErrorKind;
use nom8::IResult;

use crate::goose::parser::{
    expect_tlv, fail, optional_tlv, parse_header, GooseHeader, GOOSE_HEADER_LEN,
};

/// Tag of the savPdu, [APPLICATION 0] IMPLICIT SEQUENCE.
pub const SV_TAG_PDU: u8 = 0x60;

const TAG_NOASDU: u8 = 0x80;
const TAG_SECURITY: u8 = 0x81;
const TAG_SECURITY_CONSTRUCTED: u8 = 0xa1;
const TAG_SEQASDU: u8 = 0xa2;
const TAG_ASDU: u8 = 0x30;

const TAG_SVID: u8 = 0x80;
const TAG_DATSET: u8 = 0x81;
const TAG_SMPCNT: u8 = 0x82;
const TAG_CONFREV: u8 = 0x83;
const TAG_REFRTM: u8 = 0x84;
const TAG_SMPSYNCH: u8 = 0x85;
const TAG_SMPRATE: u8 = 0x86;
const TAG_SEQDATA: u8 = 0x87;
const TAG_SMPMOD: u8 = 0x88;
const TAG_GMIDENTITY: u8 = 0x89;

/// Length of refrTm, an IEC 61850 UtcTime.
pub const SV_UTCTIME_LEN: usize = 8;
/// Length of gmIdentity, the EUI-64 of the grandmaster clock.
pub const SV_GMIDENTITY_LEN: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub struct SvPdu<'a> {
    /// Number of ASDUs the frame announces.
    pub no_asdu: u16,
    /// Encoded content of seqASDU, the ASDUs one after the other.
    pub seq_asdu: &'a [u8],
}

/// One ASDU: the samples of one stream at one instant.
#[derive(Debug, PartialEq, Eq)]
pub struct SvAsdu<'a> {
    pub svid: &'a [u8],
    pub datset: Option<&'a [u8]>,
    pub smpcnt: u16,
    pub confrev: u32,
    /// UtcTime of the refresh, 8 bytes.
    pub refrtm: Option<&'a [u8]>,
    pub smpsynch: Option<u8>,
    pub smprate: Option<u16>,
    /// The values of the data set, as sent.
    pub seq_data: &'a [u8],
    pub smpmod: Option<u16>,
    pub gmidentity: Option<&'a [u8]>,
}

/// An unsigned value sent as a fixed size OCTET STRING, big endian. A
/// shorter encoding, as a BER INTEGER would use, is accepted too.
fn octets_unsigned(v: &[u8], max: usize) -> Option<u32> {
    if v.is_empty() || v.len() > max {
        return None;
    }
    Some(v.iter().fold(0u32, |acc, b| (acc << 8) | *b as u32))
}

fn optional_unsigned<'a>(i: &'a [u8], tag: u8, max: usize) -> IResult<&'a [u8], Option<u32>> {
    let (i, v) = optional_tlv(i, tag)?;
    match v {
        Some(v) => match octets_unsigned(v, max) {
            Some(n) => Ok((i, Some(n))),
            None => fail(i, ErrorKind::Verify),
        },
        None => Ok((i, None)),
    }
}

/// Parse the savPdu, starting at its [APPLICATION 0] tag.
pub fn parse_pdu(i: &[u8]) -> IResult<&[u8], SvPdu<'_>> {
    let (rem, pdu) = expect_tlv(i, SV_TAG_PDU)?;
    let (p, no_asdu) = expect_tlv(pdu, TAG_NOASDU)?;
    let Some(no_asdu) = octets_unsigned(no_asdu, 2) else {
        return fail(p, ErrorKind::Verify);
    };
    // The security field is reserved for future use.
    let p = match p.first() {
        Some(&TAG_SECURITY) => expect_tlv(p, TAG_SECURITY)?.0,
        Some(&TAG_SECURITY_CONSTRUCTED) => expect_tlv(p, TAG_SECURITY_CONSTRUCTED)?.0,
        _ => p,
    };
    let (p, seq_asdu) = expect_tlv(p, TAG_SEQASDU)?;
    if !p.is_empty() {
        return fail(p, ErrorKind::Eof);
    }
    Ok((
        rem,
        SvPdu {
            no_asdu: no_asdu as u16,
            seq_asdu,
        },
    ))
}

/// Parse one ASDU, starting at its SEQUENCE tag.
pub fn parse_asdu(i: &[u8]) -> IResult<&[u8], SvAsdu<'_>> {
    let (rem, asdu) = expect_tlv(i, TAG_ASDU)?;
    let (p, svid) = expect_tlv(asdu, TAG_SVID)?;
    let (p, datset) = optional_tlv(p, TAG_DATSET)?;
    let (p, smpcnt) = expect_tlv(p, TAG_SMPCNT)?;
    let Some(smpcnt) = octets_unsigned(smpcnt, 2) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, confrev) = expect_tlv(p, TAG_CONFREV)?;
    let Some(confrev) = octets_unsigned(confrev, 4) else {
        return fail(p, ErrorKind::Verify);
    };
    let (p, refrtm) = optional_tlv(p, TAG_REFRTM)?;
    if refrtm.is_some_and(|t| t.len() != SV_UTCTIME_LEN) {
        return fail(p, ErrorKind::LengthValue);
    }
    let (p, smpsynch) = optional_unsigned(p, TAG_SMPSYNCH, 1)?;
    let (p, smprate) = optional_unsigned(p, TAG_SMPRATE, 2)?;
    let (p, seq_data) = expect_tlv(p, TAG_SEQDATA)?;
    let (p, smpmod) = optional_unsigned(p, TAG_SMPMOD, 2)?;
    let (p, gmidentity) = optional_tlv(p, TAG_GMIDENTITY)?;
    if gmidentity.is_some_and(|g| g.len() != SV_GMIDENTITY_LEN) {
        return fail(p, ErrorKind::LengthValue);
    }
    if !p.is_empty() {
        return fail(p, ErrorKind::Eof);
    }
    Ok((
        rem,
        SvAsdu {
            svid,
            datset,
            smpcnt: smpcnt as u16,
            confrev,
            refrtm,
            smpsynch: smpsynch.map(|v| v as u8),
            smprate: smprate.map(|v| v as u16),
            seq_data,
            smpmod: smpmod.map(|v| v as u16),
            gmidentity,
        },
    ))
}

/// Iterator over the ASDUs of seqASDU. It stops at the first ASDU that
/// is not valid, after returning the error.
pub struct SvAsduIter<'a> {
    rem: &'a [u8],
}

impl<'a> SvAsduIter<'a> {
    pub fn new(seq_asdu: &'a [u8]) -> Self {
        Self { rem: seq_asdu }
    }
}

impl<'a> Iterator for SvAsduIter<'a> {
    type Item = Result<SvAsdu<'a>, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.is_empty() {
            return None;
        }
        match parse_asdu(self.rem) {
            Ok((rem, asdu)) => {
                self.rem = rem;
                Some(Ok(asdu))
            }
            Err(_) => {
                self.rem = &[];
                Some(Err(()))
            }
        }
    }
}

/// Parse a frame from the start of the header. Bytes past the Length
/// of the header, such as Ethernet padding, are ignored.
pub fn parse_frame(i: &[u8]) -> IResult<&[u8], (GooseHeader, SvPdu<'_>)> {
    let (_, hdr) = parse_header(i)?;
    let len = hdr.length as usize;
    if len < GOOSE_HEADER_LEN || len > i.len() {
        return fail(i, ErrorKind::LengthValue);
    }
    let (_, pdu) = parse_pdu(&i[GOOSE_HEADER_LEN..len])?;
    Ok((&i[len..], (hdr, pdu)))
}

/// The first ASDU of a frame. The ASDUs of a frame all come from the
/// same control block, so they share svID, datSet and confRev.
pub fn first_asdu(frame: &[u8]) -> Option<SvAsdu<'_>> {
    let (_, (_, pdu)) = parse_frame(frame).ok()?;
    SvAsduIter::new(pdu.seq_asdu).next()?.ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// BER tag, short or long length, and value.
    pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if value.len() < 0x80 {
            v.push(value.len() as u8);
        } else if value.len() < 0x100 {
            v.extend_from_slice(&[0x81, value.len() as u8]);
        } else {
            v.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]);
        }
        v.extend_from_slice(value);
        v
    }

    /// An ASDU of the 9-2LE profile: 8 values with their quality.
    pub fn asdu_9_2le(svid: &str, smpcnt: u16) -> Vec<u8> {
        let mut data = Vec::new();
        for n in 0..8i32 {
            data.extend_from_slice(&(n * 1000 - 3000).to_be_bytes());
            let quality: u32 = if n == 3 { 0x0000_0802 } else { 0 };
            data.extend_from_slice(&quality.to_be_bytes());
        }
        let mut body = tlv(TAG_SVID, svid.as_bytes());
        body.extend(tlv(TAG_SMPCNT, &smpcnt.to_be_bytes()));
        body.extend(tlv(TAG_CONFREV, &[0, 0, 0, 1]));
        body.extend(tlv(TAG_SMPSYNCH, &[2]));
        body.extend(tlv(TAG_SEQDATA, &data));
        tlv(TAG_ASDU, &body)
    }

    /// A frame from the start of the header, with no_asdu announced
    /// and the given ASDUs.
    pub fn frame(appid: u16, no_asdu: u8, asdus: &[Vec<u8>]) -> Vec<u8> {
        let seq: Vec<u8> = asdus.concat();
        let mut pdu = tlv(TAG_NOASDU, &[no_asdu]);
        pdu.extend(tlv(TAG_SEQASDU, &seq));
        let pdu = tlv(SV_TAG_PDU, &pdu);
        let len = (GOOSE_HEADER_LEN + pdu.len()) as u16;
        let mut f = Vec::new();
        f.extend_from_slice(&appid.to_be_bytes());
        f.extend_from_slice(&len.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 0]);
        f.extend(pdu);
        f
    }

    #[test]
    fn test_parse_frame() {
        let f = frame(
            0x4000,
            2,
            &[asdu_9_2le("MU01", 291), asdu_9_2le("MU01", 292)],
        );
        let (rem, (hdr, pdu)) = parse_frame(&f).unwrap();
        assert!(rem.is_empty());
        assert_eq!(hdr.appid, 0x4000);
        assert_eq!(pdu.no_asdu, 2);
        let asdus: Vec<_> = SvAsduIter::new(pdu.seq_asdu).collect();
        assert_eq!(asdus.len(), 2);
        let a = asdus[1].as_ref().unwrap();
        assert_eq!(a.svid, b"MU01");
        assert_eq!(a.smpcnt, 292);
        assert_eq!(a.confrev, 1);
        assert_eq!(a.smpsynch, Some(2));
        assert_eq!(a.seq_data.len(), 64);
        assert_eq!(a.datset, None);
        assert_eq!(first_asdu(&f).unwrap().smpcnt, 291);
    }

    #[test]
    fn test_optional_fields() {
        let mut body = tlv(TAG_SVID, b"MU02");
        body.extend(tlv(TAG_DATSET, b"MU02/LLN0$PhsMeas1"));
        body.extend(tlv(TAG_SMPCNT, &[0x0f]));
        body.extend(tlv(TAG_CONFREV, &[0, 0, 0, 7]));
        body.extend(tlv(TAG_REFRTM, &[0x6b, 0x23, 0xb2, 0xa0, 0x80, 0, 0, 0x0a]));
        body.extend(tlv(TAG_SMPSYNCH, &[1]));
        body.extend(tlv(TAG_SMPRATE, &[0x00, 0x50]));
        body.extend(tlv(TAG_SEQDATA, &[1, 2, 3]));
        body.extend(tlv(TAG_SMPMOD, &[0]));
        body.extend(tlv(TAG_GMIDENTITY, &[0, 0x1b, 0x19, 0xff, 0xfe, 0, 0, 1]));
        let asdu = tlv(TAG_ASDU, &body);
        let (_, a) = parse_asdu(&asdu).unwrap();
        assert_eq!(a.datset, Some(&b"MU02/LLN0$PhsMeas1"[..]));
        assert_eq!(a.smpcnt, 15);
        assert_eq!(a.confrev, 7);
        assert!(a.refrtm.is_some());
        assert_eq!(a.smprate, Some(80));
        assert_eq!(a.smpmod, Some(0));
        assert_eq!(a.seq_data, &[1, 2, 3]);
        assert!(a.gmidentity.is_some());
    }

    #[test]
    fn test_invalid() {
        // smpCnt of 3 bytes.
        let mut body = tlv(TAG_SVID, b"MU01");
        body.extend(tlv(TAG_SMPCNT, &[0, 1, 2]));
        body.extend(tlv(TAG_CONFREV, &[1]));
        body.extend(tlv(TAG_SEQDATA, &[]));
        assert!(parse_asdu(&tlv(TAG_ASDU, &body)).is_err());
        // No seqData.
        let mut body = tlv(TAG_SVID, b"MU01");
        body.extend(tlv(TAG_SMPCNT, &[1]));
        body.extend(tlv(TAG_CONFREV, &[1]));
        assert!(parse_asdu(&tlv(TAG_ASDU, &body)).is_err());
        // Length past the frame.
        let mut f = frame(0x4000, 1, &[asdu_9_2le("MU01", 1)]);
        f[3] = f[3].wrapping_add(1);
        assert!(parse_frame(&f).is_err());
        // Not a savPdu.
        let mut f = frame(0x4000, 1, &[asdu_9_2le("MU01", 1)]);
        f[GOOSE_HEADER_LEN] = 0x61;
        assert!(parse_frame(&f).is_err());
        assert!(parse_frame(&[]).is_err());
    }
}
