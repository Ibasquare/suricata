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

//! The OSI session (ISO 8327-1), presentation (ISO 8823-1) and ACSE
//! (ISO 8650-1) layers between COTP and MMS. Only what is needed to
//! reach the MMS PDUs and to log the association is read.

use super::ber::{self, Tlv, CLASS_APPLICATION, CLASS_CONTEXT, CLASS_UNIVERSAL};

/// Session SPDU identifiers.
pub const SPDU_GIVE_TOKENS_OR_DATA: u8 = 1;
pub const SPDU_NOT_FINISHED: u8 = 8;
pub const SPDU_FINISH: u8 = 9;
pub const SPDU_DISCONNECT: u8 = 10;
pub const SPDU_REFUSE: u8 = 12;
pub const SPDU_CONNECT: u8 = 13;
pub const SPDU_ACCEPT: u8 = 14;
pub const SPDU_ABORT: u8 = 25;
pub const SPDU_ABORT_ACCEPT: u8 = 26;

/// Session parameter groups that carry the user data.
const PGI_USER_DATA: u8 = 193;
const PGI_EXTENDED_USER_DATA: u8 = 194;
/// Reason code of a refuse SPDU: the reason, then the user data.
const PI_REASON_CODE: u8 = 50;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SessionKind {
    Connect,
    Accept,
    Refuse,
    Finish,
    Disconnect,
    NotFinished,
    Abort,
    AbortAccept,
    Data,
}

impl SessionKind {
    pub fn to_str(self) -> &'static str {
        match self {
            SessionKind::Connect => "connect",
            SessionKind::Accept => "accept",
            SessionKind::Refuse => "refuse",
            SessionKind::Finish => "finish",
            SessionKind::Disconnect => "disconnect",
            SessionKind::NotFinished => "not_finished",
            SessionKind::Abort => "abort",
            SessionKind::AbortAccept => "abort_accept",
            SessionKind::Data => "data",
        }
    }
}

/// A session SPDU and the user data it carries for the presentation
/// layer.
#[derive(Debug, PartialEq, Eq)]
pub struct Spdu<'a> {
    pub kind: SessionKind,
    /// Reason of a refuse SPDU.
    pub reason: Option<u8>,
    pub user_data: &'a [u8],
}

/// Parameter units of a SPDU: code, length on one or three octets, and
/// value.
fn split_unit(i: &[u8]) -> Option<(&[u8], u8, &[u8])> {
    let (&code, i) = i.split_first()?;
    let (len, i) = split_length(i)?;
    if i.len() < len {
        return None;
    }
    Some((&i[len..], code, &i[..len]))
}

fn split_length(i: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, i) = i.split_first()?;
    if first != 0xff {
        return Some((first as usize, i));
    }
    if i.len() < 2 {
        return None;
    }
    Some((u16::from_be_bytes([i[0], i[1]]) as usize, &i[2..]))
}

/// The user data in the parameters of a SPDU, and the reason of a
/// refuse SPDU.
fn find_user_data(mut params: &[u8]) -> Option<(Option<u8>, &[u8])> {
    let mut reason = None;
    let mut data: &[u8] = &[];
    while !params.is_empty() {
        let (rem, code, value) = split_unit(params)?;
        match code {
            PGI_USER_DATA | PGI_EXTENDED_USER_DATA => data = value,
            PI_REASON_CODE if !value.is_empty() => {
                reason = Some(value[0]);
                data = &value[1..];
            }
            _ => {}
        }
        params = rem;
    }
    Some((reason, data))
}

/// Parse the SPDUs of a session TSDU. None when it is not valid.
pub fn parse_spdu(i: &[u8]) -> Option<Spdu<'_>> {
    let (&si, rest) = i.split_first()?;
    let (len, rest) = split_length(rest)?;
    if rest.len() < len {
        return None;
    }
    let (params, after) = (&rest[..len], &rest[len..]);
    let kind = match si {
        SPDU_GIVE_TOKENS_OR_DATA => {
            // A give tokens SPDU, then a data transfer SPDU and the
            // user information after its parameters.
            if after.is_empty() {
                return Some(Spdu {
                    kind: SessionKind::Data,
                    reason: None,
                    user_data: &[],
                });
            }
            let (&si, rest) = after.split_first()?;
            if si != SPDU_GIVE_TOKENS_OR_DATA {
                return None;
            }
            let (len, rest) = split_length(rest)?;
            if rest.len() < len {
                return None;
            }
            return Some(Spdu {
                kind: SessionKind::Data,
                reason: None,
                user_data: &rest[len..],
            });
        }
        SPDU_CONNECT => SessionKind::Connect,
        SPDU_ACCEPT => SessionKind::Accept,
        SPDU_REFUSE => SessionKind::Refuse,
        SPDU_FINISH => SessionKind::Finish,
        SPDU_DISCONNECT => SessionKind::Disconnect,
        SPDU_NOT_FINISHED => SessionKind::NotFinished,
        SPDU_ABORT => SessionKind::Abort,
        SPDU_ABORT_ACCEPT => SessionKind::AbortAccept,
        _ => return None,
    };
    let (reason, user_data) = find_user_data(params)?;
    Some(Spdu {
        kind,
        reason,
        user_data,
    })
}

/// A presentation data value: its context and the encoded value.
#[derive(Debug, PartialEq, Eq)]
pub struct Pdv<'a> {
    pub context_id: Option<u32>,
    pub value: &'a [u8],
}

/// Presentation selectors of a connect PPDU.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PresentationSelectors {
    pub calling: Option<Vec<u8>>,
    pub called: Option<Vec<u8>>,
    pub responding: Option<Vec<u8>>,
}

/// The values of a fully encoded user data, [APPLICATION 1].
fn fully_encoded(v: &[u8]) -> Option<Vec<Pdv<'_>>> {
    let mut pdvs = Vec::new();
    for list in ber::elements(v)? {
        if !list.tag.is(CLASS_UNIVERSAL, ber::TAG_SEQUENCE) {
            return None;
        }
        let mut context_id = None;
        for e in ber::elements(list.value)? {
            if e.tag.is(CLASS_UNIVERSAL, ber::TAG_INTEGER) {
                context_id = ber::as_u32(e.value);
            } else if e.tag.class == CLASS_CONTEXT && e.tag.number <= 2 {
                // single-ASN1-type, octet-aligned or arbitrary.
                pdvs.push(Pdv {
                    context_id,
                    value: e.value,
                });
            }
        }
    }
    Some(pdvs)
}

/// The values of the user data of a presentation PPDU, whether a
/// connect or accept PPDU, an abort or the user data of a data
/// transfer. None when it is not valid.
pub fn parse_ppdu(i: &[u8]) -> Option<(Vec<Pdv<'_>>, PresentationSelectors)> {
    let mut selectors = PresentationSelectors::default();
    if i.is_empty() {
        return Some((Vec::new(), selectors));
    }
    let (_, top) = ber::parse(i).ok()?;
    let user_data = match (top.tag.class, top.tag.number) {
        // User data of a data transfer, or of a release.
        (CLASS_APPLICATION, 1) => return Some((fully_encoded(top.value)?, selectors)),
        // Simply encoded data is not used by MMS.
        (CLASS_APPLICATION, 0) => return Some((Vec::new(), selectors)),
        // CP and CPA PPDUs: a SET with the normal mode parameters.
        (CLASS_UNIVERSAL, ber::TAG_SET) => {
            let normal = ber::find(top.value, CLASS_CONTEXT, 2)?;
            for e in ber::elements(normal.value)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 1) => selectors.calling = Some(e.value.to_vec()),
                    (CLASS_CONTEXT, 2) => selectors.called = Some(e.value.to_vec()),
                    (CLASS_CONTEXT, 3) => selectors.responding = Some(e.value.to_vec()),
                    _ => {}
                }
            }
            ber::find(normal.value, CLASS_APPLICATION, 1)
        }
        // CPR PPDU and ARP PPDU, a SEQUENCE; ARU PPDU, [0].
        (CLASS_UNIVERSAL, ber::TAG_SEQUENCE) | (CLASS_CONTEXT, 0) => {
            ber::find(top.value, CLASS_APPLICATION, 1)
        }
        _ => return None,
    };
    match user_data {
        Some(t) => Some((fully_encoded(t.value)?, selectors)),
        None => Some((Vec::new(), selectors)),
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AcseKind {
    Aarq,
    Aare,
    Rlrq,
    Rlre,
    Abrt,
}

impl AcseKind {
    pub fn to_str(self) -> &'static str {
        match self {
            AcseKind::Aarq => "aarq",
            AcseKind::Aare => "aare",
            AcseKind::Rlrq => "rlrq",
            AcseKind::Rlre => "rlre",
            AcseKind::Abrt => "abrt",
        }
    }
}

/// The fields of an ACSE APDU that say who talks to whom. The
/// authentication value is not kept.
#[derive(Debug, PartialEq, Eq)]
pub struct Acse {
    pub kind: AcseKind,
    pub application_context: Option<String>,
    pub called_ap_title: Option<String>,
    pub called_ae_qualifier: Option<i64>,
    pub calling_ap_title: Option<String>,
    pub calling_ae_qualifier: Option<i64>,
    pub responding_ap_title: Option<String>,
    pub responding_ae_qualifier: Option<i64>,
    pub mechanism_name: Option<String>,
    pub authentication: bool,
    /// Result of an AARE.
    pub result: Option<i64>,
    /// Reason of a release, source of an abort.
    pub reason: Option<i64>,
}

/// An AP title of form 2, an OBJECT IDENTIFIER, within its explicit tag.
fn ap_title(v: &[u8]) -> Option<String> {
    let t = ber::parse(v).ok()?.1;
    if t.tag.is(CLASS_UNIVERSAL, ber::TAG_OID) {
        return ber::format_oid(t.value);
    }
    None
}

/// An AE qualifier of form 2, an INTEGER, within its explicit tag.
fn ae_qualifier(v: &[u8]) -> Option<i64> {
    let t = ber::parse(v).ok()?.1;
    if t.tag.is(CLASS_UNIVERSAL, ber::TAG_INTEGER) {
        return ber::as_i64(t.value);
    }
    None
}

/// The encoding of the first EXTERNAL of an Association-information:
/// the PDU of the application, MMS here.
fn user_information(v: &[u8]) -> Option<&[u8]> {
    let external = ber::find(v, CLASS_UNIVERSAL, ber::TAG_EXTERNAL)?;
    let encoding = ber::Elements::new(external.value)
        .find(|e| e.tag.class == CLASS_CONTEXT && e.tag.number <= 2)?;
    Some(encoding.value)
}

/// Parse an ACSE APDU. Returns it and the user information it carries.
pub fn parse_acse<'a>(t: &Tlv<'a>) -> Option<(Acse, Option<&'a [u8]>)> {
    if t.tag.class != CLASS_APPLICATION {
        return None;
    }
    let kind = match t.tag.number {
        0 => AcseKind::Aarq,
        1 => AcseKind::Aare,
        2 => AcseKind::Rlrq,
        3 => AcseKind::Rlre,
        4 => AcseKind::Abrt,
        _ => return None,
    };
    let mut a = Acse {
        kind,
        application_context: None,
        called_ap_title: None,
        called_ae_qualifier: None,
        calling_ap_title: None,
        calling_ae_qualifier: None,
        responding_ap_title: None,
        responding_ae_qualifier: None,
        mechanism_name: None,
        authentication: false,
        result: None,
        reason: None,
    };
    let mut info = None;
    for e in ber::elements(t.value)? {
        if e.tag.class != CLASS_CONTEXT {
            continue;
        }
        let n = e.tag.number;
        if n == 30 {
            info = user_information(e.value);
            continue;
        }
        match kind {
            AcseKind::Aarq => match n {
                1 => {
                    a.application_context = ber::parse(e.value)
                        .ok()
                        .and_then(|(_, o)| ber::format_oid(o.value))
                }
                2 => a.called_ap_title = ap_title(e.value),
                3 => a.called_ae_qualifier = ae_qualifier(e.value),
                6 => a.calling_ap_title = ap_title(e.value),
                7 => a.calling_ae_qualifier = ae_qualifier(e.value),
                11 => a.mechanism_name = ber::format_oid(e.value),
                12 => a.authentication = true,
                _ => {}
            },
            AcseKind::Aare => match n {
                1 => {
                    a.application_context = ber::parse(e.value)
                        .ok()
                        .and_then(|(_, o)| ber::format_oid(o.value))
                }
                2 => {
                    a.result = ber::parse(e.value)
                        .ok()
                        .and_then(|(_, r)| ber::as_i64(r.value))
                }
                4 => a.responding_ap_title = ap_title(e.value),
                5 => a.responding_ae_qualifier = ae_qualifier(e.value),
                9 => a.mechanism_name = ber::format_oid(e.value),
                10 => a.authentication = true,
                _ => {}
            },
            AcseKind::Rlrq | AcseKind::Rlre | AcseKind::Abrt => {
                if n == 0 {
                    a.reason = ber::as_i64(e.value);
                }
            }
        }
    }
    Some((a, info))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
        let mut v = tag.to_vec();
        if value.len() < 0x80 {
            v.push(value.len() as u8);
        } else {
            v.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]);
        }
        v.extend_from_slice(value);
        v
    }

    /// Fully encoded user data: one PDV of context 3 with this value.
    pub fn user_data(context: u8, value: &[u8]) -> Vec<u8> {
        let mut pdv = tlv(&[0x02], &[context]);
        pdv.extend(tlv(&[0xa0], value));
        tlv(&[0x61], &tlv(&[0x30], &pdv))
    }

    /// AARQ for MMS, with AP titles, AE qualifiers, and this user
    /// information.
    pub fn aarq(mms: &[u8]) -> Vec<u8> {
        let mut v = tlv(&[0xa1], &tlv(&[0x06], &[0x28, 0xca, 0x22, 0x02, 0x03]));
        v.extend(tlv(&[0xa2], &tlv(&[0x06], &[0x29, 0x01, 0x87, 0x67, 0x01])));
        v.extend(tlv(&[0xa3], &tlv(&[0x02], &[0x0c])));
        v.extend(tlv(&[0xa6], &tlv(&[0x06], &[0x29, 0x01, 0x87, 0x67, 0x02])));
        v.extend(tlv(&[0xa7], &tlv(&[0x02], &[0x0c])));
        v.extend(tlv(&[0x8a], &[0x06, 0x80]));
        v.extend(tlv(&[0x8b], &[0x52, 0x03, 0x01]));
        v.extend(tlv(&[0xac], &tlv(&[0x80], b"secret")));
        let mut ext = tlv(&[0x06], &[0x51, 0x01]);
        ext.extend(tlv(&[0x02], &[0x03]));
        ext.extend(tlv(&[0xa0], mms));
        v.extend(tlv(&[0xbe], &tlv(&[0x28], &ext)));
        tlv(&[0x60], &v)
    }

    /// CP PPDU with selectors and this user data.
    pub fn cp(user_data: &[u8]) -> Vec<u8> {
        let mut normal = tlv(&[0x81], &[0, 0, 0, 1]);
        normal.extend(tlv(&[0x82], &[0, 0, 0, 1]));
        normal.extend_from_slice(user_data);
        let mut set = tlv(&[0xa0], &tlv(&[0x80], &[1]));
        set.extend(tlv(&[0xa2], &normal));
        tlv(&[0x31], &set)
    }

    #[test]
    fn test_session_data() {
        let ppdu = user_data(3, &[0xa0, 0x00]);
        let mut tsdu = vec![0x01, 0x00, 0x01, 0x00];
        tsdu.extend(&ppdu);
        let spdu = parse_spdu(&tsdu).unwrap();
        assert_eq!(spdu.kind, SessionKind::Data);
        assert_eq!(spdu.user_data, &ppdu[..]);
        let (pdvs, _) = parse_ppdu(spdu.user_data).unwrap();
        assert_eq!(pdvs.len(), 1);
        assert_eq!(pdvs[0].context_id, Some(3));
        assert_eq!(pdvs[0].value, &[0xa0, 0x00]);
    }

    #[test]
    fn test_session_connect() {
        let mms = [0xa8, 0x00];
        let ppdu = cp(&user_data(1, &aarq(&mms)));
        // Connect SPDU: connect accept item, then the user data.
        let mut params = vec![0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02];
        params.push(PGI_USER_DATA);
        params.push(0xff);
        params.extend_from_slice(&(ppdu.len() as u16).to_be_bytes());
        params.extend(&ppdu);
        let mut tsdu = vec![SPDU_CONNECT, params.len() as u8];
        tsdu.extend(&params);
        let spdu = parse_spdu(&tsdu).unwrap();
        assert_eq!(spdu.kind, SessionKind::Connect);
        let (pdvs, selectors) = parse_ppdu(spdu.user_data).unwrap();
        assert_eq!(selectors.called.as_deref(), Some(&[0, 0, 0, 1][..]));
        assert_eq!(pdvs.len(), 1);
        let (_, t) = ber::parse(pdvs[0].value).unwrap();
        let (acse, info) = parse_acse(&t).unwrap();
        assert_eq!(acse.kind, AcseKind::Aarq);
        assert_eq!(acse.application_context.as_deref(), Some("1.0.9506.2.3"));
        assert_eq!(acse.called_ap_title.as_deref(), Some("1.1.1.999.1"));
        assert_eq!(acse.calling_ap_title.as_deref(), Some("1.1.1.999.2"));
        assert_eq!(acse.called_ae_qualifier, Some(12));
        assert_eq!(acse.mechanism_name.as_deref(), Some("2.2.3.1"));
        assert!(acse.authentication);
        assert_eq!(info, Some(&mms[..]));
    }

    #[test]
    fn test_invalid() {
        assert_eq!(parse_spdu(&[]), None);
        assert_eq!(parse_spdu(&[0x0d, 0x05, 0x00]), None);
        assert_eq!(parse_spdu(&[0x63, 0x00]), None);
        // Give tokens then not a data transfer.
        assert_eq!(parse_spdu(&[0x01, 0x00, 0x0d, 0x00]), None);
        assert_eq!(parse_ppdu(&[0x04, 0x00]), None);
        assert_eq!(parse_ppdu(&[0x61, 0x02, 0x04, 0x00]), None);
    }
}
