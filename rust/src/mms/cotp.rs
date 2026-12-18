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

//! TPKT (RFC 1006) and the ISO transport protocol (COTP, ISO 8073) that
//! carry MMS over TCP.

/// TPKT version.
pub const TPKT_VERSION: u8 = 3;
pub const TPKT_HEADER_LEN: usize = 4;
/// A TPKT holds at least the length indicator and code of a TPDU.
pub const TPKT_MIN_LEN: usize = TPKT_HEADER_LEN + 2;

pub const COTP_CR: u8 = 0xe0;
pub const COTP_CC: u8 = 0xd0;
pub const COTP_DR: u8 = 0x80;
pub const COTP_DC: u8 = 0xc0;
pub const COTP_DT: u8 = 0xf0;
pub const COTP_ER: u8 = 0x70;

const DT_EOT: u8 = 0x80;

const PARAM_TPDU_SIZE: u8 = 0xc0;
const PARAM_CALLING_TSAP: u8 = 0xc1;
const PARAM_CALLED_TSAP: u8 = 0xc2;

#[derive(Debug, PartialEq, Eq)]
pub enum TpktError {
    /// More data is needed: the total length of the TPKT if known.
    Incomplete(usize),
    /// Not a TPKT.
    Invalid,
}

/// Split the first TPKT off the input. Returns the remaining input and
/// the payload of the TPKT, the TPDU.
pub fn split_tpkt(i: &[u8]) -> Result<(&[u8], &[u8]), TpktError> {
    if i.len() < TPKT_HEADER_LEN {
        if !i.is_empty() && i[0] != TPKT_VERSION {
            return Err(TpktError::Invalid);
        }
        return Err(TpktError::Incomplete(TPKT_HEADER_LEN));
    }
    if i[0] != TPKT_VERSION {
        return Err(TpktError::Invalid);
    }
    let len = u16::from_be_bytes([i[2], i[3]]) as usize;
    if len < TPKT_MIN_LEN {
        return Err(TpktError::Invalid);
    }
    if i.len() < len {
        return Err(TpktError::Incomplete(len));
    }
    Ok((&i[len..], &i[TPKT_HEADER_LEN..len]))
}

/// Whether the input starts with what looks like a TPKT holding a
/// TPDU, to find the next one after a gap.
pub fn tpkt_plausible(i: &[u8]) -> bool {
    if i.len() < TPKT_MIN_LEN || i[0] != TPKT_VERSION || i[1] != 0 {
        return false;
    }
    let len = u16::from_be_bytes([i[2], i[3]]) as usize;
    let li = i[4] as usize;
    if len < TPKT_MIN_LEN || li == 0 || li == 0xff || TPKT_HEADER_LEN + 1 + li > len {
        return false;
    }
    matches!(
        i[5] & 0xf0,
        COTP_CR | COTP_CC | COTP_DR | COTP_DC | COTP_DT | COTP_ER
    )
}

/// Parameters of a connection request or confirm.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CotpConnect {
    pub dst_ref: u16,
    pub src_ref: u16,
    pub class: u8,
    pub calling_tsap: Option<Vec<u8>>,
    pub called_tsap: Option<Vec<u8>>,
    /// Size of the TPDUs as a power of two.
    pub tpdu_size: Option<u8>,
}

/// A TPDU that sets up, clears or reports on the transport connection.
#[derive(Debug, PartialEq, Eq)]
pub enum CotpControl {
    ConnectionRequest(CotpConnect),
    ConnectionConfirm(CotpConnect),
    DisconnectRequest {
        dst_ref: u16,
        src_ref: u16,
        reason: u8,
    },
    DisconnectConfirm {
        dst_ref: u16,
        src_ref: u16,
    },
    Error {
        dst_ref: u16,
        cause: u8,
    },
}

impl CotpControl {
    pub fn to_str(&self) -> &'static str {
        match self {
            CotpControl::ConnectionRequest(_) => "cr",
            CotpControl::ConnectionConfirm(_) => "cc",
            CotpControl::DisconnectRequest { .. } => "dr",
            CotpControl::DisconnectConfirm { .. } => "dc",
            CotpControl::Error { .. } => "er",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Tpdu<'a> {
    Control(CotpControl),
    Data {
        eot: bool,
        data: &'a [u8],
    },
    /// A TPDU of another type, which the classes that MMS uses do not
    /// send.
    Other {
        code: u8,
    },
}

fn parse_connect(h: &[u8]) -> Option<CotpConnect> {
    // code, dst-ref, src-ref, class and options, then parameters.
    if h.len() < 6 {
        return None;
    }
    let mut c = CotpConnect {
        dst_ref: u16::from_be_bytes([h[1], h[2]]),
        src_ref: u16::from_be_bytes([h[3], h[4]]),
        class: h[5] >> 4,
        ..Default::default()
    };
    let mut p = &h[6..];
    while !p.is_empty() {
        if p.len() < 2 || p.len() < 2 + p[1] as usize {
            return None;
        }
        let (code, value) = (p[0], &p[2..2 + p[1] as usize]);
        match code {
            PARAM_CALLING_TSAP => c.calling_tsap = Some(value.to_vec()),
            PARAM_CALLED_TSAP => c.called_tsap = Some(value.to_vec()),
            PARAM_TPDU_SIZE if value.len() == 1 => c.tpdu_size = Some(value[0]),
            _ => {}
        }
        p = &p[2 + p[1] as usize..];
    }
    Some(c)
}

/// Parse the TPDU that a TPKT holds. None when it is not valid.
pub fn parse_tpdu(i: &[u8]) -> Option<Tpdu<'_>> {
    // The length indicator counts the header after itself.
    let li = *i.first()? as usize;
    if li == 0 || li == 0xff || i.len() < 1 + li {
        return None;
    }
    let h = &i[1..1 + li];
    let data = &i[1 + li..];
    let code = h[0] & 0xf0;
    match code {
        COTP_CR | COTP_CC => {
            let c = parse_connect(h)?;
            if code == COTP_CR {
                Some(Tpdu::Control(CotpControl::ConnectionRequest(c)))
            } else {
                Some(Tpdu::Control(CotpControl::ConnectionConfirm(c)))
            }
        }
        COTP_DR => {
            if h.len() < 6 {
                return None;
            }
            Some(Tpdu::Control(CotpControl::DisconnectRequest {
                dst_ref: u16::from_be_bytes([h[1], h[2]]),
                src_ref: u16::from_be_bytes([h[3], h[4]]),
                reason: h[5],
            }))
        }
        COTP_DC => {
            if h.len() < 5 {
                return None;
            }
            Some(Tpdu::Control(CotpControl::DisconnectConfirm {
                dst_ref: u16::from_be_bytes([h[1], h[2]]),
                src_ref: u16::from_be_bytes([h[3], h[4]]),
            }))
        }
        COTP_DT => {
            // Classes 0 and 1: code and EOT with the TPDU number.
            if h.len() < 2 {
                return None;
            }
            Some(Tpdu::Data {
                eot: h[1] & DT_EOT != 0,
                data,
            })
        }
        COTP_ER => {
            if h.len() < 4 {
                return None;
            }
            Some(Tpdu::Control(CotpControl::Error {
                dst_ref: u16::from_be_bytes([h[1], h[2]]),
                cause: h[3],
            }))
        }
        _ => Some(Tpdu::Other { code }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Connection request of class 0 with TSAPs and a TPDU size.
    pub const CR: &[u8] = &[
        0x03, 0x00, 0x00, 0x16, 0x11, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xc1, 0x02, 0x00, 0x01,
        0xc2, 0x02, 0x00, 0x01, 0xc0, 0x01, 0x0a,
    ];

    #[test]
    fn test_connection_request() {
        let (rem, tpdu) = split_tpkt(CR).unwrap();
        assert!(rem.is_empty());
        match parse_tpdu(tpdu).unwrap() {
            Tpdu::Control(CotpControl::ConnectionRequest(c)) => {
                assert_eq!(c.src_ref, 1);
                assert_eq!(c.class, 0);
                assert_eq!(c.calling_tsap.as_deref(), Some(&[0x00, 0x01][..]));
                assert_eq!(c.called_tsap.as_deref(), Some(&[0x00, 0x01][..]));
                assert_eq!(c.tpdu_size, Some(10));
            }
            t => panic!("{:?}", t),
        }
    }

    #[test]
    fn test_data() {
        let buf = [0x03, 0x00, 0x00, 0x09, 0x02, 0xf0, 0x80, 0x01, 0x00];
        let (_, tpdu) = split_tpkt(&buf).unwrap();
        assert_eq!(
            parse_tpdu(tpdu),
            Some(Tpdu::Data {
                eot: true,
                data: &[0x01, 0x00]
            })
        );
        let buf = [0x03, 0x00, 0x00, 0x08, 0x02, 0xf0, 0x00, 0x01];
        let (_, tpdu) = split_tpkt(&buf).unwrap();
        assert_eq!(
            parse_tpdu(tpdu),
            Some(Tpdu::Data {
                eot: false,
                data: &[0x01]
            })
        );
    }

    #[test]
    fn test_plausible() {
        assert!(tpkt_plausible(CR));
        assert!(tpkt_plausible(&[
            0x03, 0x00, 0x00, 0x09, 0x02, 0xf0, 0x80, 0x01, 0x00
        ]));
        assert!(!tpkt_plausible(&[
            0x03, 0x00, 0x00, 0x09, 0x02, 0x30, 0x80, 0x01, 0x00
        ]));
        assert!(!tpkt_plausible(&[
            0x03, 0x00, 0x00, 0x09, 0x09, 0xf0, 0x80, 0x01, 0x00
        ]));
        assert!(!tpkt_plausible(&CR[1..]));
    }

    #[test]
    fn test_invalid() {
        assert_eq!(split_tpkt(&CR[..3]), Err(TpktError::Incomplete(4)));
        assert_eq!(split_tpkt(&CR[..10]), Err(TpktError::Incomplete(22)));
        assert_eq!(split_tpkt(b"GET /"), Err(TpktError::Invalid));
        assert_eq!(
            split_tpkt(&[0x03, 0x00, 0x00, 0x05, 0x00]),
            Err(TpktError::Invalid)
        );
        // Length indicator past the TPDU.
        assert_eq!(parse_tpdu(&[0x09, 0xf0, 0x80]), None);
        // Connection request cut short.
        assert_eq!(parse_tpdu(&[0x03, 0xe0, 0x00, 0x00]), None);
        // Parameter past the header.
        assert_eq!(
            parse_tpdu(&[0x08, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xc1, 0x05]),
            None
        );
    }
}
