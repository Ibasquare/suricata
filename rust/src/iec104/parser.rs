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

//! Parser for IEC 60870-5-104 APDUs.
//!
//! An APDU is a start octet (0x68), a length octet and four control
//! octets (the APCI), followed by an ASDU in I-format frames. The ASDU
//! uses the fixed IEC 60870-5-104 parameters: a two octet cause of
//! transmission, a two octet common address and three octet information
//! object addresses.

use crate::detect::EnumString;
use suricata_derive::EnumStringU8;

/// The start octet of every APDU.
pub const IEC104_START: u8 = 0x68;
/// Length of the start and length octets.
pub const IEC104_FRAME_HEADER_LEN: usize = 2;
/// Length of the control field.
pub const IEC104_CONTROL_LEN: usize = 4;
/// Largest APDU length allowed by IEC 60870-5-104.
pub const IEC104_MAX_APDU_LEN: u8 = 253;
/// Length of the ASDU header: type, variable structure qualifier, cause
/// of transmission, originator address and common address.
pub const IEC104_ASDU_HEADER_LEN: usize = 6;
/// Length of an information object address.
pub const IEC104_IOA_LEN: usize = 3;

/// The three APDU formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum ApciType {
    I = 0,
    S = 1,
    U = 3,
}

/// The U-format functions, as the first control octet.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum UFunction {
    STARTDT_ACT = 0x07,
    STARTDT_CON = 0x0b,
    STOPDT_ACT = 0x13,
    STOPDT_CON = 0x23,
    TESTFR_ACT = 0x43,
    TESTFR_CON = 0x83,
}

/// ASDU type identifications of IEC 60870-5-101 and -104.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
#[suricata(enum_string_style = "UPPERCASE")]
pub enum TypeId {
    M_SP_NA_1 = 1,
    M_SP_TA_1 = 2,
    M_DP_NA_1 = 3,
    M_DP_TA_1 = 4,
    M_ST_NA_1 = 5,
    M_ST_TA_1 = 6,
    M_BO_NA_1 = 7,
    M_BO_TA_1 = 8,
    M_ME_NA_1 = 9,
    M_ME_TA_1 = 10,
    M_ME_NB_1 = 11,
    M_ME_TB_1 = 12,
    M_ME_NC_1 = 13,
    M_ME_TC_1 = 14,
    M_IT_NA_1 = 15,
    M_IT_TA_1 = 16,
    M_EP_TA_1 = 17,
    M_EP_TB_1 = 18,
    M_EP_TC_1 = 19,
    M_PS_NA_1 = 20,
    M_ME_ND_1 = 21,
    M_SP_TB_1 = 30,
    M_DP_TB_1 = 31,
    M_ST_TB_1 = 32,
    M_BO_TB_1 = 33,
    M_ME_TD_1 = 34,
    M_ME_TE_1 = 35,
    M_ME_TF_1 = 36,
    M_IT_TB_1 = 37,
    M_EP_TD_1 = 38,
    M_EP_TE_1 = 39,
    M_EP_TF_1 = 40,
    S_IT_TC_1 = 41,
    C_SC_NA_1 = 45,
    C_DC_NA_1 = 46,
    C_RC_NA_1 = 47,
    C_SE_NA_1 = 48,
    C_SE_NB_1 = 49,
    C_SE_NC_1 = 50,
    C_BO_NA_1 = 51,
    C_SC_TA_1 = 58,
    C_DC_TA_1 = 59,
    C_RC_TA_1 = 60,
    C_SE_TA_1 = 61,
    C_SE_TB_1 = 62,
    C_SE_TC_1 = 63,
    C_BO_TA_1 = 64,
    M_EI_NA_1 = 70,
    S_CH_NA_1 = 81,
    S_RP_NA_1 = 82,
    S_AR_NA_1 = 83,
    S_KR_NA_1 = 84,
    S_KS_NA_1 = 85,
    S_KC_NA_1 = 86,
    S_ER_NA_1 = 87,
    S_US_NA_1 = 90,
    S_UQ_NA_1 = 91,
    S_UR_NA_1 = 92,
    S_UK_NA_1 = 93,
    S_UA_NA_1 = 94,
    S_UC_NA_1 = 95,
    C_IC_NA_1 = 100,
    C_CI_NA_1 = 101,
    C_RD_NA_1 = 102,
    C_CS_NA_1 = 103,
    C_TS_NA_1 = 104,
    C_RP_NA_1 = 105,
    C_CD_NA_1 = 106,
    C_TS_TA_1 = 107,
    P_ME_NA_1 = 110,
    P_ME_NB_1 = 111,
    P_ME_NC_1 = 112,
    P_AC_NA_1 = 113,
    F_FR_NA_1 = 120,
    F_SR_NA_1 = 121,
    F_SC_NA_1 = 122,
    F_LS_NA_1 = 123,
    F_AF_NA_1 = 124,
    F_SG_NA_1 = 125,
    F_DR_TA_1 = 126,
    F_SC_NB_1 = 127,
}

/// Causes of transmission (the low six bits of the first octet).
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum Cot {
    PERIODIC = 1,
    BACKGROUND_SCAN = 2,
    SPONTANEOUS = 3,
    INITIALIZED = 4,
    REQUEST = 5,
    ACTIVATION = 6,
    ACTIVATION_CON = 7,
    DEACTIVATION = 8,
    DEACTIVATION_CON = 9,
    ACTIVATION_TERMINATION = 10,
    RETURN_INFO_REMOTE = 11,
    RETURN_INFO_LOCAL = 12,
    FILE_TRANSFER = 13,
    AUTHENTICATION = 14,
    SESSION_KEY_MAINTENANCE = 15,
    USER_ROLE_AND_UPDATE_KEY_MAINTENANCE = 16,
    INTERROGATED_BY_STATION = 20,
    INTERROGATED_BY_GROUP_1 = 21,
    INTERROGATED_BY_GROUP_2 = 22,
    INTERROGATED_BY_GROUP_3 = 23,
    INTERROGATED_BY_GROUP_4 = 24,
    INTERROGATED_BY_GROUP_5 = 25,
    INTERROGATED_BY_GROUP_6 = 26,
    INTERROGATED_BY_GROUP_7 = 27,
    INTERROGATED_BY_GROUP_8 = 28,
    INTERROGATED_BY_GROUP_9 = 29,
    INTERROGATED_BY_GROUP_10 = 30,
    INTERROGATED_BY_GROUP_11 = 31,
    INTERROGATED_BY_GROUP_12 = 32,
    INTERROGATED_BY_GROUP_13 = 33,
    INTERROGATED_BY_GROUP_14 = 34,
    INTERROGATED_BY_GROUP_15 = 35,
    INTERROGATED_BY_GROUP_16 = 36,
    REQUESTED_BY_GENERAL_COUNTER = 37,
    REQUESTED_BY_GROUP_1_COUNTER = 38,
    REQUESTED_BY_GROUP_2_COUNTER = 39,
    REQUESTED_BY_GROUP_3_COUNTER = 40,
    REQUESTED_BY_GROUP_4_COUNTER = 41,
    UNKNOWN_TYPE_ID = 44,
    UNKNOWN_COT = 45,
    UNKNOWN_CA = 46,
    UNKNOWN_IOA = 47,
}

/// The control field of an APDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Apci {
    /// Numbered information transfer, carrying an ASDU.
    I { send_seq: u16, recv_seq: u16 },
    /// Numbered supervisory function: an acknowledgement.
    S { recv_seq: u16 },
    /// Unnumbered control function. `function` is the first control
    /// octet, which is a `UFunction` when the frame is valid.
    U { function: u8 },
}

impl Apci {
    pub fn apci_type(&self) -> ApciType {
        match self {
            Apci::I { .. } => ApciType::I,
            Apci::S { .. } => ApciType::S,
            Apci::U { .. } => ApciType::U,
        }
    }
}

/// An information object: its address, and where its element lies in
/// the ASDU's object data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InfoObject {
    pub ioa: u32,
    pub offset: u16,
    pub len: u16,
}

/// How the information objects of an ASDU type are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectLayout {
    /// Every element has the same, fixed size.
    Fixed(usize),
    /// File segments, whose element ends with a variable length segment.
    FileSegment,
    /// Secure authentication messages (IEC 60870-5-7), not decoded.
    Undecoded,
}

/// A decoded ASDU.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Asdu {
    pub type_id: u8,
    /// SQ bit: the objects share one address, incremented for each.
    pub sq: bool,
    pub num_objects: u8,
    pub cot: u8,
    pub test: bool,
    pub negative: bool,
    pub originator: u8,
    pub common_address: u16,
    /// The bytes after the ASDU header.
    pub data: Vec<u8>,
    pub objects: Vec<InfoObject>,
}

/// One APDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Apdu {
    /// The APDU length octet.
    pub length: u8,
    pub apci: Apci,
    pub asdu: Option<Asdu>,
}

/// Problems found in an APDU that was framed correctly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApduIssue {
    /// The length octet is above 253.
    LengthTooLarge,
    /// The control field is not a valid I, S or U format, or an S or U
    /// frame carries data.
    InvalidControlField,
    /// The ASDU is shorter than its header, or its information objects
    /// do not match its length.
    MalformedAsdu,
    /// The type identification is not defined by IEC 60870-5-101/104.
    UnknownTypeId,
}

/// Why no APDU could be split off the start of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// More data is needed: the total APDU size, when known.
    Incomplete(usize),
    /// The first octet is not 0x68.
    InvalidStart,
    /// The length octet is below 4, the size of the control field.
    InvalidLength,
}

/// Split one APDU off the start of `i`. Returns the rest of the input
/// and the APDU (start octet included).
pub fn split_apdu(i: &[u8]) -> Result<(&[u8], &[u8]), FrameError> {
    if i.is_empty() {
        return Err(FrameError::Incomplete(IEC104_FRAME_HEADER_LEN));
    }
    if i[0] != IEC104_START {
        return Err(FrameError::InvalidStart);
    }
    if i.len() < IEC104_FRAME_HEADER_LEN {
        return Err(FrameError::Incomplete(IEC104_FRAME_HEADER_LEN));
    }
    let length = i[1] as usize;
    if length < IEC104_CONTROL_LEN {
        return Err(FrameError::InvalidLength);
    }
    let total = IEC104_FRAME_HEADER_LEN + length;
    if i.len() < total {
        return Err(FrameError::Incomplete(total));
    }
    Ok((&i[total..], &i[..total]))
}

fn u_function_is_valid(function: u8) -> bool {
    UFunction::from_u(function).is_some()
}

/// Decode a control field. The flag is false when it is not a valid I, S
/// or U format control field.
pub fn parse_control(c: &[u8]) -> (Apci, bool) {
    if c[0] & 0x01 == 0 {
        let send_seq = ((c[0] as u16) >> 1) | ((c[1] as u16) << 7);
        let recv_seq = ((c[2] as u16) >> 1) | ((c[3] as u16) << 7);
        (Apci::I { send_seq, recv_seq }, c[2] & 0x01 == 0)
    } else if c[0] & 0x03 == 0x01 {
        let recv_seq = ((c[2] as u16) >> 1) | ((c[3] as u16) << 7);
        (
            Apci::S { recv_seq },
            c[0] == 0x01 && c[1] == 0 && c[2] & 0x01 == 0,
        )
    } else {
        let valid = u_function_is_valid(c[0]) && c[1] == 0 && c[2] == 0 && c[3] == 0;
        (Apci::U { function: c[0] }, valid)
    }
}

/// Parse an APDU that `split_apdu` returned.
pub fn parse_apdu(apdu: &[u8]) -> (Apdu, Vec<ApduIssue>) {
    let mut issues = Vec::new();
    let length = apdu[1];
    if length > IEC104_MAX_APDU_LEN {
        issues.push(ApduIssue::LengthTooLarge);
    }
    let control = &apdu[IEC104_FRAME_HEADER_LEN..IEC104_FRAME_HEADER_LEN + IEC104_CONTROL_LEN];
    let body = &apdu[IEC104_FRAME_HEADER_LEN + IEC104_CONTROL_LEN..];
    let (apci, valid) = parse_control(control);
    if !valid {
        issues.push(ApduIssue::InvalidControlField);
    }
    let asdu = match apci {
        Apci::I { .. } => parse_asdu(body, &mut issues),
        _ => {
            if !body.is_empty() && valid {
                issues.push(ApduIssue::InvalidControlField);
            }
            None
        }
    };
    (Apdu { length, apci, asdu }, issues)
}

fn read_ioa(i: &[u8]) -> u32 {
    u32::from_le_bytes([i[0], i[1], i[2], 0])
}

/// Parse the ASDU of an I-format APDU.
pub fn parse_asdu(i: &[u8], issues: &mut Vec<ApduIssue>) -> Option<Asdu> {
    if i.len() < IEC104_ASDU_HEADER_LEN {
        issues.push(ApduIssue::MalformedAsdu);
        return None;
    }
    let mut asdu = Asdu {
        type_id: i[0],
        sq: i[1] & 0x80 != 0,
        num_objects: i[1] & 0x7f,
        cot: i[2] & 0x3f,
        negative: i[2] & 0x40 != 0,
        test: i[2] & 0x80 != 0,
        originator: i[3],
        common_address: u16::from_le_bytes([i[4], i[5]]),
        data: i[IEC104_ASDU_HEADER_LEN..].to_vec(),
        objects: Vec::new(),
    };
    match object_layout(asdu.type_id) {
        None => issues.push(ApduIssue::UnknownTypeId),
        Some(ObjectLayout::Fixed(size)) => {
            if !split_fixed_objects(&mut asdu, size) {
                issues.push(ApduIssue::MalformedAsdu);
            }
        }
        Some(ObjectLayout::FileSegment) => {
            if !split_segment_objects(&mut asdu) {
                issues.push(ApduIssue::MalformedAsdu);
            }
        }
        Some(ObjectLayout::Undecoded) => {}
    }
    Some(asdu)
}

/// Record the objects of an ASDU whose elements all have `size` octets.
/// Returns false if they do not fill the ASDU exactly; the objects that
/// fit are still recorded.
fn split_fixed_objects(asdu: &mut Asdu, size: usize) -> bool {
    let data = &asdu.data;
    let count = asdu.num_objects as usize;
    let mut pos = 0;
    if asdu.sq {
        if count == 0 {
            return data.is_empty();
        }
        if data.len() < IEC104_IOA_LEN {
            return false;
        }
        let first = read_ioa(data);
        pos = IEC104_IOA_LEN;
        for n in 0..count {
            if data.len() - pos < size {
                return false;
            }
            asdu.objects.push(InfoObject {
                ioa: first.wrapping_add(n as u32) & 0x00ff_ffff,
                offset: pos as u16,
                len: size as u16,
            });
            pos += size;
        }
    } else {
        for _ in 0..count {
            if data.len() - pos < IEC104_IOA_LEN + size {
                return false;
            }
            asdu.objects.push(InfoObject {
                ioa: read_ioa(&data[pos..]),
                offset: (pos + IEC104_IOA_LEN) as u16,
                len: size as u16,
            });
            pos += IEC104_IOA_LEN + size;
        }
    }
    pos == data.len()
}

/// Record the objects of an F_SG_NA_1 ASDU. Each element is a file name,
/// a section name, a segment length and the segment.
fn split_segment_objects(asdu: &mut Asdu) -> bool {
    if asdu.sq {
        return false;
    }
    let data = &asdu.data;
    let mut pos = 0;
    for _ in 0..asdu.num_objects {
        // IOA, NOF (2), NOS (1) and LOS (1).
        if data.len() - pos < IEC104_IOA_LEN + 4 {
            return false;
        }
        let los = data[pos + IEC104_IOA_LEN + 3] as usize;
        let size = 4 + los;
        if data.len() - pos < IEC104_IOA_LEN + size {
            return false;
        }
        asdu.objects.push(InfoObject {
            ioa: read_ioa(&data[pos..]),
            offset: (pos + IEC104_IOA_LEN) as u16,
            len: size as u16,
        });
        pos += IEC104_IOA_LEN + size;
    }
    pos == data.len()
}

/// Information elements, in the order they appear in an information
/// object. The names are those of IEC 60870-5-101 clause 7.2.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ie {
    /// Single-point information with quality.
    Siq,
    /// Double-point information with quality.
    Diq,
    /// Quality descriptor.
    Qds,
    /// Value with transient state indication (step position).
    Vti,
    /// Binary state information, 32 bits.
    Bsi,
    /// Normalized value.
    Nva,
    /// Scaled value.
    Sva,
    /// Short floating point number.
    R32,
    /// Binary counter reading.
    Bcr,
    /// Single event of protection equipment.
    Sep,
    /// Start events of protection equipment.
    Spe,
    /// Output circuit information of protection equipment.
    Oci,
    /// Quality descriptor for events of protection equipment.
    Qdp,
    /// Status and status change detection.
    Scd,
    /// Single command.
    Sco,
    /// Double command.
    Dco,
    /// Regulating step command.
    Rco,
    /// Qualifier of set-point command.
    Qos,
    /// Qualifier of interrogation.
    Qoi,
    /// Qualifier of counter interrogation.
    Qcc,
    /// Qualifier of reset process.
    Qrp,
    /// Qualifier of parameter of measured values.
    Qpm,
    /// Qualifier of parameter activation.
    Qpa,
    /// Cause of initialization.
    Coi,
    /// Fixed test bit pattern.
    Fbp,
    /// Test sequence counter.
    Tsc,
    /// Seven octet binary time.
    Cp56,
    /// Three octet binary time.
    Cp24,
    /// Two octet binary time, in milliseconds.
    Cp16,
    /// Name of file.
    Nof,
    /// Name of section.
    Nos,
    /// Length of file or section.
    Lof,
    /// Length of segment.
    Los,
    /// File ready qualifier.
    Frq,
    /// Section ready qualifier.
    Srq,
    /// Select and call qualifier.
    Scq,
    /// Last section or segment qualifier.
    Lsq,
    /// Acknowledge file or section qualifier.
    Afq,
    /// Checksum.
    Chs,
    /// Status of file.
    Sof,
    /// File segment, as long as the preceding LOS says.
    Segment,
    /// Octets that are not decoded.
    Raw(usize),
}

impl Ie {
    /// The size of the element in octets, or None for a segment.
    pub fn size(self) -> Option<usize> {
        let size = match self {
            Ie::Siq | Ie::Diq | Ie::Qds | Ie::Vti | Ie::Sep | Ie::Spe | Ie::Oci | Ie::Qdp => 1,
            Ie::Sco | Ie::Dco | Ie::Rco | Ie::Qos | Ie::Qoi | Ie::Qcc | Ie::Qrp | Ie::Qpm => 1,
            Ie::Qpa | Ie::Coi | Ie::Nos | Ie::Los | Ie::Frq | Ie::Srq | Ie::Scq | Ie::Lsq => 1,
            Ie::Afq | Ie::Chs | Ie::Sof => 1,
            Ie::Nva | Ie::Sva | Ie::Fbp | Ie::Tsc | Ie::Cp16 | Ie::Nof => 2,
            Ie::Cp24 | Ie::Lof => 3,
            Ie::Bsi | Ie::R32 | Ie::Scd => 4,
            Ie::Bcr => 5,
            Ie::Cp56 => 7,
            Ie::Raw(n) => n,
            Ie::Segment => return None,
        };
        Some(size)
    }
}

/// The information elements of an object of type `type_id`, or None for
/// an unknown type. The secure authentication types give an empty list.
pub fn type_elements(type_id: u8) -> Option<&'static [Ie]> {
    use Ie::*;
    let elements: &'static [Ie] = match type_id {
        1 => &[Siq],
        2 => &[Siq, Cp24],
        3 => &[Diq],
        4 => &[Diq, Cp24],
        5 => &[Vti, Qds],
        6 => &[Vti, Qds, Cp24],
        7 => &[Bsi, Qds],
        8 => &[Bsi, Qds, Cp24],
        9 => &[Nva, Qds],
        10 => &[Nva, Qds, Cp24],
        11 => &[Sva, Qds],
        12 => &[Sva, Qds, Cp24],
        13 => &[R32, Qds],
        14 => &[R32, Qds, Cp24],
        15 => &[Bcr],
        16 => &[Bcr, Cp24],
        17 => &[Sep, Cp16, Cp24],
        18 => &[Spe, Qdp, Cp16, Cp24],
        19 => &[Oci, Qdp, Cp16, Cp24],
        20 => &[Scd, Qds],
        21 => &[Nva],
        30 => &[Siq, Cp56],
        31 => &[Diq, Cp56],
        32 => &[Vti, Qds, Cp56],
        33 => &[Bsi, Qds, Cp56],
        34 => &[Nva, Qds, Cp56],
        35 => &[Sva, Qds, Cp56],
        36 => &[R32, Qds, Cp56],
        37 => &[Bcr, Cp56],
        38 => &[Sep, Cp16, Cp56],
        39 => &[Spe, Qdp, Cp16, Cp56],
        40 => &[Oci, Qdp, Cp16, Cp56],
        41 => &[Raw(14)],
        45 => &[Sco],
        46 => &[Dco],
        47 => &[Rco],
        48 => &[Nva, Qos],
        49 => &[Sva, Qos],
        50 => &[R32, Qos],
        51 => &[Bsi],
        58 => &[Sco, Cp56],
        59 => &[Dco, Cp56],
        60 => &[Rco, Cp56],
        61 => &[Nva, Qos, Cp56],
        62 => &[Sva, Qos, Cp56],
        63 => &[R32, Qos, Cp56],
        64 => &[Bsi, Cp56],
        70 => &[Coi],
        81..=87 | 90..=95 => &[],
        100 => &[Qoi],
        101 => &[Qcc],
        102 => &[],
        103 => &[Cp56],
        104 => &[Fbp],
        105 => &[Qrp],
        106 => &[Cp16],
        107 => &[Tsc, Cp56],
        110 => &[Nva, Qpm],
        111 => &[Sva, Qpm],
        112 => &[R32, Qpm],
        113 => &[Qpa],
        120 => &[Nof, Lof, Frq],
        121 => &[Nof, Nos, Lof, Srq],
        122 => &[Nof, Nos, Scq],
        123 => &[Nof, Nos, Lsq, Chs],
        124 => &[Nof, Nos, Afq],
        125 => &[Nof, Nos, Los, Segment],
        126 => &[Nof, Lof, Sof, Cp56],
        127 => &[Nof, Cp56, Cp56],
        _ => return None,
    };
    Some(elements)
}

/// How the objects of type `type_id` are laid out, or None for an
/// unknown type.
pub fn object_layout(type_id: u8) -> Option<ObjectLayout> {
    match type_id {
        81..=87 | 90..=95 => Some(ObjectLayout::Undecoded),
        125 => Some(ObjectLayout::FileSegment),
        _ => {
            let elements = type_elements(type_id)?;
            let size = elements.iter().map(|e| e.size().unwrap_or(0)).sum();
            Some(ObjectLayout::Fixed(size))
        }
    }
}

/// A CP56Time2a time tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cp56Time {
    pub ms: u16,
    pub minute: u8,
    pub hour: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    pub invalid: bool,
    pub summer_time: bool,
}

impl Cp56Time {
    pub fn parse(i: &[u8]) -> Cp56Time {
        Cp56Time {
            ms: u16::from_le_bytes([i[0], i[1]]),
            minute: i[2] & 0x3f,
            invalid: i[2] & 0x80 != 0,
            hour: i[3] & 0x1f,
            summer_time: i[3] & 0x80 != 0,
            day: i[4] & 0x1f,
            month: i[5] & 0x0f,
            year: i[6] & 0x7f,
        }
    }

    /// The time as "YYYY-MM-DDTHH:MM:SS.mmm", or None when a field is out
    /// of range. The year is taken to be in this century. The time zone
    /// is whatever the stations agreed on, so none is given.
    pub fn format(&self) -> Option<String> {
        if self.ms > 59999
            || self.minute > 59
            || self.hour > 23
            || self.day == 0
            || self.month == 0
            || self.month > 12
        {
            return None;
        }
        Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
            2000 + self.year as u16,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.ms / 1000,
            self.ms % 1000
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STARTDT_ACT: &[u8] = &[0x68, 0x04, 0x07, 0x00, 0x00, 0x00];

    /// C_SC_NA_1, activation, CA 1, IOA 5000, single command ON with select.
    const SINGLE_COMMAND: &[u8] = &[
        0x68, 0x0e, 0x02, 0x00, 0x04, 0x00, 0x2d, 0x01, 0x06, 0x00, 0x01, 0x00, 0x88, 0x13, 0x00,
        0x81,
    ];

    #[test]
    fn test_split_apdu() {
        let mut buf = STARTDT_ACT.to_vec();
        buf.extend_from_slice(SINGLE_COMMAND);
        let (rem, apdu) = split_apdu(&buf).unwrap();
        assert_eq!(apdu, STARTDT_ACT);
        let (rem, apdu) = split_apdu(rem).unwrap();
        assert_eq!(apdu, SINGLE_COMMAND);
        assert!(rem.is_empty());

        assert_eq!(split_apdu(&[]), Err(FrameError::Incomplete(2)));
        assert_eq!(split_apdu(&[0x68]), Err(FrameError::Incomplete(2)));
        assert_eq!(
            split_apdu(&STARTDT_ACT[..5]),
            Err(FrameError::Incomplete(6))
        );
        assert_eq!(split_apdu(&[0x69, 0x04]), Err(FrameError::InvalidStart));
        assert_eq!(
            split_apdu(&[0x68, 0x03, 0, 0, 0]),
            Err(FrameError::InvalidLength)
        );
    }

    #[test]
    fn test_u_and_s_frames() {
        let (apdu, issues) = parse_apdu(STARTDT_ACT);
        assert_eq!(apdu.apci, Apci::U { function: 0x07 });
        assert_eq!(apdu.apci.apci_type(), ApciType::U);
        assert!(apdu.asdu.is_none());
        assert!(issues.is_empty());

        // Two U functions at once.
        let (_, issues) = parse_apdu(&[0x68, 0x04, 0x0f, 0x00, 0x00, 0x00]);
        assert_eq!(issues, vec![ApduIssue::InvalidControlField]);

        // S frame acknowledging up to 0x1234.
        let (apdu, issues) = parse_apdu(&[0x68, 0x04, 0x01, 0x00, 0x68, 0x24]);
        assert_eq!(apdu.apci, Apci::S { recv_seq: 0x1234 });
        assert!(issues.is_empty());

        // S frame with data after the control field.
        let (_, issues) = parse_apdu(&[0x68, 0x05, 0x01, 0x00, 0x00, 0x00, 0xff]);
        assert_eq!(issues, vec![ApduIssue::InvalidControlField]);
    }

    #[test]
    fn test_single_command() {
        let (apdu, issues) = parse_apdu(SINGLE_COMMAND);
        assert!(issues.is_empty());
        assert_eq!(
            apdu.apci,
            Apci::I {
                send_seq: 1,
                recv_seq: 2
            }
        );
        let asdu = apdu.asdu.unwrap();
        assert_eq!(asdu.type_id, TypeId::C_SC_NA_1 as u8);
        assert_eq!(asdu.cot, Cot::ACTIVATION as u8);
        assert!(!asdu.sq && !asdu.test && !asdu.negative);
        assert_eq!(asdu.common_address, 1);
        assert_eq!(
            asdu.objects,
            vec![InfoObject {
                ioa: 5000,
                offset: 3,
                len: 1
            }]
        );
        assert_eq!(asdu.data[3], 0x81);
    }

    #[test]
    fn test_sequence_of_objects() {
        // M_ME_NB_1, SQ, three objects from IOA 100, spontaneous, test bit.
        let frame = [
            0x68, 0x16, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x83, 0x83, 0x00, 0x02, 0x00, 0x64, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0xff, 0x7f, 0x10,
        ];
        let (apdu, issues) = parse_apdu(&frame);
        assert!(issues.is_empty());
        let asdu = apdu.asdu.unwrap();
        assert!(asdu.sq && asdu.test);
        assert_eq!(asdu.cot, Cot::SPONTANEOUS as u8);
        let ioas: Vec<u32> = asdu.objects.iter().map(|o| o.ioa).collect();
        assert_eq!(ioas, vec![100, 101, 102]);
        assert_eq!(asdu.objects[2].offset, 9);
    }

    #[test]
    fn test_malformed_asdu() {
        // Two objects announced, one present.
        let frame = [
            0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x02, 0x06, 0x00, 0x01, 0x00, 0x88, 0x13,
            0x00, 0x01,
        ];
        let (apdu, issues) = parse_apdu(&frame);
        assert_eq!(issues, vec![ApduIssue::MalformedAsdu]);
        assert_eq!(apdu.asdu.unwrap().objects.len(), 1);

        // Trailing octets after the objects.
        let frame = [
            0x68, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x01, 0x06, 0x00, 0x01, 0x00, 0x88, 0x13,
            0x00, 0x01, 0x00,
        ];
        let (_, issues) = parse_apdu(&frame);
        assert_eq!(issues, vec![ApduIssue::MalformedAsdu]);

        // An I frame too short for an ASDU header.
        let (apdu, issues) = parse_apdu(&[0x68, 0x06, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x01]);
        assert_eq!(issues, vec![ApduIssue::MalformedAsdu]);
        assert!(apdu.asdu.is_none());
    }

    #[test]
    fn test_unknown_type() {
        let frame = [
            0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 0xc8, 0x01, 0x06, 0x00, 0x01, 0x00, 0x88, 0x13,
            0x00, 0x01,
        ];
        let (apdu, issues) = parse_apdu(&frame);
        assert_eq!(issues, vec![ApduIssue::UnknownTypeId]);
        let asdu = apdu.asdu.unwrap();
        assert_eq!(asdu.type_id, 200);
        assert!(asdu.objects.is_empty());
        assert_eq!(asdu.data.len(), 4);
    }

    #[test]
    fn test_file_segment() {
        // F_SG_NA_1 with a three octet segment.
        let frame = [
            0x68, 0x14, 0x00, 0x00, 0x00, 0x00, 0x7d, 0x01, 0x0d, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x02, 0x00, 0x01, 0x03, 0xaa, 0xbb, 0xcc,
        ];
        let (apdu, issues) = parse_apdu(&frame);
        assert!(issues.is_empty());
        let asdu = apdu.asdu.unwrap();
        assert_eq!(
            asdu.objects,
            vec![InfoObject {
                ioa: 1,
                offset: 3,
                len: 7
            }]
        );
    }

    #[test]
    fn test_type_sizes() {
        // Element sizes of IEC 60870-5-104 clause 7.2, without the IOA.
        let sizes = [
            (1, 1),
            (2, 4),
            (3, 1),
            (5, 2),
            (7, 5),
            (9, 3),
            (11, 3),
            (13, 5),
            (15, 5),
            (17, 6),
            (18, 7),
            (19, 7),
            (20, 5),
            (21, 2),
            (30, 8),
            (32, 9),
            (33, 12),
            (34, 10),
            (36, 12),
            (37, 12),
            (38, 10),
            (39, 11),
            (40, 11),
            (41, 14),
            (45, 1),
            (48, 3),
            (50, 5),
            (51, 4),
            (58, 8),
            (61, 10),
            (63, 12),
            (64, 11),
            (70, 1),
            (100, 1),
            (101, 1),
            (102, 0),
            (103, 7),
            (104, 2),
            (106, 2),
            (107, 9),
            (110, 3),
            (112, 5),
            (113, 1),
            (120, 6),
            (121, 7),
            (122, 4),
            (123, 5),
            (124, 4),
            (126, 13),
            (127, 16),
        ];
        for (type_id, size) in sizes {
            assert_eq!(
                object_layout(type_id),
                Some(ObjectLayout::Fixed(size)),
                "type {}",
                type_id
            );
            assert!(TypeId::from_u(type_id).is_some(), "type {}", type_id);
        }
        assert_eq!(object_layout(125), Some(ObjectLayout::FileSegment));
        assert_eq!(object_layout(85), Some(ObjectLayout::Undecoded));
        assert_eq!(object_layout(0), None);
        assert_eq!(object_layout(42), None);
    }

    #[test]
    fn test_names() {
        assert_eq!(TypeId::C_SC_NA_1.to_str(), "C_SC_NA_1");
        assert_eq!(
            TypeId::from_str("c_sc_na_1").map(|t| t as u8),
            Some(TypeId::C_SC_NA_1 as u8)
        );
        assert_eq!(Cot::ACTIVATION_CON.to_str(), "activation_con");
        assert_eq!(
            Cot::INTERROGATED_BY_GROUP_16.to_str(),
            "interrogated_by_group_16"
        );
        assert_eq!(UFunction::TESTFR_CON.to_str(), "testfr_con");
        assert_eq!(ApciType::I.to_str(), "i");
    }

    #[test]
    fn test_cp56() {
        // 2026-12-17 10:00:01.234, summer time flag set.
        let t = Cp56Time::parse(&[0xd2, 0x04, 0x00, 0x8a, 0x11, 0x0c, 0x1a]);
        assert_eq!(t.format().as_deref(), Some("2026-12-17T10:00:01.234"));
        assert!(t.summer_time && !t.invalid);
        let t = Cp56Time::parse(&[0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00]);
        assert!(t.invalid);
        assert_eq!(t.format(), None);
    }
}
