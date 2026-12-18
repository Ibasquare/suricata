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

use super::iec104::Iec104Transaction;
use super::parser::{
    object_layout, type_elements, Apci, Asdu, Cot, Cp56Time, Ie, ObjectLayout, TypeId, UFunction,
};
use crate::detect::EnumString;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std;

/// Names of the quality bits of SIQ, DIQ and QDS (bits 4 to 7).
const QUALITY_BITS: [(u8, &str); 4] = [
    (0x10, "blocked"),
    (0x20, "substituted"),
    (0x40, "not_topical"),
    (0x80, "invalid"),
];

fn log_apci(apci: &Apci, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("apci")?;
    js.set_string("type", apci.apci_type().to_str())?;
    match *apci {
        Apci::I { send_seq, recv_seq } => {
            js.set_uint("send_seq", send_seq)?;
            js.set_uint("recv_seq", recv_seq)?;
        }
        Apci::S { recv_seq } => {
            js.set_uint("recv_seq", recv_seq)?;
        }
        Apci::U { function } => match UFunction::from_u(function) {
            Some(f) => {
                js.set_string("function", f.to_str())?;
            }
            None => {
                js.set_uint("control", function)?;
            }
        },
    }
    js.close()?;
    Ok(())
}

/// Double-point and double command states.
fn double_state(v: u8) -> &'static str {
    match v & 0x03 {
        0 => "intermediate",
        1 => "off",
        2 => "on",
        _ => "indeterminate",
    }
}

fn command_state(v: u8, low: &'static str, high: &'static str) -> &'static str {
    match v & 0x03 {
        1 => low,
        2 => high,
        _ => "not_permitted",
    }
}

fn log_bits(
    js: &mut JsonBuilder, key: &str, value: u8, bits: &[(u8, &str)],
) -> Result<(), JsonError> {
    if bits.iter().any(|(bit, _)| value & bit != 0) {
        js.open_array(key)?;
        for (bit, name) in bits {
            if value & bit != 0 {
                js.append_string(name)?;
            }
        }
        js.close()?;
    }
    Ok(())
}

/// Widen a float through its shortest decimal form, so that 49.98 is
/// logged as 49.98 and not as 49.97999954223633.
fn f32_to_f64(v: f32) -> f64 {
    v.to_string().parse().unwrap_or(v as f64)
}

fn format_cp24(i: &[u8]) -> String {
    let ms = u16::from_le_bytes([i[0], i[1]]);
    format!("{:02}:{:02}.{:03}", i[2] & 0x3f, ms / 1000, ms % 1000)
}

/// Write the elements of one information object.
fn log_elements(
    type_id: u8, elements: &[Ie], mut i: &[u8], js: &mut JsonBuilder,
) -> Result<(), JsonError> {
    // Quality bits gathered from every element, written once.
    let mut quality: Vec<&str> = Vec::new();
    let mut time_flags: Vec<&str> = Vec::new();
    let mut segment_len = 0;
    let add_quality = |quality: &mut Vec<&str>, v: u8, bits: &[(u8, &'static str)]| {
        for (bit, name) in bits {
            if v & bit != 0 {
                quality.push(name);
            }
        }
    };
    for ie in elements {
        let size = match ie {
            Ie::Segment => segment_len,
            _ => ie.size().unwrap_or(0),
        };
        if i.len() < size {
            break;
        }
        let (e, rest) = i.split_at(size);
        i = rest;
        match ie {
            Ie::Siq => {
                js.set_bool("sp", e[0] & 0x01 != 0)?;
                add_quality(&mut quality, e[0], &QUALITY_BITS);
            }
            Ie::Diq => {
                js.set_string("dp", double_state(e[0]))?;
                add_quality(&mut quality, e[0], &QUALITY_BITS);
            }
            Ie::Qds => {
                add_quality(&mut quality, e[0], &[(0x01, "overflow")]);
                add_quality(&mut quality, e[0], &QUALITY_BITS);
            }
            Ie::Vti => {
                // Seven bit two's complement value.
                js.set_int("step", (((e[0] << 1) as i8) >> 1) as i64)?;
                js.set_bool("transient", e[0] & 0x80 != 0)?;
            }
            Ie::Bsi => {
                js.set_uint("bitstring", u32::from_le_bytes([e[0], e[1], e[2], e[3]]))?;
            }
            Ie::Nva => {
                let v = i16::from_le_bytes([e[0], e[1]]);
                js.set_float("normalized", v as f64 / 32768.0)?;
            }
            Ie::Sva => {
                js.set_int("scaled", i16::from_le_bytes([e[0], e[1]]) as i64)?;
            }
            Ie::R32 => {
                js.set_float(
                    "float",
                    f32_to_f64(f32::from_le_bytes([e[0], e[1], e[2], e[3]])),
                )?;
            }
            Ie::Bcr => {
                js.set_int(
                    "counter",
                    i32::from_le_bytes([e[0], e[1], e[2], e[3]]) as i64,
                )?;
                js.set_uint("counter_seq", e[4] & 0x1f)?;
                add_quality(
                    &mut quality,
                    e[4],
                    &[(0x20, "carry"), (0x40, "adjusted"), (0x80, "invalid")],
                );
            }
            Ie::Sep => {
                js.set_string("event_state", double_state(e[0]))?;
                add_quality(&mut quality, e[0], &[(0x08, "elapsed_time_invalid")]);
                add_quality(&mut quality, e[0], &QUALITY_BITS);
            }
            Ie::Spe => {
                log_bits(
                    js,
                    "start_events",
                    e[0],
                    &[
                        (0x01, "general"),
                        (0x02, "l1"),
                        (0x04, "l2"),
                        (0x08, "l3"),
                        (0x10, "earth_current"),
                        (0x20, "reverse"),
                    ],
                )?;
            }
            Ie::Oci => {
                log_bits(
                    js,
                    "output_circuits",
                    e[0],
                    &[(0x01, "general"), (0x02, "l1"), (0x04, "l2"), (0x08, "l3")],
                )?;
            }
            Ie::Qdp => {
                add_quality(&mut quality, e[0], &[(0x08, "elapsed_time_invalid")]);
                add_quality(&mut quality, e[0], &QUALITY_BITS);
            }
            Ie::Scd => {
                js.set_uint("status", u16::from_le_bytes([e[0], e[1]]))?;
                js.set_uint("status_change", u16::from_le_bytes([e[2], e[3]]))?;
            }
            Ie::Sco => {
                js.set_bool("sc", e[0] & 0x01 != 0)?;
                js.set_uint("qu", (e[0] >> 2) & 0x1f)?;
                js.set_bool("select", e[0] & 0x80 != 0)?;
            }
            Ie::Dco => {
                js.set_string("dc", command_state(e[0], "off", "on"))?;
                js.set_uint("qu", (e[0] >> 2) & 0x1f)?;
                js.set_bool("select", e[0] & 0x80 != 0)?;
            }
            Ie::Rco => {
                js.set_string("rc", command_state(e[0], "lower", "higher"))?;
                js.set_uint("qu", (e[0] >> 2) & 0x1f)?;
                js.set_bool("select", e[0] & 0x80 != 0)?;
            }
            Ie::Qos => {
                js.set_uint("ql", e[0] & 0x7f)?;
                js.set_bool("select", e[0] & 0x80 != 0)?;
            }
            Ie::Qoi => {
                js.set_uint("qoi", e[0])?;
            }
            Ie::Qcc => {
                js.set_uint("rqt", e[0] & 0x3f)?;
                js.set_uint("frz", e[0] >> 6)?;
            }
            Ie::Qrp => {
                js.set_uint("qrp", e[0])?;
            }
            Ie::Qpm => {
                js.set_uint("kpa", e[0] & 0x3f)?;
                js.set_bool("lpc", e[0] & 0x40 != 0)?;
                js.set_bool("pop", e[0] & 0x80 != 0)?;
            }
            Ie::Qpa => {
                js.set_uint("qpa", e[0])?;
            }
            Ie::Coi => {
                js.set_uint("coi", e[0] & 0x7f)?;
                js.set_bool("local_parameters_changed", e[0] & 0x80 != 0)?;
            }
            Ie::Fbp => {
                js.set_uint("fbp", u16::from_le_bytes([e[0], e[1]]))?;
            }
            Ie::Tsc => {
                js.set_uint("tsc", u16::from_le_bytes([e[0], e[1]]))?;
            }
            Ie::Cp56 => {
                let t = Cp56Time::parse(e);
                match t.format() {
                    Some(s) => js.set_string("time", &s)?,
                    None => js.set_hex("time_raw", e)?,
                };
                if t.invalid {
                    time_flags.push("invalid");
                }
                if t.summer_time {
                    time_flags.push("summer_time");
                }
            }
            Ie::Cp24 => {
                js.set_string("time24", &format_cp24(e))?;
                if e[2] & 0x80 != 0 {
                    time_flags.push("invalid");
                }
            }
            Ie::Cp16 => {
                let key = if type_id == TypeId::C_CD_NA_1 as u8 {
                    "delay_ms"
                } else {
                    "elapsed_ms"
                };
                js.set_uint(key, u16::from_le_bytes([e[0], e[1]]))?;
            }
            Ie::Nof => {
                js.set_uint("nof", u16::from_le_bytes([e[0], e[1]]))?;
            }
            Ie::Nos => {
                js.set_uint("nos", e[0])?;
            }
            Ie::Lof => {
                js.set_uint("lof", u32::from_le_bytes([e[0], e[1], e[2], 0]))?;
            }
            Ie::Los => {
                segment_len = e[0] as usize;
                js.set_uint("los", e[0])?;
            }
            Ie::Frq => {
                js.set_uint("frq", e[0])?;
            }
            Ie::Srq => {
                js.set_uint("srq", e[0])?;
            }
            Ie::Scq => {
                js.set_uint("scq", e[0])?;
            }
            Ie::Lsq => {
                js.set_uint("lsq", e[0])?;
            }
            Ie::Afq => {
                js.set_uint("afq", e[0])?;
            }
            Ie::Chs => {
                js.set_uint("chs", e[0])?;
            }
            Ie::Sof => {
                js.set_uint("sof", e[0])?;
            }
            Ie::Segment => {
                js.set_hex("segment", e)?;
            }
            Ie::Raw(_) => {
                js.set_hex("raw", e)?;
            }
        }
    }
    if !quality.is_empty() {
        js.open_array("quality")?;
        for q in quality {
            js.append_string(q)?;
        }
        js.close()?;
    }
    if !time_flags.is_empty() {
        js.open_array("time_flags")?;
        for f in time_flags {
            js.append_string(f)?;
        }
        js.close()?;
    }
    Ok(())
}

fn log_asdu(asdu: &Asdu, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("asdu")?;
    js.set_uint("type_id", asdu.type_id)?;
    if let Some(t) = TypeId::from_u(asdu.type_id) {
        js.set_string("type", t.to_str())?;
    }
    js.set_bool("sq", asdu.sq)?;
    js.set_uint("num_objects", asdu.num_objects)?;
    js.set_uint("cot", asdu.cot)?;
    if let Some(c) = Cot::from_u(asdu.cot) {
        js.set_string("cause", c.to_str())?;
    }
    js.set_bool("test", asdu.test)?;
    js.set_bool("negative", asdu.negative)?;
    js.set_uint("originator", asdu.originator)?;
    js.set_uint("common_address", asdu.common_address)?;
    match (object_layout(asdu.type_id), type_elements(asdu.type_id)) {
        (Some(ObjectLayout::Undecoded), _) | (None, _) => {
            if !asdu.data.is_empty() {
                js.set_hex("data", &asdu.data)?;
            }
        }
        (Some(_), Some(elements)) => {
            if !asdu.objects.is_empty() {
                js.open_array("objects")?;
                for object in asdu.objects.iter() {
                    let start = object.offset as usize;
                    let end = start + object.len as usize;
                    js.start_object()?;
                    js.set_uint("ioa", object.ioa)?;
                    log_elements(asdu.type_id, elements, &asdu.data[start..end], js)?;
                    js.close()?;
                }
                js.close()?;
            }
        }
        (Some(_), None) => {}
    }
    js.close()?;
    Ok(())
}

fn log_iec104(tx: &Iec104Transaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("iec104")?;
    if let Some(apdu) = &tx.apdu {
        js.set_uint("length", apdu.length)?;
        log_apci(&apdu.apci, js)?;
        if let Some(asdu) = &apdu.asdu {
            log_asdu(asdu, js)?;
        }
    }
    if let Some(data) = &tx.invalid_data {
        js.set_hex("invalid_data", data)?;
    }
    js.close()?;
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn SCIec104LoggerLog(
    tx: *const std::os::raw::c_void, js: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let js = cast_pointer!(js, JsonBuilder);
    log_iec104(tx, js).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iec104::parser::parse_apdu;

    fn log_frame(frame: &[u8]) -> String {
        let (apdu, _) = parse_apdu(frame);
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_apci(&apdu.apci, &mut js).unwrap();
        if let Some(asdu) = &apdu.asdu {
            log_asdu(asdu, &mut js).unwrap();
        }
        js.close().unwrap();
        let out = unsafe {
            std::slice::from_raw_parts(
                crate::jsonbuilder::SCJbPtr(&mut js),
                crate::jsonbuilder::SCJbLen(&js),
            )
        };
        String::from_utf8(out.to_vec()).unwrap()
    }

    #[test]
    fn test_log_single_command() {
        let frame = [
            0x68, 0x0e, 0x02, 0x00, 0x04, 0x00, 0x2d, 0x01, 0x06, 0x00, 0x01, 0x00, 0x88, 0x13,
            0x00, 0x81,
        ];
        assert_eq!(
            log_frame(&frame),
            r#"{"apci":{"type":"i","send_seq":1,"recv_seq":2},"asdu":{"type_id":45,"type":"C_SC_NA_1","sq":false,"num_objects":1,"cot":6,"cause":"activation","test":false,"negative":false,"originator":0,"common_address":1,"objects":[{"ioa":5000,"sc":true,"qu":0,"select":true}]}}"#
        );
    }

    #[test]
    fn test_log_measurements() {
        // M_ME_TF_1, spontaneous, IOA 2001: 49.98, invalid and not topical,
        // time 2026-12-17 10:00:01.234.
        let frame = [
            0x68, 0x19, 0x00, 0x00, 0x00, 0x00, 0x24, 0x01, 0x03, 0x00, 0x01, 0x00, 0xd1, 0x07,
            0x00, 0x85, 0xeb, 0x47, 0x42, 0xc0, 0xd2, 0x04, 0x00, 0x0a, 0x11, 0x0c, 0x1a,
        ];
        let json = log_frame(&frame);
        assert!(json.contains(r#""objects":[{"ioa":2001,"float":49.98,"time":"2026-12-17T10:00:01.234","quality":["not_topical","invalid"]}]"#), "{}", json);
    }

    #[test]
    fn test_log_double_point_sequence() {
        // M_DP_NA_1, SQ, IOA 10 and 11: on, then off and blocked.
        let frame = [
            0x68, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x03, 0x82, 0x14, 0x00, 0x01, 0x00, 0x0a, 0x00,
            0x00, 0x02, 0x11,
        ];
        let json = log_frame(&frame);
        assert!(
            json.contains(r#""cause":"interrogated_by_station""#),
            "{}",
            json
        );
        assert!(
            json.contains(
                r#""objects":[{"ioa":10,"dp":"on"},{"ioa":11,"dp":"off","quality":["blocked"]}]"#
            ),
            "{}",
            json
        );
    }

    #[test]
    fn test_log_u_and_unknown() {
        assert_eq!(
            log_frame(&[0x68, 0x04, 0x43, 0x00, 0x00, 0x00]),
            r#"{"apci":{"type":"u","function":"testfr_act"}}"#
        );
        let json = log_frame(&[
            0x68, 0x0c, 0x00, 0x00, 0x00, 0x00, 0xc8, 0x01, 0x06, 0x00, 0x01, 0x00, 0xab, 0xcd,
        ]);
        assert!(json.contains(r#""type_id":200,"sq""#), "{}", json);
        assert!(json.contains(r#""data":"abcd""#), "{}", json);
    }

    #[test]
    fn test_step_and_counter() {
        // M_ST_NA_1: step -3, transient. M_IT_NA_1: 123456, seq 4, carry.
        let json = log_frame(&[
            0x68, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0xfd, 0x00,
        ]);
        assert!(json.contains(r#""step":-3,"transient":true"#), "{}", json);
        let json = log_frame(&[
            0x68, 0x12, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x01, 0x25, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x40, 0xe2, 0x01, 0x00, 0x24,
        ]);
        assert!(
            json.contains(r#""counter":123456,"counter_seq":4,"quality":["carry"]"#),
            "{}",
            json
        );
    }
}
