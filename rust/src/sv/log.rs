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

//! EVE logging of Sampled Values frames.

use super::parser::{parse_frame, SvAsdu, SvAsduIter, SvPdu};
use crate::goose::log::format_utc_time;
use crate::goose::parser::{parse_header, GOOSE_RESERVED1_SIMULATION};
use crate::jsonbuilder::{JsonBuilder, JsonError};

/// Size of one value of the data set with its quality, as in the
/// 9-2LE profile: a 32 bit integer and a 32 bit quality.
const SAMPLE_LEN: usize = 8;

const QUALITY_VALIDITY: u32 = 0x3;
/// Quality flags after the validity, from bit 2 up.
const QUALITY_FLAGS: [&str; 12] = [
    "overflow",
    "out_of_range",
    "bad_reference",
    "oscillatory",
    "failure",
    "old_data",
    "inconsistent",
    "inaccurate",
    "substituted",
    "test",
    "operator_blocked",
    "derived",
];

fn log_samples(js: &mut JsonBuilder, data: &[u8]) -> Result<(), JsonError> {
    js.open_array("samples")?;
    for s in data.chunks_exact(SAMPLE_LEN) {
        let value = i32::from_be_bytes([s[0], s[1], s[2], s[3]]);
        let quality = u32::from_be_bytes([s[4], s[5], s[6], s[7]]);
        js.start_object()?;
        js.set_int("value", value as i64)?;
        match quality & QUALITY_VALIDITY {
            0 => {}
            3 => {
                js.set_string("validity", "questionable")?;
            }
            _ => {
                js.set_string("validity", "invalid")?;
            }
        }
        if quality >> 2 != 0 {
            js.open_array("quality")?;
            for (n, name) in QUALITY_FLAGS.iter().enumerate() {
                if quality & (1 << (n + 2)) != 0 {
                    js.append_string(name)?;
                }
            }
            js.close()?;
        }
        js.close()?;
    }
    js.close()?;
    Ok(())
}

fn format_eui64(v: &[u8]) -> String {
    v.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn log_asdu(js: &mut JsonBuilder, asdu: &SvAsdu) -> Result<(), JsonError> {
    js.start_object()?;
    js.set_string_from_bytes("svid", asdu.svid)?;
    if let Some(datset) = asdu.datset {
        js.set_string_from_bytes("datset", datset)?;
    }
    js.set_uint("smpcnt", asdu.smpcnt)?;
    js.set_uint("confrev", asdu.confrev)?;
    if let Some(s) = asdu.refrtm.and_then(format_utc_time) {
        js.set_string("refrtm", &s)?;
    }
    if let Some(v) = asdu.smpsynch {
        js.set_uint("smpsynch", v)?;
    }
    if let Some(v) = asdu.smprate {
        js.set_uint("smprate", v)?;
    }
    if let Some(v) = asdu.smpmod {
        js.set_uint("smpmod", v)?;
    }
    if let Some(g) = asdu.gmidentity {
        js.set_string("gmidentity", &format_eui64(g))?;
    }
    if !asdu.seq_data.is_empty() && asdu.seq_data.len() % SAMPLE_LEN == 0 {
        log_samples(js, asdu.seq_data)?;
    } else {
        js.set_hex("data", asdu.seq_data)?;
    }
    js.close()?;
    Ok(())
}

fn log_sv(js: &mut JsonBuilder, frame: &[u8]) -> Result<(), JsonError> {
    let Ok((_, hdr)) = parse_header(frame) else {
        return Ok(());
    };
    js.set_uint("appid", hdr.appid)?;
    js.set_uint("length", hdr.length)?;
    js.set_bool(
        "header_simulation",
        hdr.reserved1 & GOOSE_RESERVED1_SIMULATION != 0,
    )?;
    js.set_uint("reserved1", hdr.reserved1)?;
    js.set_uint("reserved2", hdr.reserved2)?;
    if let Ok((_, (_, pdu))) = parse_frame(frame) {
        log_pdu(js, &pdu)?;
    }
    Ok(())
}

/// Log the number of ASDUs of a savPdu and the ASDUs that are valid, up
/// to the first that is not, into the object that is open.
pub(crate) fn log_pdu(js: &mut JsonBuilder, pdu: &SvPdu) -> Result<(), JsonError> {
    js.set_uint("num_asdu", pdu.no_asdu)?;
    js.open_array("asdu")?;
    for asdu in SvAsduIter::new(pdu.seq_asdu).map_while(Result::ok) {
        log_asdu(js, &asdu)?;
    }
    js.close()?;
    Ok(())
}

/// Log the fields of a Sampled Values frame, from the start of its
/// header, into the object that is open. Only the header is logged if
/// the PDU is not valid.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn SCSvLogJson(frame: *const u8, len: u32, js: &mut JsonBuilder) -> bool {
    if frame.is_null() {
        return false;
    }
    let frame = build_slice!(frame, len as usize);
    log_sv(js, frame).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sv::parser::tests::{asdu_9_2le, frame};

    fn log(frame: &[u8]) -> String {
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_sv(&mut js, frame).unwrap();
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
    fn test_log_9_2le() {
        let f = frame(0x4000, 1, &[asdu_9_2le("MU01", 291)]);
        assert_eq!(
            log(&f),
            r#"{"appid":16384,"length":102,"header_simulation":false,"reserved1":0,"reserved2":0,"num_asdu":1,"asdu":[{"svid":"MU01","smpcnt":291,"confrev":1,"smpsynch":2,"samples":[{"value":-3000},{"value":-2000},{"value":-1000},{"value":0,"validity":"invalid","quality":["test"]},{"value":1000},{"value":2000},{"value":3000},{"value":4000}]}]}"#
        );
    }

    #[test]
    fn test_log_invalid_pdu() {
        let mut f = frame(0x4001, 1, &[asdu_9_2le("MU01", 1)]);
        f[2] = 0;
        f[3] = 8;
        f[4] = 0x80;
        assert_eq!(
            log(&f),
            r#"{"appid":16385,"length":8,"header_simulation":true,"reserved1":32768,"reserved2":0}"#
        );
    }

    #[test]
    fn test_format_eui64() {
        assert_eq!(
            format_eui64(&[0, 0x1b, 0x19, 0xff, 0xfe, 0, 0, 1]),
            "00:1b:19:ff:fe:00:00:01"
        );
    }
}
