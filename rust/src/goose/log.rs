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

//! EVE logging of GOOSE frames.

use super::parser::*;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use time::macros::format_description;

/// Leap seconds known, in the quality octet of a UtcTime.
const TIME_QUALITY_LEAP_SECONDS_KNOWN: u8 = 0x80;
const TIME_QUALITY_CLOCK_FAILURE: u8 = 0x40;
const TIME_QUALITY_CLOCK_NOT_SYNCHRONIZED: u8 = 0x20;
const TIME_QUALITY_ACCURACY: u8 = 0x1f;

/// Format a UtcTime like the EVE timestamps, with microseconds.
pub(crate) fn format_utc_time(t: &[u8]) -> Option<String> {
    let (secs, usecs, _) = utc_time(t)?;
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");
    let ts = time::OffsetDateTime::from_unix_timestamp(secs as i64).ok()?;
    let formatted = ts.format(&format).ok()?;
    Some(format!("{}.{:06}+0000", formatted, usecs))
}

/// The significant bits of a bit string, as a string of 0 and 1.
fn format_bits(unused: u8, bits: &[u8]) -> String {
    let total = (bits.len() * 8).saturating_sub(unused as usize);
    let mut s = String::with_capacity(total);
    for n in 0..total {
        let bit = bits[n / 8] & (0x80 >> (n % 8));
        s.push(if bit != 0 { '1' } else { '0' });
    }
    s
}

fn log_time(js: &mut JsonBuilder, key: &str, t: &[u8]) -> Result<(), JsonError> {
    if let Some(s) = format_utc_time(t) {
        js.set_string(key, &s)?;
    }
    Ok(())
}

/// Log a list of data set values into the array that is open, one
/// object per value, named after the type of the value.
pub(crate) fn log_data_list(
    js: &mut JsonBuilder, mut i: &[u8], depth: u32,
) -> Result<(), JsonError> {
    if depth >= GOOSE_MAX_DATA_DEPTH {
        return Ok(());
    }
    while !i.is_empty() {
        let Ok((rem, data)) = parse_data(i) else {
            // Malformed values are reported by the decoder.
            break;
        };
        js.start_object()?;
        log_data_value(js, data, depth)?;
        js.close()?;
        i = rem;
    }
    Ok(())
}

/// Log one value into the object that is open, under a key named after
/// its type. MMS uses the same values (ISO 9506-2 Data).
pub(crate) fn log_data_value(
    js: &mut JsonBuilder, data: GooseData, depth: u32,
) -> Result<(), JsonError> {
    match data {
        GooseData::Array(v) => {
            js.open_array("array")?;
            log_data_list(js, v, depth + 1)?;
            js.close()?;
        }
        GooseData::Structure(v) => {
            js.open_array("structure")?;
            log_data_list(js, v, depth + 1)?;
            js.close()?;
        }
        GooseData::Boolean(b) => {
            js.set_bool("boolean", b)?;
        }
        GooseData::BitString { unused, bits } => {
            js.set_string("bit_string", &format_bits(unused, bits))?;
        }
        GooseData::Integer(n) => {
            js.set_int("integer", n)?;
        }
        GooseData::Unsigned(n) => {
            js.set_uint("unsigned", n)?;
        }
        GooseData::FloatingPoint(f) => {
            js.set_float("floating_point", f)?;
        }
        GooseData::OctetString(v) => {
            js.set_hex("octet_string", v)?;
        }
        GooseData::VisibleString(v) => {
            js.set_string_from_bytes("visible_string", v)?;
        }
        GooseData::BinaryTime(v) => {
            js.set_hex("binary_time", v)?;
        }
        GooseData::Bcd(n) => {
            js.set_int("bcd", n)?;
        }
        GooseData::BooleanArray { unused, bits } => {
            js.set_string("boolean_array", &format_bits(unused, bits))?;
        }
        GooseData::ObjId(v) => {
            js.set_hex("objid", v)?;
        }
        GooseData::MmsString(v) => {
            js.set_string_from_bytes("mms_string", v)?;
        }
        GooseData::UtcTime(v) => {
            log_time(js, "utc_time", v)?;
        }
        GooseData::Unknown { tag, value } => {
            js.open_object("unknown")?;
            js.set_uint("tag", tag)?;
            js.set_hex("value", value)?;
            js.close()?;
        }
    }
    Ok(())
}

/// Log the fields of a GOOSE PDU into the object that is open.
pub(crate) fn log_pdu(js: &mut JsonBuilder, pdu: &GoosePdu) -> Result<(), JsonError> {
    js.set_string_from_bytes("gocbref", pdu.gocbref)?;
    js.set_uint("time_allowed_to_live", pdu.time_allowed_to_live)?;
    js.set_string_from_bytes("datset", pdu.datset)?;
    if let Some(goid) = pdu.goid {
        js.set_string_from_bytes("goid", goid)?;
    }
    log_time(js, "t", pdu.t)?;
    if let Some((_, _, quality)) = utc_time(pdu.t) {
        js.open_object("t_quality")?;
        js.set_bool(
            "leap_seconds_known",
            quality & TIME_QUALITY_LEAP_SECONDS_KNOWN != 0,
        )?;
        js.set_bool("clock_failure", quality & TIME_QUALITY_CLOCK_FAILURE != 0)?;
        js.set_bool(
            "clock_not_synchronized",
            quality & TIME_QUALITY_CLOCK_NOT_SYNCHRONIZED != 0,
        )?;
        js.set_uint("time_accuracy", quality & TIME_QUALITY_ACCURACY)?;
        js.close()?;
    }
    js.set_uint("stnum", pdu.stnum)?;
    js.set_uint("sqnum", pdu.sqnum)?;
    js.set_bool("simulation", pdu.simulation)?;
    js.set_uint("confrev", pdu.confrev)?;
    js.set_bool("ndscom", pdu.ndscom)?;
    js.set_uint("num_dataset_entries", pdu.num_dataset_entries)?;
    js.open_array("data")?;
    log_data_list(js, pdu.all_data, 0)?;
    js.close()?;
    Ok(())
}

fn log_goose(js: &mut JsonBuilder, frame: &[u8]) -> Result<(), JsonError> {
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

/// Log the fields of a GOOSE frame, from the start of its header, into
/// the object that is open. Only the header is logged if the PDU is
/// not valid.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn SCGooseLogJson(frame: *const u8, len: u32, js: &mut JsonBuilder) -> bool {
    if frame.is_null() {
        return false;
    }
    let frame = build_slice!(frame, len as usize);
    log_goose(js, frame).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bits() {
        assert_eq!(format_bits(3, &[0x00, 0x00]), "0000000000000");
        assert_eq!(format_bits(6, &[0x40]), "01");
        assert_eq!(format_bits(0, &[0xa5]), "10100101");
        assert_eq!(format_bits(0, &[]), "");
    }

    #[test]
    fn test_format_utc_time() {
        let t = [0x6b, 0x23, 0xb2, 0xa0, 0x80, 0x00, 0x00, 0x0a];
        assert_eq!(
            format_utc_time(&t).unwrap(),
            "2026-12-17T10:00:00.500000+0000"
        );
    }
}
