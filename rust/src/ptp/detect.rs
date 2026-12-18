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

//! Parsing of the PTP keywords that take the name of a value.

use std::ffi::{c_char, CStr};

use super::parser::{MessageType, TimeSource};
use crate::detect::uint::{detect_parse_uint_enum, DetectUintData};
use crate::detect::EnumString;
use crate::jsonbuilder::JsonBuilder;

unsafe fn parse_enum<E: EnumString<u8>>(raw: *const c_char) -> *mut DetectUintData<u8> {
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    if let Ok(s) = CStr::from_ptr(raw).to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u8, E>(s) {
            return Box::into_raw(Box::new(ctx));
        }
    }
    std::ptr::null_mut()
}

/// Parse the argument of ptp.message_type: a number, or the name of a
/// message type, with the operators of the integer keywords. Free the
/// result with SCDetectU8Free.
///
/// # Safety
///
/// `raw` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn SCPtpMessageTypeParse(raw: *const c_char) -> *mut DetectUintData<u8> {
    parse_enum::<MessageType>(raw)
}

/// Parse the argument of ptp.time_source, as SCPtpMessageTypeParse.
///
/// # Safety
///
/// `raw` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn SCPtpTimeSourceParse(raw: *const c_char) -> *mut DetectUintData<u8> {
    parse_enum::<TimeSource>(raw)
}

/// List the names of the message types for --list-keywords=json.
#[no_mangle]
pub unsafe extern "C" fn SCPtpMessageTypeListValues(js: &mut JsonBuilder) {
    let _ = MessageType::list_values(js);
}

/// List the names of the time sources for --list-keywords=json.
#[no_mangle]
pub unsafe extern "C" fn SCPtpTimeSourceListValues(js: &mut JsonBuilder) {
    let _ = TimeSource::list_values(js);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::uint::detect_match_uint;

    #[test]
    fn test_parse_enums() {
        let ctx = detect_parse_uint_enum::<u8, MessageType>("announce").unwrap();
        assert!(detect_match_uint(&ctx, 0xb));
        assert!(!detect_match_uint(&ctx, 0x0));
        let ctx = detect_parse_uint_enum::<u8, MessageType>("pdelay_resp_follow_up").unwrap();
        assert!(detect_match_uint(&ctx, 0xa));
        let ctx = detect_parse_uint_enum::<u8, MessageType>("!sync").unwrap();
        assert!(detect_match_uint(&ctx, 0x8));
        assert!(!detect_match_uint(&ctx, 0x0));
        assert!(detect_parse_uint_enum::<u8, MessageType>("sync2").is_none());
        let ctx = detect_parse_uint_enum::<u8, TimeSource>("gnss").unwrap();
        assert!(detect_match_uint(&ctx, 0x20));
        let ctx = detect_parse_uint_enum::<u8, TimeSource>("internal_oscillator").unwrap();
        assert!(detect_match_uint(&ctx, 0xa0));
        let ctx = detect_parse_uint_enum::<u8, TimeSource>(">0x20").unwrap();
        assert!(detect_match_uint(&ctx, 0xa0));
    }
}
