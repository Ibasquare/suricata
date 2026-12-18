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

//! Accessors of Sampled Values fields for the detection keywords.
//!
//! The ASDUs of a frame all come from the same control block, so the
//! fields of the control block are taken from the first ASDU. The
//! sample counter is matched over every ASDU.

use std::ffi::{c_int, c_void, CStr};

use super::parser::{first_asdu, parse_frame, SvAsdu, SvAsduIter};
use crate::detect::uint::{
    detect_parse_array_uint, detect_uint_match_at_index, DetectUintArrayData,
};

unsafe fn with_first_asdu<T>(
    frame: *const u8, len: u32, f: impl for<'a> FnOnce(&SvAsdu<'a>) -> Option<T>,
) -> Option<T> {
    if frame.is_null() {
        return None;
    }
    let frame = build_slice!(frame, len as usize);
    f(&first_asdu(frame)?)
}

unsafe fn get_buffer(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
    f: impl for<'a> FnOnce(&SvAsdu<'a>) -> Option<&'a [u8]>,
) -> bool {
    let found = with_first_asdu(frame, len, |asdu| {
        f(asdu).map(|v| (v.as_ptr(), v.len() as u32))
    });
    match found {
        Some((ptr, n)) => {
            *buf = ptr;
            *buf_len = n;
            true
        }
        None => false,
    }
}

/// Get the svID of the first ASDU of a Sampled Values frame, from the
/// start of its header.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `buf` and `buf_len`
/// must be valid.
#[no_mangle]
pub unsafe extern "C" fn SCSvGetSvId(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
) -> bool {
    get_buffer(frame, len, buf, buf_len, |asdu| Some(asdu.svid))
}

/// Get the datSet of the first ASDU of a Sampled Values frame, from the
/// start of its header, if it has one.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `buf` and `buf_len`
/// must be valid.
#[no_mangle]
pub unsafe extern "C" fn SCSvGetDatSet(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
) -> bool {
    get_buffer(frame, len, buf, buf_len, |asdu| asdu.datset)
}

/// Get the confRev of the first ASDU of a Sampled Values frame.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `value` must be
/// valid.
#[no_mangle]
pub unsafe extern "C" fn SCSvGetConfRev(frame: *const u8, len: u32, value: *mut u32) -> bool {
    match with_first_asdu(frame, len, |asdu| Some(asdu.confrev)) {
        Some(v) => {
            *value = v;
            true
        }
        None => false,
    }
}

/// Get the smpSynch of the first ASDU of a Sampled Values frame, if it
/// has one.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `value` must be
/// valid.
#[no_mangle]
pub unsafe extern "C" fn SCSvGetSmpSynch(frame: *const u8, len: u32, value: *mut u8) -> bool {
    match with_first_asdu(frame, len, |asdu| asdu.smpsynch) {
        Some(v) => {
            *value = v;
            true
        }
        None => false,
    }
}

/// Get noASDU of a Sampled Values frame.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `value` must be
/// valid.
#[no_mangle]
pub unsafe extern "C" fn SCSvGetNumAsdu(frame: *const u8, len: u32, value: *mut u16) -> bool {
    if frame.is_null() {
        return false;
    }
    let frame = build_slice!(frame, len as usize);
    match parse_frame(frame) {
        Ok((_, (_, pdu))) => {
            *value = pdu.no_asdu;
            true
        }
        Err(_) => false,
    }
}

/// Parse the argument of sv.smpcnt, a multi-integer.
///
/// # Safety
///
/// `ustr` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn SCSvSmpCntParse(ustr: *const std::os::raw::c_char) -> *mut c_void {
    let Ok(s) = CStr::from_ptr(ustr).to_str() else {
        return std::ptr::null_mut();
    };
    match detect_parse_array_uint::<u16>(s) {
        Some(ctx) => Box::into_raw(Box::new(ctx)) as *mut c_void,
        None => std::ptr::null_mut(),
    }
}

/// Free the context of sv.smpcnt.
///
/// # Safety
///
/// `ctx` must come from [`SCSvSmpCntParse`].
#[no_mangle]
pub unsafe extern "C" fn SCSvSmpCntFree(ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectUintArrayData<u16>));
}

fn smpcnt_match(frame: &[u8], ctx: &DetectUintArrayData<u16>) -> c_int {
    let Ok((_, (_, pdu))) = parse_frame(frame) else {
        return 0;
    };
    // The sample counters of the ASDUs that are valid.
    let counters: Vec<u16> = SvAsduIter::new(pdu.seq_asdu)
        .map_while(Result::ok)
        .map(|asdu| asdu.smpcnt)
        .collect();
    detect_uint_match_at_index::<u16, u16>(&counters, ctx, |v| Some(*v), true)
}

/// Match sv.smpcnt on the ASDUs of a Sampled Values frame.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `ctx` must come
/// from [`SCSvSmpCntParse`].
#[no_mangle]
pub unsafe extern "C" fn SCSvSmpCntMatch(frame: *const u8, len: u32, ctx: *const c_void) -> c_int {
    if frame.is_null() {
        return 0;
    }
    let frame = build_slice!(frame, len as usize);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u16>);
    smpcnt_match(frame, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sv::parser::tests::{asdu_9_2le, frame};

    fn smpcnt(f: &[u8], arg: &str) -> c_int {
        let ctx = detect_parse_array_uint::<u16>(arg).unwrap();
        smpcnt_match(f, &ctx)
    }

    #[test]
    fn test_smpcnt() {
        let f = frame(
            0x4000,
            2,
            &[asdu_9_2le("MU01", 3998), asdu_9_2le("MU01", 4001)],
        );
        assert_eq!(smpcnt(&f, "3998"), 1);
        assert_eq!(smpcnt(&f, "4001"), 1);
        assert_eq!(smpcnt(&f, ">3999"), 1);
        assert_eq!(smpcnt(&f, ">3999,0"), 0);
        assert_eq!(smpcnt(&f, ">3999,1"), 1);
        assert_eq!(smpcnt(&f, "<4000,all"), 0);
        assert_eq!(smpcnt(&f, "3000-5000,all"), 1);
        assert_eq!(smpcnt(&f, "5"), 0);
        assert_eq!(smpcnt(&[], "5"), 0);
    }

    #[test]
    fn test_getters() {
        let f = frame(0x4000, 1, &[asdu_9_2le("MU01", 7)]);
        let mut buf: *const u8 = std::ptr::null();
        let mut n: u32 = 0;
        unsafe {
            assert!(SCSvGetSvId(f.as_ptr(), f.len() as u32, &mut buf, &mut n));
            assert_eq!(std::slice::from_raw_parts(buf, n as usize), b"MU01");
            assert!(!SCSvGetDatSet(f.as_ptr(), f.len() as u32, &mut buf, &mut n));
            let mut v32 = 0u32;
            assert!(SCSvGetConfRev(f.as_ptr(), f.len() as u32, &mut v32));
            assert_eq!(v32, 1);
            let mut v8 = 0u8;
            assert!(SCSvGetSmpSynch(f.as_ptr(), f.len() as u32, &mut v8));
            assert_eq!(v8, 2);
            let mut v16 = 0u16;
            assert!(SCSvGetNumAsdu(f.as_ptr(), f.len() as u32, &mut v16));
            assert_eq!(v16, 1);
            assert!(!SCSvGetSvId(std::ptr::null(), 0, &mut buf, &mut n));
        }
    }
}
