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

//! Accessors of GOOSE fields for the detection keywords.

use super::parser::{parse_frame, GoosePdu};

unsafe fn with_pdu<T>(
    frame: *const u8, len: u32, f: impl FnOnce(&GoosePdu) -> Option<T>,
) -> Option<T> {
    if frame.is_null() {
        return None;
    }
    let frame = build_slice!(frame, len as usize);
    let (_, (_, pdu)) = parse_frame(frame).ok()?;
    f(&pdu)
}

unsafe fn get_buffer(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
    f: impl for<'p> FnOnce(&GoosePdu<'p>) -> Option<&'p [u8]>,
) -> bool {
    let found = with_pdu(frame, len, |pdu| {
        f(pdu).map(|v| (v.as_ptr(), v.len() as u32))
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

/// Get the gocbRef of a GOOSE frame, from the start of its header.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `buf` and `buf_len`
/// must be valid.
#[no_mangle]
pub unsafe extern "C" fn SCGooseGetGocbRef(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
) -> bool {
    get_buffer(frame, len, buf, buf_len, |pdu| Some(pdu.gocbref))
}

/// Get the datSet of a GOOSE frame, from the start of its header.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `buf` and `buf_len`
/// must be valid.
#[no_mangle]
pub unsafe extern "C" fn SCGooseGetDatSet(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
) -> bool {
    get_buffer(frame, len, buf, buf_len, |pdu| Some(pdu.datset))
}

/// Get the goID of a GOOSE frame, from the start of its header, if it
/// has one.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `buf` and `buf_len`
/// must be valid.
#[no_mangle]
pub unsafe extern "C" fn SCGooseGetGoId(
    frame: *const u8, len: u32, buf: *mut *const u8, buf_len: *mut u32,
) -> bool {
    get_buffer(frame, len, buf, buf_len, |pdu| pdu.goid)
}

/// Get the stNum of a GOOSE frame, from the start of its header.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `value` must be
/// valid.
#[no_mangle]
pub unsafe extern "C" fn SCGooseGetStNum(frame: *const u8, len: u32, value: *mut u32) -> bool {
    match with_pdu(frame, len, |pdu| Some(pdu.stnum)) {
        Some(v) => {
            *value = v;
            true
        }
        None => false,
    }
}

/// Get the sqNum of a GOOSE frame, from the start of its header.
///
/// # Safety
///
/// `frame` must point to `len` readable bytes, and `value` must be
/// valid.
#[no_mangle]
pub unsafe extern "C" fn SCGooseGetSqNum(frame: *const u8, len: u32, value: *mut u32) -> bool {
    match with_pdu(frame, len, |pdu| Some(pdu.sqnum)) {
        Some(v) => {
            *value = v;
            true
        }
        None => false,
    }
}
