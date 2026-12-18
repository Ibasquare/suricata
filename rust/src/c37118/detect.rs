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

//! Rule keywords for IEEE C37.118.2.

use super::c37118::{C37118Transaction, ALPROTO_C37118};
use super::parser::{Body, Command, Frame, FrameType};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_array_uint, detect_parse_uint_enum, detect_uint_match_at_index,
    DetectUintArrayData, DetectUintData, SCDetectU16Free, SCDetectU16Match, SCDetectU16Parse,
    SCDetectU8Free, SCDetectU8Match,
};
use crate::detect::{
    helper_keyword_register_multi_buffer, helper_keyword_register_sticky_buffer, EnumString,
    SigTableElmtStickyBuffer, SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_MULTI_UINT,
    SIGMATCH_INFO_UINT16, SIGMATCH_INFO_UINT8,
};
use crate::jsonbuilder::JsonBuilder;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectHelperBufferMpmRegister, SCDetectHelperBufferProgressRegister,
    SCDetectHelperKeywordJsonInfoRegister, SCDetectHelperKeywordRegister,
    SCDetectHelperMultiBufferMpmRegister, SCDetectSignatureSetAppProto, SCJsonBuilder,
    SCSigMatchAppendSMToList, SCSigTableAppLiteElmt, SigMatchCtx, Signature,
};

static mut G_C37118_FRAME_TYPE_KW_ID: u16 = 0;
static mut G_C37118_FRAME_TYPE_BUFFER_ID: c_int = 0;
static mut G_C37118_COMMAND_KW_ID: u16 = 0;
static mut G_C37118_COMMAND_BUFFER_ID: c_int = 0;
static mut G_C37118_IDCODE_KW_ID: u16 = 0;
static mut G_C37118_IDCODE_BUFFER_ID: c_int = 0;
static mut G_C37118_STAT_KW_ID: u16 = 0;
static mut G_C37118_STAT_BUFFER_ID: c_int = 0;
static mut G_C37118_STATION_NAME_BUFFER_ID: c_int = 0;
static mut G_C37118_HEADER_BUFFER_ID: c_int = 0;

fn tx_frame(tx: &C37118Transaction) -> Option<&Frame> {
    tx.frame.as_ref()
}

/// Parse a keyword argument that may name a value of `E`.
unsafe fn parse_enum<T, E>(raw: *const c_char) -> *mut c_void
where
    T: crate::detect::uint::DetectIntType,
    E: EnumString<T>,
{
    let raw: &CStr = CStr::from_ptr(raw);
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<T, E>(s) {
            return Box::into_raw(Box::new(ctx)) as *mut c_void;
        }
    }
    std::ptr::null_mut()
}

/// Add a parsed keyword argument to the signature. `free` releases it if
/// that fails.
unsafe fn append_ctx(
    de: *mut DetectEngineCtx, s: *mut Signature, ctx: *mut c_void, kw_id: u16, buffer_id: c_int,
    free: unsafe extern "C" fn(*mut DetectEngineCtx, *mut c_void),
) -> c_int {
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(de, s, kw_id, ctx as *mut SigMatchCtx, buffer_id).is_null() {
        free(std::ptr::null_mut(), ctx);
        return -1;
    }
    0
}

unsafe extern "C" fn u8_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn u16_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn u16_array_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectUintArrayData<u16>));
}

// c37118.frame_type

unsafe extern "C" fn frame_type_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_C37118) != 0 {
        return -1;
    }
    let ctx = parse_enum::<u8, FrameType>(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_C37118_FRAME_TYPE_KW_ID,
        G_C37118_FRAME_TYPE_BUFFER_ID,
        u8_free,
    )
}

unsafe extern "C" fn frame_type_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, C37118Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    match tx_frame(tx) {
        Some(frame) => SCDetectU8Match(frame.header.frame_type, ctx),
        None => 0,
    }
}

unsafe extern "C" fn frame_type_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = FrameType::list_values(jsb);
}

// c37118.command

unsafe extern "C" fn command_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_C37118) != 0 {
        return -1;
    }
    let ctx = parse_enum::<u16, Command>(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_C37118_COMMAND_KW_ID,
        G_C37118_COMMAND_BUFFER_ID,
        u16_free,
    )
}

unsafe extern "C" fn command_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, C37118Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    match tx_frame(tx).map(|f| &f.body) {
        Some(Body::Command { code, .. }) => SCDetectU16Match(*code, ctx),
        _ => 0,
    }
}

unsafe extern "C" fn command_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = Command::list_values(jsb);
}

// c37118.idcode

unsafe extern "C" fn idcode_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_C37118) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    append_ctx(
        de,
        s,
        ctx,
        G_C37118_IDCODE_KW_ID,
        G_C37118_IDCODE_BUFFER_ID,
        u16_free,
    )
}

unsafe extern "C" fn idcode_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, C37118Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    match tx_frame(tx) {
        Some(frame) => SCDetectU16Match(frame.header.idcode, ctx),
        None => 0,
    }
}

// c37118.stat

unsafe extern "C" fn stat_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_C37118) != 0 {
        return -1;
    }
    let ctx = match CStr::from_ptr(raw)
        .to_str()
        .ok()
        .and_then(detect_parse_array_uint::<u16>)
    {
        Some(ctx) => Box::into_raw(Box::new(ctx)) as *mut c_void,
        None => std::ptr::null_mut(),
    };
    append_ctx(
        de,
        s,
        ctx,
        G_C37118_STAT_KW_ID,
        G_C37118_STAT_BUFFER_ID,
        u16_array_free,
    )
}

unsafe extern "C" fn stat_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, C37118Transaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u16>);
    match tx_frame(tx).map(|f| &f.body) {
        // The transaction holds one whole frame, so every STAT word that
        // can be read is known.
        Some(Body::Data(data)) => {
            detect_uint_match_at_index::<_, u16>(&data.stats(), ctx, |v| Some(*v), true)
        }
        _ => 0,
    }
}

// c37118.station_name and c37118.header

unsafe fn set_buffer(v: Option<&[u8]>, buf: *mut *const u8, len: *mut u32) -> bool {
    match v {
        Some(v) => {
            *buf = v.as_ptr();
            *len = v.len() as u32;
            true
        }
        None => {
            *buf = ptr::null();
            *len = 0;
            false
        }
    }
}

unsafe extern "C" fn station_name_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, C37118Transaction);
    let v = match tx_frame(tx).map(|f| &f.body) {
        Some(Body::Config(config)) => config.pmus.get(i as usize).map(|p| p.station.as_slice()),
        _ => None,
    };
    set_buffer(v, buf, len)
}

unsafe extern "C" fn header_get(
    tx: *const c_void, _flags: u8, buf: *mut *const u8, len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, C37118Transaction);
    let v = match tx_frame(tx).map(|f| &f.body) {
        Some(Body::Header(text)) => Some(text.as_slice()),
        _ => None,
    };
    set_buffer(v, buf, len)
}

unsafe extern "C" fn station_name_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    if SCDetectBufferSetActiveList(de, s, G_C37118_STATION_NAME_BUFFER_ID) < 0 {
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_C37118) != 0 {
        return -1;
    }
    0
}

unsafe extern "C" fn header_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    if SCDetectBufferSetActiveList(de, s, G_C37118_HEADER_BUFFER_ID) < 0 {
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_C37118) != 0 {
        return -1;
    }
    0
}

type SetupFn = unsafe extern "C" fn(*mut DetectEngineCtx, *mut Signature, *const c_char) -> c_int;
type MatchFn = unsafe extern "C" fn(
    *mut DetectEngineThreadCtx,
    *mut Flow,
    u8,
    *mut c_void,
    *mut c_void,
    *const Signature,
    *const SigMatchCtx,
) -> c_int;
type FreeFn = unsafe extern "C" fn(*mut DetectEngineCtx, *mut c_void);

/// Register a keyword and the list it matches on.
unsafe fn register(
    name: &'static [u8], desc: &'static [u8], url: &'static [u8], setup: SetupFn,
    match_fn: MatchFn, free: FreeFn, flags: u32, kw_id: *mut u16, buffer_id: *mut c_int,
) {
    let kw = SCSigTableAppLiteElmt {
        name: name.as_ptr() as *const c_char,
        desc: desc.as_ptr() as *const c_char,
        url: url.as_ptr() as *const c_char,
        AppLayerTxMatch: Some(match_fn),
        Setup: Some(setup),
        Free: Some(free),
        flags,
    };
    *kw_id = SCDetectHelperKeywordRegister(&kw);
    *buffer_id = SCDetectHelperBufferProgressRegister(
        name.as_ptr() as *const c_char,
        ALPROTO_C37118,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        1,
    );
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectC37118Register() {
    register(
        b"c37118.frame_type\0",
        b"match on the type of a C37.118 frame\0",
        b"/rules/c37118-keywords.html#c37118-frame-type\0",
        frame_type_setup,
        frame_type_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_C37118_FRAME_TYPE_KW_ID,
        &raw mut G_C37118_FRAME_TYPE_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_C37118_FRAME_TYPE_KW_ID, Some(frame_type_list_values));
    register(
        b"c37118.command\0",
        b"match on the command of a C37.118 command frame\0",
        b"/rules/c37118-keywords.html#c37118-command\0",
        command_setup,
        command_match,
        u16_free,
        SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_C37118_COMMAND_KW_ID,
        &raw mut G_C37118_COMMAND_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_C37118_COMMAND_KW_ID, Some(command_list_values));
    register(
        b"c37118.idcode\0",
        b"match on the IDCODE of a C37.118 frame\0",
        b"/rules/c37118-keywords.html#c37118-idcode\0",
        idcode_setup,
        idcode_match,
        u16_free,
        SIGMATCH_INFO_UINT16,
        &raw mut G_C37118_IDCODE_KW_ID,
        &raw mut G_C37118_IDCODE_BUFFER_ID,
    );
    register(
        b"c37118.stat\0",
        b"match on the STAT words of a C37.118 data frame\0",
        b"/rules/c37118-keywords.html#c37118-stat\0",
        stat_setup,
        stat_match,
        u16_array_free,
        SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut G_C37118_STAT_KW_ID,
        &raw mut G_C37118_STAT_BUFFER_ID,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("c37118.station_name"),
        desc: String::from(
            "sticky buffer to match on the station names of a C37.118 configuration frame",
        ),
        url: String::from("/rules/c37118-keywords.html#c37118-station-name"),
        setup: station_name_setup,
    };
    helper_keyword_register_multi_buffer(&kw);
    G_C37118_STATION_NAME_BUFFER_ID = SCDetectHelperMultiBufferMpmRegister(
        b"c37118.station_name\0".as_ptr() as *const c_char,
        b"C37.118 station name\0".as_ptr() as *const c_char,
        ALPROTO_C37118,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(station_name_get),
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("c37118.header"),
        desc: String::from("sticky buffer to match on the text of a C37.118 header frame"),
        url: String::from("/rules/c37118-keywords.html#c37118-header"),
        setup: header_setup,
    };
    let _ = helper_keyword_register_sticky_buffer(&kw);
    G_C37118_HEADER_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"c37118.header\0".as_ptr() as *const c_char,
        b"C37.118 header frame\0".as_ptr() as *const c_char,
        ALPROTO_C37118,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(header_get),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::uint::detect_match_uint;

    #[test]
    fn test_parse_frame_type() {
        let ctx = detect_parse_uint_enum::<u8, FrameType>("cfg2").unwrap();
        assert!(detect_match_uint(&ctx, FrameType::Cfg2 as u8));
        assert!(!detect_match_uint(&ctx, FrameType::Cfg1 as u8));
        let ctx = detect_parse_uint_enum::<u8, FrameType>("data").unwrap();
        assert!(detect_match_uint(&ctx, 0));
        assert!(detect_parse_uint_enum::<u8, FrameType>("cfg4").is_none());
    }

    #[test]
    fn test_parse_command() {
        let ctx = detect_parse_uint_enum::<u16, Command>("transmission_on").unwrap();
        assert!(detect_match_uint(&ctx, 2));
        let ctx = detect_parse_uint_enum::<u16, Command>("send_cfg3").unwrap();
        assert!(detect_match_uint(&ctx, 6));
        let ctx = detect_parse_uint_enum::<u16, Command>(">255").unwrap();
        assert!(detect_match_uint(&ctx, 0x0100));
    }

    #[test]
    fn test_match_stat() {
        // PMU sync lost, in any block.
        let ctx = detect_parse_array_uint::<u16>("&0x2000=0x2000").unwrap();
        assert_eq!(
            detect_uint_match_at_index::<_, u16>(&[0x0000, 0x2040], &ctx, |v| Some(*v), true),
            1
        );
        assert_eq!(
            detect_uint_match_at_index::<_, u16>(&[0x0000, 0x0040], &ctx, |v| Some(*v), true),
            0
        );
    }
}
