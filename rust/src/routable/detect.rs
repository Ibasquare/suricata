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

//! Rule keywords for R-GOOSE and R-SV.

use super::parser::Apdu;
use super::routable::{RoutableTransaction, ALPROTO_RGOOSE, ALPROTO_RSV};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_array_uint, detect_uint_match_at_index, DetectIntType, DetectUintArrayData,
    DetectUintData, SCDetectU32Free, SCDetectU32Match, SCDetectU32Parse,
};
use crate::detect::{
    helper_keyword_register_multi_buffer, SigTableElmtStickyBuffer, SIGMATCH_INFO_MULTI_UINT,
    SIGMATCH_INFO_UINT16, SIGMATCH_INFO_UINT32,
};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use suricata_sys::sys::{
    AppProto, DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectHelperBufferProgressRegister, SCDetectHelperKeywordRegister,
    SCDetectHelperMultiBufferMpmRegister, SCDetectSignatureSetAppProto, SCSigMatchAppendSMToList,
    SCSigTableAppLiteElmt, SigMatchCtx, Signature,
};

/// The keyword and list identifiers of one keyword.
struct Ids {
    kw: u16,
    buffer: c_int,
}

static mut RGOOSE_APPID: Ids = Ids { kw: 0, buffer: 0 };
static mut RGOOSE_STNUM: Ids = Ids { kw: 0, buffer: 0 };
static mut RGOOSE_SQNUM: Ids = Ids { kw: 0, buffer: 0 };
static mut RGOOSE_SPDU_NUMBER: Ids = Ids { kw: 0, buffer: 0 };
static mut RGOOSE_KEY_ID: Ids = Ids { kw: 0, buffer: 0 };
static mut RGOOSE_GOCBREF_BUFFER_ID: c_int = 0;
static mut RGOOSE_DATSET_BUFFER_ID: c_int = 0;
static mut RGOOSE_GOID_BUFFER_ID: c_int = 0;
static mut RSV_APPID: Ids = Ids { kw: 0, buffer: 0 };
static mut RSV_SMPCNT: Ids = Ids { kw: 0, buffer: 0 };
static mut RSV_SPDU_NUMBER: Ids = Ids { kw: 0, buffer: 0 };
static mut RSV_KEY_ID: Ids = Ids { kw: 0, buffer: 0 };
static mut RSV_SVID_BUFFER_ID: c_int = 0;

/// Add a parsed keyword argument to the signature of `alproto`. `free`
/// releases it if that fails.
unsafe fn append_ctx(
    de: *mut DetectEngineCtx, s: *mut Signature, alproto: AppProto, ctx: *mut c_void,
    ids: *const Ids, free: unsafe extern "C" fn(*mut DetectEngineCtx, *mut c_void),
) -> c_int {
    if SCDetectSignatureSetAppProto(s, alproto) != 0 || ctx.is_null() {
        if !ctx.is_null() {
            free(ptr::null_mut(), ctx);
        }
        return -1;
    }
    if SCSigMatchAppendSMToList(de, s, (*ids).kw, ctx as *mut SigMatchCtx, (*ids).buffer).is_null()
    {
        free(ptr::null_mut(), ctx);
        return -1;
    }
    0
}

unsafe fn parse_array<T: DetectIntType>(raw: *const c_char) -> *mut c_void {
    match CStr::from_ptr(raw)
        .to_str()
        .ok()
        .and_then(detect_parse_array_uint::<T>)
    {
        Some(ctx) => Box::into_raw(Box::new(ctx)) as *mut c_void,
        None => ptr::null_mut(),
    }
}

unsafe extern "C" fn u32_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    SCDetectU32Free(ctx);
}

unsafe extern "C" fn u16_array_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectUintArrayData<u16>));
}

unsafe extern "C" fn u32_array_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectUintArrayData<u32>));
}

fn session_key_id(tx: &RoutableTransaction) -> Option<u32> {
    tx.spdu.as_ref()?.session.as_ref().map(|s| s.key_id)
}

/// Match a list of values; the transaction holds a whole message, so
/// every value is known.
fn match_values<T: DetectIntType>(values: &[T], ctx: &DetectUintArrayData<T>) -> c_int {
    detect_uint_match_at_index::<_, T>(values, ctx, |v| Some(*v), true)
}

fn appids(tx: &RoutableTransaction) -> Vec<u16> {
    tx.apdus().iter().map(|a: &Apdu| a.appid).collect()
}

// Setup functions: one per keyword, as each knows its protocol and list.

macro_rules! setup_u32 {
    ($name:ident, $alproto:ident, $ids:ident) => {
        unsafe extern "C" fn $name(
            de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
        ) -> c_int {
            let ctx = SCDetectU32Parse(raw) as *mut c_void;
            append_ctx(de, s, $alproto, ctx, &raw const $ids, u32_free)
        }
    };
}

macro_rules! setup_array {
    ($name:ident, $t:ty, $alproto:ident, $ids:ident, $free:ident) => {
        unsafe extern "C" fn $name(
            de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
        ) -> c_int {
            let ctx = parse_array::<$t>(raw);
            append_ctx(de, s, $alproto, ctx, &raw const $ids, $free)
        }
    };
}

setup_array!(
    rgoose_appid_setup,
    u16,
    ALPROTO_RGOOSE,
    RGOOSE_APPID,
    u16_array_free
);
setup_array!(
    rgoose_stnum_setup,
    u32,
    ALPROTO_RGOOSE,
    RGOOSE_STNUM,
    u32_array_free
);
setup_array!(
    rgoose_sqnum_setup,
    u32,
    ALPROTO_RGOOSE,
    RGOOSE_SQNUM,
    u32_array_free
);
setup_u32!(rgoose_spdu_number_setup, ALPROTO_RGOOSE, RGOOSE_SPDU_NUMBER);
setup_u32!(rgoose_key_id_setup, ALPROTO_RGOOSE, RGOOSE_KEY_ID);
setup_array!(rsv_appid_setup, u16, ALPROTO_RSV, RSV_APPID, u16_array_free);
setup_array!(
    rsv_smpcnt_setup,
    u16,
    ALPROTO_RSV,
    RSV_SMPCNT,
    u16_array_free
);
setup_u32!(rsv_spdu_number_setup, ALPROTO_RSV, RSV_SPDU_NUMBER);
setup_u32!(rsv_key_id_setup, ALPROTO_RSV, RSV_KEY_ID);

// Match functions, shared by both protocols.

unsafe extern "C" fn appid_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u16>);
    match_values(&appids(tx), ctx)
}

unsafe extern "C" fn stnum_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    let values: Vec<u32> = tx.goose_apdus.iter().map(|g| g.stnum).collect();
    match_values(&values, ctx)
}

unsafe extern "C" fn sqnum_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    let values: Vec<u32> = tx.goose_apdus.iter().map(|g| g.sqnum).collect();
    match_values(&values, ctx)
}

unsafe extern "C" fn smpcnt_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u16>);
    let values: Vec<u16> = tx.sv_asdus.iter().map(|a| a.smpcnt).collect();
    match_values(&values, ctx)
}

unsafe extern "C" fn spdu_number_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    match &tx.spdu {
        Some(spdu) => SCDetectU32Match(spdu.spdu_number, ctx),
        None => 0,
    }
}

unsafe extern "C" fn key_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    match session_key_id(tx) {
        Some(key_id) => SCDetectU32Match(key_id, ctx),
        None => 0,
    }
}

// Multi-buffers.

unsafe fn set_buffer(
    tx: &RoutableTransaction, range: Option<std::ops::Range<usize>>, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    match range.and_then(|r| tx.data.get(r)) {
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

unsafe extern "C" fn gocbref_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let range = tx.goose_apdus.get(i as usize).map(|g| g.gocbref.clone());
    set_buffer(tx, range, buf, len)
}

unsafe extern "C" fn datset_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let range = tx.goose_apdus.get(i as usize).map(|g| g.datset.clone());
    set_buffer(tx, range, buf, len)
}

unsafe extern "C" fn goid_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, RoutableTransaction);
    // The GOOSE APDUs that have a goID.
    let range = tx
        .goose_apdus
        .iter()
        .filter_map(|g| g.goid.clone())
        .nth(i as usize);
    set_buffer(tx, range, buf, len)
}

unsafe extern "C" fn svid_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let range = tx.sv_asdus.get(i as usize).map(|a| a.svid.clone());
    set_buffer(tx, range, buf, len)
}

macro_rules! setup_buffer {
    ($name:ident, $alproto:ident, $buffer:ident) => {
        unsafe extern "C" fn $name(
            de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
        ) -> c_int {
            if SCDetectBufferSetActiveList(de, s, $buffer) < 0 {
                return -1;
            }
            if SCDetectSignatureSetAppProto(s, $alproto) != 0 {
                return -1;
            }
            0
        }
    };
}

setup_buffer!(gocbref_setup, ALPROTO_RGOOSE, RGOOSE_GOCBREF_BUFFER_ID);
setup_buffer!(datset_setup, ALPROTO_RGOOSE, RGOOSE_DATSET_BUFFER_ID);
setup_buffer!(goid_setup, ALPROTO_RGOOSE, RGOOSE_GOID_BUFFER_ID);
setup_buffer!(svid_setup, ALPROTO_RSV, RSV_SVID_BUFFER_ID);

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
type GetFn = unsafe extern "C" fn(
    *mut DetectEngineThreadCtx,
    *const c_void,
    u8,
    u32,
    *mut *const u8,
    *mut u32,
) -> bool;

/// Register an integer keyword of `alproto` and the list it matches on.
#[allow(clippy::too_many_arguments)]
unsafe fn register_uint(
    alproto: AppProto, name: &'static [u8], desc: &'static [u8], url: &'static [u8],
    setup: SetupFn, match_fn: MatchFn, free: FreeFn, flags: u32, ids: *mut Ids,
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
    (*ids).kw = SCDetectHelperKeywordRegister(&kw);
    (*ids).buffer = SCDetectHelperBufferProgressRegister(
        name.as_ptr() as *const c_char,
        alproto,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        1,
    );
}

/// Register a multi-buffer of `alproto`, and return its list. The
/// buffer keeps the name and description, so they are static.
unsafe fn register_buffer(
    alproto: AppProto, name: &'static [u8], desc: &'static [u8], url: &str, setup: SetupFn,
    get: GetFn,
) -> c_int {
    let text = |s: &[u8]| String::from(CStr::from_bytes_with_nul(s).unwrap().to_str().unwrap());
    let kw = SigTableElmtStickyBuffer {
        name: text(name),
        desc: text(desc),
        url: String::from(url),
        setup,
    };
    helper_keyword_register_multi_buffer(&kw);
    SCDetectHelperMultiBufferMpmRegister(
        name.as_ptr() as *const c_char,
        desc.as_ptr() as *const c_char,
        alproto,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(get),
    )
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectRoutableRegister() {
    let rgoose = ALPROTO_RGOOSE;
    let rsv = ALPROTO_RSV;
    register_uint(
        rgoose,
        b"rgoose.appid\0",
        b"match on the application identifiers of the payload elements of an R-GOOSE message\0",
        b"/rules/rgoose-rsv-keywords.html#rgoose-appid\0",
        rgoose_appid_setup,
        appid_match,
        u16_array_free,
        SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut RGOOSE_APPID,
    );
    register_uint(
        rgoose,
        b"rgoose.stnum\0",
        b"match on the stNum of the GOOSE APDUs of an R-GOOSE message\0",
        b"/rules/rgoose-rsv-keywords.html#rgoose-stnum\0",
        rgoose_stnum_setup,
        stnum_match,
        u32_array_free,
        SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut RGOOSE_STNUM,
    );
    register_uint(
        rgoose,
        b"rgoose.sqnum\0",
        b"match on the sqNum of the GOOSE APDUs of an R-GOOSE message\0",
        b"/rules/rgoose-rsv-keywords.html#rgoose-sqnum\0",
        rgoose_sqnum_setup,
        sqnum_match,
        u32_array_free,
        SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut RGOOSE_SQNUM,
    );
    register_uint(
        rgoose,
        b"rgoose.spdu_number\0",
        b"match on the SPDU number of an R-GOOSE message\0",
        b"/rules/rgoose-rsv-keywords.html#rgoose-spdu-number\0",
        rgoose_spdu_number_setup,
        spdu_number_match,
        u32_free,
        SIGMATCH_INFO_UINT32,
        &raw mut RGOOSE_SPDU_NUMBER,
    );
    register_uint(
        rgoose,
        b"rgoose.key_id\0",
        b"match on the key identifier of an R-GOOSE message\0",
        b"/rules/rgoose-rsv-keywords.html#rgoose-key-id\0",
        rgoose_key_id_setup,
        key_id_match,
        u32_free,
        SIGMATCH_INFO_UINT32,
        &raw mut RGOOSE_KEY_ID,
    );
    RGOOSE_GOCBREF_BUFFER_ID = register_buffer(
        rgoose,
        b"rgoose.gocbref\0",
        b"sticky buffer to match on the gocbRef of the GOOSE APDUs of an R-GOOSE message\0",
        "/rules/rgoose-rsv-keywords.html#rgoose-gocbref",
        gocbref_setup,
        gocbref_get,
    );
    RGOOSE_DATSET_BUFFER_ID = register_buffer(
        rgoose,
        b"rgoose.datset\0",
        b"sticky buffer to match on the datSet of the GOOSE APDUs of an R-GOOSE message\0",
        "/rules/rgoose-rsv-keywords.html#rgoose-datset",
        datset_setup,
        datset_get,
    );
    RGOOSE_GOID_BUFFER_ID = register_buffer(
        rgoose,
        b"rgoose.goid\0",
        b"sticky buffer to match on the goID of the GOOSE APDUs of an R-GOOSE message\0",
        "/rules/rgoose-rsv-keywords.html#rgoose-goid",
        goid_setup,
        goid_get,
    );
    register_uint(
        rsv,
        b"rsv.appid\0",
        b"match on the application identifiers of the payload elements of an R-SV message\0",
        b"/rules/rgoose-rsv-keywords.html#rsv-appid\0",
        rsv_appid_setup,
        appid_match,
        u16_array_free,
        SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut RSV_APPID,
    );
    register_uint(
        rsv,
        b"rsv.smpcnt\0",
        b"match on the sample counters of the ASDUs of an R-SV message\0",
        b"/rules/rgoose-rsv-keywords.html#rsv-smpcnt\0",
        rsv_smpcnt_setup,
        smpcnt_match,
        u16_array_free,
        SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut RSV_SMPCNT,
    );
    register_uint(
        rsv,
        b"rsv.spdu_number\0",
        b"match on the SPDU number of an R-SV message\0",
        b"/rules/rgoose-rsv-keywords.html#rsv-spdu-number\0",
        rsv_spdu_number_setup,
        spdu_number_match,
        u32_free,
        SIGMATCH_INFO_UINT32,
        &raw mut RSV_SPDU_NUMBER,
    );
    register_uint(
        rsv,
        b"rsv.key_id\0",
        b"match on the key identifier of an R-SV message\0",
        b"/rules/rgoose-rsv-keywords.html#rsv-key-id\0",
        rsv_key_id_setup,
        key_id_match,
        u32_free,
        SIGMATCH_INFO_UINT32,
        &raw mut RSV_KEY_ID,
    );
    RSV_SVID_BUFFER_ID = register_buffer(
        rsv,
        b"rsv.svid\0",
        b"sticky buffer to match on the svID of the ASDUs of an R-SV message\0",
        "/rules/rgoose-rsv-keywords.html#rsv-svid",
        svid_setup,
        svid_get,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_match_values() {
        let ctx = detect_parse_array_uint::<u32>(">1").unwrap();
        assert_eq!(match_values::<u32>(&[1, 2], &ctx), 1);
        assert_eq!(match_values::<u32>(&[1, 1], &ctx), 0);
        let ctx = detect_parse_array_uint::<u32>(">1,all").unwrap();
        assert_eq!(match_values::<u32>(&[1, 2], &ctx), 0);
        assert_eq!(match_values::<u32>(&[2, 3], &ctx), 1);
        let ctx = detect_parse_array_uint::<u16>("0x4001").unwrap();
        assert_eq!(match_values::<u16>(&[0x3001, 0x4001], &ctx), 1);
        assert_eq!(match_values::<u16>(&[], &ctx), 0);
    }
}
