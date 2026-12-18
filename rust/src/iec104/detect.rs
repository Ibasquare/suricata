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

//! Rule keywords for IEC 60870-5-104.

use super::iec104::{Iec104Transaction, ALPROTO_IEC104};
use super::parser::{Apci, ApciType, Asdu, Cot, TypeId, UFunction};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_uint_enum, detect_uint_match_at_index, DetectUintArrayData, DetectUintData,
    SCDetectU16Free, SCDetectU16Match, SCDetectU16Parse, SCDetectU32ArrayFree,
    SCDetectU32ArrayParse, SCDetectU8Free, SCDetectU8Match, SCDetectU8Parse,
};
use crate::detect::{
    EnumString, SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_MULTI_UINT, SIGMATCH_INFO_UINT16,
    SIGMATCH_INFO_UINT32, SIGMATCH_INFO_UINT8,
};
use crate::jsonbuilder::JsonBuilder;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectHelperBufferProgressRegister,
    SCDetectHelperKeywordJsonInfoRegister, SCDetectHelperKeywordRegister,
    SCDetectSignatureSetAppProto, SCJsonBuilder, SCSigMatchAppendSMToList, SCSigTableAppLiteElmt,
    SigMatchCtx, Signature,
};

static mut G_IEC104_APCI_TYPE_KW_ID: u16 = 0;
static mut G_IEC104_APCI_TYPE_BUFFER_ID: c_int = 0;
static mut G_IEC104_U_FUNCTION_KW_ID: u16 = 0;
static mut G_IEC104_U_FUNCTION_BUFFER_ID: c_int = 0;
static mut G_IEC104_TYPE_ID_KW_ID: u16 = 0;
static mut G_IEC104_TYPE_ID_BUFFER_ID: c_int = 0;
static mut G_IEC104_COT_KW_ID: u16 = 0;
static mut G_IEC104_COT_BUFFER_ID: c_int = 0;
static mut G_IEC104_ORIGINATOR_KW_ID: u16 = 0;
static mut G_IEC104_ORIGINATOR_BUFFER_ID: c_int = 0;
static mut G_IEC104_COMMON_ADDRESS_KW_ID: u16 = 0;
static mut G_IEC104_COMMON_ADDRESS_BUFFER_ID: c_int = 0;
static mut G_IEC104_IOA_KW_ID: u16 = 0;
static mut G_IEC104_IOA_BUFFER_ID: c_int = 0;

fn tx_asdu(tx: &Iec104Transaction) -> Option<&Asdu> {
    tx.apdu.as_ref()?.asdu.as_ref()
}

/// Parse a u8 keyword argument that may name a value of `E`.
unsafe fn parse_enum_u8<E: EnumString<u8>>(raw: *const c_char) -> *mut c_void {
    let raw: &CStr = CStr::from_ptr(raw);
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u8, E>(s) {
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

unsafe extern "C" fn u32_array_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    SCDetectU32ArrayFree(ctx);
}

unsafe fn match_u8(
    tx: *mut c_void, ctx: *const SigMatchCtx, get: fn(&Iec104Transaction) -> Option<u8>,
) -> c_int {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    match get(tx) {
        Some(v) => SCDetectU8Match(v, ctx),
        None => 0,
    }
}

// iec104.apci_type

unsafe extern "C" fn apci_type_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = parse_enum_u8::<ApciType>(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_APCI_TYPE_KW_ID,
        G_IEC104_APCI_TYPE_BUFFER_ID,
        u8_free,
    )
}

unsafe extern "C" fn apci_type_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx.apdu.as_ref()?.apci.apci_type() as u8))
}

unsafe extern "C" fn apci_type_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = ApciType::list_values(jsb);
}

// iec104.u_function

unsafe extern "C" fn u_function_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = parse_enum_u8::<UFunction>(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_U_FUNCTION_KW_ID,
        G_IEC104_U_FUNCTION_BUFFER_ID,
        u8_free,
    )
}

unsafe extern "C" fn u_function_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| match tx.apdu.as_ref()?.apci {
        Apci::U { function } => Some(function),
        _ => None,
    })
}

unsafe extern "C" fn u_function_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = UFunction::list_values(jsb);
}

// iec104.type_id

unsafe extern "C" fn type_id_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = parse_enum_u8::<TypeId>(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_TYPE_ID_KW_ID,
        G_IEC104_TYPE_ID_BUFFER_ID,
        u8_free,
    )
}

unsafe extern "C" fn type_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx_asdu(tx)?.type_id))
}

unsafe extern "C" fn type_id_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = TypeId::list_values(jsb);
}

// iec104.cot

unsafe extern "C" fn cot_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = parse_enum_u8::<Cot>(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_COT_KW_ID,
        G_IEC104_COT_BUFFER_ID,
        u8_free,
    )
}

unsafe extern "C" fn cot_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx_asdu(tx)?.cot))
}

unsafe extern "C" fn cot_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = Cot::list_values(jsb);
}

// iec104.originator

unsafe extern "C" fn originator_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = SCDetectU8Parse(raw) as *mut c_void;
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_ORIGINATOR_KW_ID,
        G_IEC104_ORIGINATOR_BUFFER_ID,
        u8_free,
    )
}

unsafe extern "C" fn originator_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx_asdu(tx)?.originator))
}

// iec104.common_address

unsafe extern "C" fn common_address_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_COMMON_ADDRESS_KW_ID,
        G_IEC104_COMMON_ADDRESS_BUFFER_ID,
        u16_free,
    )
}

unsafe extern "C" fn common_address_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    match tx_asdu(tx) {
        Some(asdu) => SCDetectU16Match(asdu.common_address, ctx),
        None => 0,
    }
}

// iec104.ioa

unsafe extern "C" fn ioa_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = SCDetectU32ArrayParse(raw);
    append_ctx(
        de,
        s,
        ctx,
        G_IEC104_IOA_KW_ID,
        G_IEC104_IOA_BUFFER_ID,
        u32_array_free,
    )
}

unsafe extern "C" fn ioa_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    match tx_asdu(tx) {
        // The transaction holds one whole APDU, so every object is known.
        Some(asdu) => {
            detect_uint_match_at_index::<_, u32>(&asdu.objects, ctx, |o| Some(o.ioa), true)
        }
        None => 0,
    }
}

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
        ALPROTO_IEC104,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        1,
    );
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

#[no_mangle]
pub unsafe extern "C" fn SCDetectIec104Register() {
    register(
        b"iec104.apci_type\0",
        b"match on the IEC 60870-5-104 APDU format (i, s or u)\0",
        b"/rules/iec104-keywords.html#iec104-apci-type\0",
        apci_type_setup,
        apci_type_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_IEC104_APCI_TYPE_KW_ID,
        &raw mut G_IEC104_APCI_TYPE_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_IEC104_APCI_TYPE_KW_ID, Some(apci_type_list_values));
    register(
        b"iec104.u_function\0",
        b"match on the function of an IEC 60870-5-104 U-format APDU\0",
        b"/rules/iec104-keywords.html#iec104-u-function\0",
        u_function_setup,
        u_function_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_IEC104_U_FUNCTION_KW_ID,
        &raw mut G_IEC104_U_FUNCTION_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_IEC104_U_FUNCTION_KW_ID, Some(u_function_list_values));
    register(
        b"iec104.type_id\0",
        b"match on the IEC 60870-5-104 ASDU type identification\0",
        b"/rules/iec104-keywords.html#iec104-type-id\0",
        type_id_setup,
        type_id_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_IEC104_TYPE_ID_KW_ID,
        &raw mut G_IEC104_TYPE_ID_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_IEC104_TYPE_ID_KW_ID, Some(type_id_list_values));
    register(
        b"iec104.cot\0",
        b"match on the IEC 60870-5-104 cause of transmission\0",
        b"/rules/iec104-keywords.html#iec104-cot\0",
        cot_setup,
        cot_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_IEC104_COT_KW_ID,
        &raw mut G_IEC104_COT_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_IEC104_COT_KW_ID, Some(cot_list_values));
    register(
        b"iec104.originator\0",
        b"match on the IEC 60870-5-104 originator address\0",
        b"/rules/iec104-keywords.html#iec104-originator\0",
        originator_setup,
        originator_match,
        u8_free,
        SIGMATCH_INFO_UINT8,
        &raw mut G_IEC104_ORIGINATOR_KW_ID,
        &raw mut G_IEC104_ORIGINATOR_BUFFER_ID,
    );
    register(
        b"iec104.common_address\0",
        b"match on the IEC 60870-5-104 common address of ASDU\0",
        b"/rules/iec104-keywords.html#iec104-common-address\0",
        common_address_setup,
        common_address_match,
        u16_free,
        SIGMATCH_INFO_UINT16,
        &raw mut G_IEC104_COMMON_ADDRESS_KW_ID,
        &raw mut G_IEC104_COMMON_ADDRESS_BUFFER_ID,
    );
    register(
        b"iec104.ioa\0",
        b"match on the IEC 60870-5-104 information object addresses\0",
        b"/rules/iec104-keywords.html#iec104-ioa\0",
        ioa_setup,
        ioa_match,
        u32_array_free,
        SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_MULTI_UINT,
        &raw mut G_IEC104_IOA_KW_ID,
        &raw mut G_IEC104_IOA_BUFFER_ID,
    );
}
