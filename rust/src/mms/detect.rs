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

//! Rule keywords for MMS.

use super::mms::{MmsTransaction, ALPROTO_MMS};
use super::parser::{Application, ConfirmedService, MmsPdu, MmsPduType, UnconfirmedService};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_uint_enum, DetectUintData, SCDetectU32Free, SCDetectU32Match, SCDetectU32Parse,
    SCDetectU8Free, SCDetectU8Match,
};
use crate::detect::{
    helper_keyword_register_multi_buffer, EnumString, SigTableElmtStickyBuffer,
    SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_UINT32, SIGMATCH_INFO_UINT8,
};
use crate::jsonbuilder::JsonBuilder;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectHelperBufferProgressRegister, SCDetectHelperKeywordJsonInfoRegister,
    SCDetectHelperKeywordRegister, SCDetectHelperMultiBufferMpmRegister,
    SCDetectSignatureSetAppProto, SCJsonBuilder, SCSigMatchAppendSMToList, SCSigTableAppLiteElmt,
    SigMatchCtx, Signature,
};

static mut G_MMS_PDU_TYPE_KW_ID: u16 = 0;
static mut G_MMS_PDU_TYPE_BUFFER_ID: c_int = 0;
static mut G_MMS_CONFIRMED_SERVICE_KW_ID: u16 = 0;
static mut G_MMS_CONFIRMED_SERVICE_BUFFER_ID: c_int = 0;
static mut G_MMS_UNCONFIRMED_SERVICE_KW_ID: u16 = 0;
static mut G_MMS_UNCONFIRMED_SERVICE_BUFFER_ID: c_int = 0;
static mut G_MMS_INVOKE_ID_KW_ID: u16 = 0;
static mut G_MMS_INVOKE_ID_BUFFER_ID: c_int = 0;
static mut G_MMS_APPLICATION_KW_ID: u16 = 0;
static mut G_MMS_APPLICATION_BUFFER_ID: c_int = 0;
static mut G_MMS_DOMAIN_BUFFER_ID: c_int = 0;
static mut G_MMS_NAME_BUFFER_ID: c_int = 0;
static mut G_MMS_FILE_NAME_BUFFER_ID: c_int = 0;

fn tx_pdu(tx: &MmsTransaction) -> Option<&MmsPdu> {
    tx.pdu.as_ref()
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

unsafe extern "C" fn u32_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    SCDetectU32Free(ctx);
}

unsafe fn match_u8(
    tx: *mut c_void, ctx: *const SigMatchCtx, get: fn(&MmsTransaction) -> Option<u8>,
) -> c_int {
    let tx = cast_pointer!(tx, MmsTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    match get(tx) {
        Some(v) => SCDetectU8Match(v, ctx),
        None => 0,
    }
}

/// Setup of a keyword whose argument is a u8 or a name of `E`.
unsafe fn setup_enum<E: EnumString<u8>>(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char, kw_id: u16, buffer_id: c_int,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MMS) != 0 {
        return -1;
    }
    let ctx = parse_enum_u8::<E>(raw);
    append_ctx(de, s, ctx, kw_id, buffer_id, u8_free)
}

// mms.pdu_type

unsafe extern "C" fn pdu_type_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    setup_enum::<MmsPduType>(de, s, raw, G_MMS_PDU_TYPE_KW_ID, G_MMS_PDU_TYPE_BUFFER_ID)
}

unsafe extern "C" fn pdu_type_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx_pdu(tx)?.pdu_type as u8))
}

unsafe extern "C" fn pdu_type_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = MmsPduType::list_values(jsb);
}

// mms.confirmed_service

unsafe extern "C" fn confirmed_service_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    setup_enum::<ConfirmedService>(
        de,
        s,
        raw,
        G_MMS_CONFIRMED_SERVICE_KW_ID,
        G_MMS_CONFIRMED_SERVICE_BUFFER_ID,
    )
}

unsafe extern "C" fn confirmed_service_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx_pdu(tx)?.confirmed_service? as u8))
}

unsafe extern "C" fn confirmed_service_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = ConfirmedService::list_values(jsb);
}

// mms.unconfirmed_service

unsafe extern "C" fn unconfirmed_service_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    setup_enum::<UnconfirmedService>(
        de,
        s,
        raw,
        G_MMS_UNCONFIRMED_SERVICE_KW_ID,
        G_MMS_UNCONFIRMED_SERVICE_BUFFER_ID,
    )
}

unsafe extern "C" fn unconfirmed_service_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx_pdu(tx)?.unconfirmed_service? as u8))
}

unsafe extern "C" fn unconfirmed_service_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = UnconfirmedService::list_values(jsb);
}

// mms.application

unsafe extern "C" fn application_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    setup_enum::<Application>(
        de,
        s,
        raw,
        G_MMS_APPLICATION_KW_ID,
        G_MMS_APPLICATION_BUFFER_ID,
    )
}

unsafe extern "C" fn application_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    match_u8(tx, ctx, |tx| Some(tx.application? as u8))
}

unsafe extern "C" fn application_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = Application::list_values(jsb);
}

// mms.invoke_id

unsafe extern "C" fn invoke_id_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MMS) != 0 {
        return -1;
    }
    let ctx = SCDetectU32Parse(raw) as *mut c_void;
    append_ctx(
        de,
        s,
        ctx,
        G_MMS_INVOKE_ID_KW_ID,
        G_MMS_INVOKE_ID_BUFFER_ID,
        u32_free,
    )
}

unsafe extern "C" fn invoke_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, MmsTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    match tx_pdu(tx).and_then(|p| p.invoke_id) {
        Some(id) => SCDetectU32Match(id, ctx),
        None => 0,
    }
}

// Multi-buffers: mms.domain, mms.name and mms.file_name.

/// Set the buffer to the i-th value, if there is one.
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

unsafe extern "C" fn domain_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, MmsTransaction);
    let v = tx_pdu(tx).and_then(|p| p.domain_at(i as usize));
    set_buffer(v, buf, len)
}

unsafe extern "C" fn name_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, MmsTransaction);
    let v = tx_pdu(tx).and_then(|p| p.name_at(i as usize).map(|n| n.item()));
    set_buffer(v, buf, len)
}

unsafe extern "C" fn file_name_get(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buf: *mut *const u8,
    len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, MmsTransaction);
    let v = tx_pdu(tx).and_then(|p| p.file_names.get(i as usize).map(|f| f.as_slice()));
    set_buffer(v, buf, len)
}

unsafe extern "C" fn domain_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    if SCDetectBufferSetActiveList(de, s, G_MMS_DOMAIN_BUFFER_ID) < 0 {
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_MMS) != 0 {
        return -1;
    }
    0
}

unsafe extern "C" fn name_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    if SCDetectBufferSetActiveList(de, s, G_MMS_NAME_BUFFER_ID) < 0 {
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_MMS) != 0 {
        return -1;
    }
    0
}

unsafe extern "C" fn file_name_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    if SCDetectBufferSetActiveList(de, s, G_MMS_FILE_NAME_BUFFER_ID) < 0 {
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_MMS) != 0 {
        return -1;
    }
    0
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
        ALPROTO_MMS,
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
type MultiGetFn = unsafe extern "C" fn(
    *mut DetectEngineThreadCtx,
    *const c_void,
    u8,
    u32,
    *mut *const u8,
    *mut u32,
) -> bool;

/// Register a multi-buffer keyword. Returns the id of its buffer.
unsafe fn register_multi_buffer(
    name: &str, desc: &str, url: &str, setup: SetupFn, buffer: &'static [u8],
    buffer_desc: &'static [u8], get: MultiGetFn,
) -> c_int {
    let kw = SigTableElmtStickyBuffer {
        name: String::from(name),
        desc: String::from(desc),
        url: String::from(url),
        setup,
    };
    helper_keyword_register_multi_buffer(&kw);
    SCDetectHelperMultiBufferMpmRegister(
        buffer.as_ptr() as *const c_char,
        buffer_desc.as_ptr() as *const c_char,
        ALPROTO_MMS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(get),
    )
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectMmsRegister() {
    register(
        b"mms.pdu_type\0",
        b"match on the type of a MMS PDU\0",
        b"/rules/mms-keywords.html#mms-pdu-type\0",
        pdu_type_setup,
        pdu_type_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_MMS_PDU_TYPE_KW_ID,
        &raw mut G_MMS_PDU_TYPE_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_MMS_PDU_TYPE_KW_ID, Some(pdu_type_list_values));
    register(
        b"mms.confirmed_service\0",
        b"match on the service of a MMS confirmed request, response or error\0",
        b"/rules/mms-keywords.html#mms-confirmed-service\0",
        confirmed_service_setup,
        confirmed_service_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_MMS_CONFIRMED_SERVICE_KW_ID,
        &raw mut G_MMS_CONFIRMED_SERVICE_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(
        G_MMS_CONFIRMED_SERVICE_KW_ID,
        Some(confirmed_service_list_values),
    );
    register(
        b"mms.unconfirmed_service\0",
        b"match on the service of a MMS unconfirmed PDU\0",
        b"/rules/mms-keywords.html#mms-unconfirmed-service\0",
        unconfirmed_service_setup,
        unconfirmed_service_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_MMS_UNCONFIRMED_SERVICE_KW_ID,
        &raw mut G_MMS_UNCONFIRMED_SERVICE_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(
        G_MMS_UNCONFIRMED_SERVICE_KW_ID,
        Some(unconfirmed_service_list_values),
    );
    register(
        b"mms.invoke_id\0",
        b"match on the invoke ID of a MMS PDU\0",
        b"/rules/mms-keywords.html#mms-invoke-id\0",
        invoke_id_setup,
        invoke_id_match,
        u32_free,
        SIGMATCH_INFO_UINT32,
        &raw mut G_MMS_INVOKE_ID_KW_ID,
        &raw mut G_MMS_INVOKE_ID_BUFFER_ID,
    );
    register(
        b"mms.application\0",
        b"match on the application of a MMS association, iec61850 or tase2\0",
        b"/rules/mms-keywords.html#mms-application\0",
        application_setup,
        application_match,
        u8_free,
        SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
        &raw mut G_MMS_APPLICATION_KW_ID,
        &raw mut G_MMS_APPLICATION_BUFFER_ID,
    );
    SCDetectHelperKeywordJsonInfoRegister(G_MMS_APPLICATION_KW_ID, Some(application_list_values));
    G_MMS_DOMAIN_BUFFER_ID = register_multi_buffer(
        "mms.domain",
        "sticky buffer to match on the domains that a MMS PDU names",
        "/rules/mms-keywords.html#mms-domain",
        domain_setup,
        b"mms.domain\0",
        b"MMS domain\0",
        domain_get,
    );
    G_MMS_NAME_BUFFER_ID = register_multi_buffer(
        "mms.name",
        "sticky buffer to match on the names of the variables and variable lists of a MMS PDU",
        "/rules/mms-keywords.html#mms-name",
        name_setup,
        b"mms.name\0",
        b"MMS variable name\0",
        name_get,
    );
    G_MMS_FILE_NAME_BUFFER_ID = register_multi_buffer(
        "mms.file_name",
        "sticky buffer to match on the file names of a MMS file service",
        "/rules/mms-keywords.html#mms-file-name",
        file_name_setup,
        b"mms.file_name\0",
        b"MMS file name\0",
        file_name_get,
    );
}
