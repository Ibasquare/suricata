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

//! EVE logging of MMS transactions.

use super::ber;
use super::cotp::CotpControl;
use super::mms::MmsTransaction;
use super::osi::{Acse, AcseKind};
use super::parser::{DataAccessError, ErrorClass, MmsPdu, ObjectClass, ObjectName, ObjectScope};
use crate::detect::EnumString;
use crate::goose::log::log_data_value;
use crate::goose::parser::{parse_data, GooseData};
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std;

fn log_cotp(js: &mut JsonBuilder, c: &CotpControl) -> Result<(), JsonError> {
    js.open_object("cotp")?;
    js.set_string("type", c.to_str())?;
    match c {
        CotpControl::ConnectionRequest(c) | CotpControl::ConnectionConfirm(c) => {
            js.set_uint("dst_ref", c.dst_ref)?;
            js.set_uint("src_ref", c.src_ref)?;
            js.set_uint("class", c.class)?;
            if let Some(t) = &c.calling_tsap {
                js.set_hex("calling_tsap", t)?;
            }
            if let Some(t) = &c.called_tsap {
                js.set_hex("called_tsap", t)?;
            }
            if let Some(size) = c.tpdu_size {
                if size < 32 {
                    js.set_uint("tpdu_size", 1u64 << size)?;
                }
            }
        }
        CotpControl::DisconnectRequest {
            dst_ref,
            src_ref,
            reason,
        } => {
            js.set_uint("dst_ref", *dst_ref)?;
            js.set_uint("src_ref", *src_ref)?;
            js.set_uint("reason", *reason)?;
        }
        CotpControl::DisconnectConfirm { dst_ref, src_ref } => {
            js.set_uint("dst_ref", *dst_ref)?;
            js.set_uint("src_ref", *src_ref)?;
        }
        CotpControl::Error { dst_ref, cause } => {
            js.set_uint("dst_ref", *dst_ref)?;
            js.set_uint("cause", *cause)?;
        }
    }
    js.close()?;
    Ok(())
}

fn acse_result(r: i64) -> Option<&'static str> {
    match r {
        0 => Some("accepted"),
        1 => Some("rejected_permanent"),
        2 => Some("rejected_transient"),
        _ => None,
    }
}

fn log_acse(js: &mut JsonBuilder, a: &Acse) -> Result<(), JsonError> {
    js.open_object("acse")?;
    js.set_string("type", a.kind.to_str())?;
    if let Some(v) = &a.application_context {
        js.set_string("application_context", v)?;
    }
    let titles = [
        ("called_ap_title", &a.called_ap_title),
        ("calling_ap_title", &a.calling_ap_title),
        ("responding_ap_title", &a.responding_ap_title),
    ];
    for (key, v) in titles {
        if let Some(v) = v {
            js.set_string(key, v)?;
        }
    }
    let qualifiers = [
        ("called_ae_qualifier", a.called_ae_qualifier),
        ("calling_ae_qualifier", a.calling_ae_qualifier),
        ("responding_ae_qualifier", a.responding_ae_qualifier),
    ];
    for (key, v) in qualifiers {
        if let Some(v) = v {
            js.set_int(key, v)?;
        }
    }
    if let Some(v) = &a.mechanism_name {
        js.set_string("mechanism_name", v)?;
    }
    if matches!(a.kind, AcseKind::Aarq | AcseKind::Aare) {
        // Only whether a value was sent: it is a password with the
        // mechanism of ISO/IEC 8650-1.
        js.set_bool("authentication", a.authentication)?;
    }
    if let Some(r) = a.result {
        match acse_result(r) {
            Some(s) => js.set_string("result", s)?,
            None => js.set_int("result", r)?,
        };
    }
    if let Some(r) = a.reason {
        js.set_int("reason", r)?;
    }
    js.close()?;
    Ok(())
}

fn log_object_name(js: &mut JsonBuilder, n: &ObjectName) -> Result<(), JsonError> {
    js.start_object()?;
    match n {
        ObjectName::Vmd(item) => {
            js.set_string_from_bytes("vmd", item)?;
        }
        ObjectName::Domain { domain, item } => {
            js.set_string_from_bytes("domain", domain)?;
            js.set_string_from_bytes("item", item)?;
        }
        ObjectName::Aa(item) => {
            js.set_string_from_bytes("aa", item)?;
        }
    }
    js.close()?;
    Ok(())
}

fn log_names(js: &mut JsonBuilder, key: &str, names: &[ObjectName]) -> Result<(), JsonError> {
    if names.is_empty() {
        return Ok(());
    }
    js.open_array(key)?;
    for n in names {
        log_object_name(js, n)?;
    }
    js.close()?;
    Ok(())
}

fn data_access_error(code: i64) -> Option<&'static str> {
    u8::try_from(code)
        .ok()
        .and_then(DataAccessError::from_u)
        .map(|e| e.to_str())
}

fn log_failure(js: &mut JsonBuilder, key: &str, code: i64) -> Result<(), JsonError> {
    match data_access_error(code) {
        Some(s) => js.set_string(key, s)?,
        None => js.set_int(key, code)?,
    };
    Ok(())
}

/// Log a list of AccessResult, failures or values, into an array.
fn log_access_results(js: &mut JsonBuilder, key: &str, mut i: &[u8]) -> Result<(), JsonError> {
    js.open_array(key)?;
    while !i.is_empty() {
        let Ok((rem, data)) = parse_data(i) else {
            break;
        };
        js.start_object()?;
        match data {
            // failure [0] DataAccessError
            GooseData::Unknown { tag: 0x80, value } => {
                let code = ber::as_i64(value).unwrap_or(-1);
                log_failure(js, "failure", code)?;
            }
            data => log_data_value(js, data, 0)?,
        }
        js.close()?;
        i = rem;
    }
    js.close()?;
    Ok(())
}

/// Log a list of Data into an array.
fn log_data(js: &mut JsonBuilder, key: &str, mut i: &[u8]) -> Result<(), JsonError> {
    js.open_array(key)?;
    while !i.is_empty() {
        let Ok((rem, data)) = parse_data(i) else {
            break;
        };
        js.start_object()?;
        log_data_value(js, data, 0)?;
        js.close()?;
        i = rem;
    }
    js.close()?;
    Ok(())
}

fn reject_pdu(tag: u32) -> Option<&'static str> {
    let names = [
        "confirmed_request",
        "confirmed_response",
        "confirmed_error",
        "unconfirmed",
        "pdu_error",
        "cancel_request",
        "cancel_response",
        "cancel_error",
        "conclude_request",
        "conclude_response",
        "conclude_error",
    ];
    names.get((tag as usize).checked_sub(1)?).copied()
}

fn log_pdu(js: &mut JsonBuilder, pdu: &MmsPdu) -> Result<(), JsonError> {
    js.set_string("pdu_type", pdu.pdu_type.to_str())?;
    if let Some(id) = pdu.invoke_id {
        js.set_uint("invoke_id", id)?;
    }
    if let Some(s) = pdu.confirmed_service {
        js.set_string("service", s.to_str())?;
    }
    if let Some(s) = pdu.unconfirmed_service {
        js.set_string("service", s.to_str())?;
    }
    log_names(js, "variables", &pdu.variables)?;
    log_names(js, "variable_lists", &pdu.variable_lists)?;
    if let Some(d) = &pdu.data {
        log_data(js, "data", d)?;
    }
    if let Some(r) = &pdu.access_results {
        log_access_results(js, "results", r)?;
    }
    if !pdu.write_results.is_empty() {
        js.open_array("write_results")?;
        for r in &pdu.write_results {
            match r {
                None => js.append_string("success")?,
                Some(code) => match data_access_error(*code) {
                    Some(s) => js.append_string(s)?,
                    None => js.append_string(&code.to_string())?,
                },
            };
        }
        js.close()?;
    }
    if let Some(c) = pdu.object_class {
        match u8::try_from(c).ok().and_then(ObjectClass::from_u) {
            Some(c) => js.set_string("object_class", c.to_str())?,
            None => js.set_uint("object_class", c)?,
        };
    }
    if let Some(scope) = &pdu.object_scope {
        match scope {
            ObjectScope::Vmd => js.set_string("object_scope", "vmd")?,
            ObjectScope::Domain(d) => {
                js.set_string("object_scope", "domain")?;
                js.set_string_from_bytes("scope_domain", d)?
            }
            ObjectScope::Aa => js.set_string("object_scope", "aa")?,
        };
    }
    if let Some(v) = &pdu.continue_after {
        js.set_string_from_bytes("continue_after", v)?;
    }
    if !pdu.identifiers.is_empty() {
        js.open_array("identifiers")?;
        for id in &pdu.identifiers {
            js.append_string_from_bytes(id)?;
        }
        js.close()?;
    }
    if let Some(m) = pdu.more_follows {
        js.set_bool("more_follows", m)?;
    }
    let identify = [
        ("vendor", &pdu.vendor),
        ("model", &pdu.model),
        ("revision", &pdu.revision),
    ];
    for (key, v) in identify {
        if let Some(v) = v {
            js.set_string_from_bytes(key, v)?;
        }
    }
    if !pdu.file_names.is_empty() {
        js.open_array("file_names")?;
        for f in &pdu.file_names {
            js.append_string_from_bytes(f)?;
        }
        js.close()?;
    }
    if let Some(init) = &pdu.initiate {
        js.open_object("initiate")?;
        let fields = [
            ("local_detail", init.local_detail),
            (
                "max_serv_outstanding_calling",
                init.max_serv_outstanding_calling,
            ),
            (
                "max_serv_outstanding_called",
                init.max_serv_outstanding_called,
            ),
            ("nesting_level", init.nesting_level),
            ("version", init.version),
        ];
        for (key, v) in fields {
            if let Some(v) = v {
                js.set_int(key, v)?;
            }
        }
        js.close()?;
    }
    if let Some(e) = &pdu.error {
        js.open_object("error")?;
        match u8::try_from(e.class).ok().and_then(ErrorClass::from_u) {
            Some(c) => js.set_string("class", c.to_str())?,
            None => js.set_uint("class", e.class)?,
        };
        js.set_int("code", e.code)?;
        js.close()?;
    }
    if let Some(r) = &pdu.reject {
        js.open_object("reject")?;
        match reject_pdu(r.pdu) {
            Some(s) => js.set_string("pdu", s)?,
            None => js.set_uint("pdu", r.pdu)?,
        };
        js.set_int("code", r.code)?;
        js.close()?;
    }
    Ok(())
}

fn log_mms(tx: &MmsTransaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("mms")?;
    if let Some(c) = &tx.cotp {
        log_cotp(js, c)?;
    }
    if let Some(kind) = tx.session {
        js.open_object("session")?;
        js.set_string("type", kind.to_str())?;
        if let Some(r) = tx.session_reason {
            js.set_uint("reason", r)?;
        }
        js.close()?;
    }
    if let Some(p) = &tx.presentation {
        let selectors = [
            ("calling_selector", &p.calling),
            ("called_selector", &p.called),
            ("responding_selector", &p.responding),
        ];
        if selectors.iter().any(|(_, v)| v.is_some()) {
            js.open_object("presentation")?;
            for (key, v) in selectors {
                if let Some(v) = v {
                    js.set_hex(key, v)?;
                }
            }
            js.close()?;
        }
    }
    if let Some(a) = &tx.acse {
        log_acse(js, a)?;
    }
    if let Some(pdu) = &tx.pdu {
        log_pdu(js, pdu)?;
    }
    if let Some(app) = tx.application {
        js.set_string("application", app.to_str())?;
    }
    if let Some(data) = &tx.invalid_data {
        js.set_hex("invalid_data", data)?;
    }
    js.close()?;
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn SCMmsLoggerLog(
    tx: *const std::os::raw::c_void, js: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, MmsTransaction);
    let js = cast_pointer!(js, JsonBuilder);
    log_mms(tx, js).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mms::mms::tests::{connect, data, dt, transactions, CR};
    use crate::mms::osi::tests::tlv;
    use crate::mms::parser::tests::{confirmed_request, list_of_variable, write_operate};

    fn log(tx: &MmsTransaction) -> String {
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_mms(tx, &mut js).unwrap();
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
    fn test_log_association() {
        let mut buf = CR.to_vec();
        buf.extend(dt(&connect(), 4096));
        buf.extend(dt(&data(&[write_operate(7)]), 4096));
        let txs = transactions(&buf);
        assert_eq!(txs.len(), 3);
        assert_eq!(
            log(&txs[0]),
            r#"{"mms":{"cotp":{"type":"cr","dst_ref":0,"src_ref":1,"class":0,"calling_tsap":"0001","called_tsap":"0001","tpdu_size":1024}}}"#
        );
        let connect = log(&txs[1]);
        assert!(connect.starts_with(
            r#"{"mms":{"session":{"type":"connect"},"presentation":{"calling_selector":"00000001","called_selector":"00000001"},"acse":{"type":"aarq","application_context":"1.0.9506.2.3","called_ap_title":"1.1.1.999.1","calling_ap_title":"1.1.1.999.2","called_ae_qualifier":12,"calling_ae_qualifier":12,"mechanism_name":"2.2.3.1","authentication":true},"pdu_type":"initiate_request","initiate":{}"#
        ));
        // The password is never logged.
        assert!(!connect.contains("secret"));
        assert!(!connect.contains("736563726574"));
        assert_eq!(
            log(&txs[2]),
            r#"{"mms":{"pdu_type":"confirmed_request","invoke_id":7,"service":"write","variables":[{"domain":"IED1CTRL","item":"CSWI1$CO$Pos$Oper"}],"data":[{"structure":[{"boolean":true},{"utc_time":"2026-12-17T10:00:00.000000+0000"}]}],"application":"iec61850"}}"#
        );
    }

    #[test]
    fn test_log_read_response() {
        // Read response: one value and one failure.
        let mut results = tlv(&[0x85], &[0x2a]);
        results.extend(tlv(&[0x80], &[0x03]));
        let mut v = tlv(&[0x02], &[1]);
        v.extend(tlv(&[0xa4], &tlv(&[0xa1], &results)));
        let pdu = tlv(&[0xa1], &v);
        let txs = transactions(&dt(&data(&[pdu]), 4096));
        assert_eq!(
            log(&txs[0]),
            r#"{"mms":{"pdu_type":"confirmed_response","invoke_id":1,"service":"read","results":[{"integer":42},{"failure":"object_access_denied"}]}}"#
        );
    }

    #[test]
    fn test_log_tase2() {
        let names = [tlv(&[0x80], b"Bilateral_Table_ID")];
        let read = tlv(&[0xa4], &tlv(&[0xa1], &list_of_variable(&names)));
        let txs = transactions(&dt(&data(&[confirmed_request(2, &read)]), 4096));
        assert_eq!(
            log(&txs[0]),
            r#"{"mms":{"pdu_type":"confirmed_request","invoke_id":2,"service":"read","variables":[{"vmd":"Bilateral_Table_ID"}],"application":"tase2"}}"#
        );
    }
}
