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

//! EVE records of R-GOOSE and R-SV messages.

use super::parser::{Security, Session, Spdu, APDU_GOOSE, APDU_SV};
use super::routable::RoutableTransaction;
use crate::goose;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use crate::sv;

fn log_apdus(js: &mut JsonBuilder, data: &[u8], session: &Session) -> Result<(), JsonError> {
    js.open_array("apdus")?;
    for apdu in &session.apdus {
        js.start_object()?;
        let content = &data[apdu.range.clone()];
        match apdu.apdu_type {
            APDU_GOOSE => js.set_string("type", "goose")?,
            APDU_SV => js.set_string("type", "sv")?,
            _ => js.set_uint("type", apdu.apdu_type)?,
        };
        js.set_bool("header_simulation", apdu.simulation)?;
        js.set_uint("appid", apdu.appid)?;
        js.set_uint("length", apdu.length)?;
        match apdu.apdu_type {
            APDU_GOOSE => {
                if let Ok((_, pdu)) = goose::parser::parse_pdu(content) {
                    goose::log::log_pdu(js, &pdu)?;
                }
            }
            APDU_SV => {
                if let Ok((_, pdu)) = sv::parser::parse_pdu(content) {
                    sv::log::log_pdu(js, &pdu)?;
                }
            }
            _ => {}
        }
        js.close()?;
    }
    js.close()?;
    Ok(())
}

fn log_spdu(js: &mut JsonBuilder, data: &[u8], spdu: &Spdu) -> Result<(), JsonError> {
    js.set_uint("spdu_id", spdu.spdu_id)?;
    js.set_uint("spdu_length", spdu.spdu_length)?;
    js.set_uint("spdu_number", spdu.spdu_number)?;
    js.set_uint("version", spdu.version)?;
    let Some(session) = &spdu.session else {
        return Ok(());
    };
    js.set_uint("time_of_current_key", session.time_of_current_key)?;
    js.set_int("time_to_next_key", session.time_to_next_key as i64)?;
    js.set_uint("key_id", session.key_id)?;
    match session.security {
        Security::V1 {
            encryption_algorithm,
            signature_algorithm,
        } => {
            js.set_uint("encryption_algorithm", encryption_algorithm)?;
            js.set_uint("signature_algorithm", signature_algorithm)?;
        }
        Security::V2 { iv_length } => {
            js.set_uint("iv_length", iv_length)?;
        }
    }
    js.set_uint("payload_length", session.payload_length)?;
    js.set_bool("payload_decoded", session.payload_decoded)?;
    if !session.apdus.is_empty() {
        log_apdus(js, data, session)?;
    }
    if session.apdu_count > session.apdus.len() {
        js.set_uint("apdu_count", session.apdu_count as u64)?;
    }
    if let Some(padding) = session.padding_length {
        js.set_uint("padding_length", padding)?;
    }
    js.set_uint("signature_length", session.signature_length as u64)?;
    Ok(())
}

fn log_routable(
    tx: &RoutableTransaction, js: &mut JsonBuilder, name: &str,
) -> Result<(), JsonError> {
    js.open_object(name)?;
    if let Some(spdu) = &tx.spdu {
        log_spdu(js, &tx.data, spdu)?;
    }
    if let Some(data) = &tx.invalid_data {
        js.set_hex("invalid_data", data)?;
    }
    js.close()?;
    Ok(())
}

/// Log an R-GOOSE transaction.
///
/// # Safety
///
/// `tx` must be an R-GOOSE transaction and `js` a JsonBuilder.
#[no_mangle]
pub unsafe extern "C" fn SCRgooseLoggerLog(
    tx: *const std::os::raw::c_void, js: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let js = cast_pointer!(js, JsonBuilder);
    log_routable(tx, js, "rgoose").is_ok()
}

/// Log an R-SV transaction.
///
/// # Safety
///
/// `tx` must be an R-SV transaction and `js` a JsonBuilder.
#[no_mangle]
pub unsafe extern "C" fn SCRsvLoggerLog(
    tx: *const std::os::raw::c_void, js: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, RoutableTransaction);
    let js = cast_pointer!(js, JsonBuilder);
    log_routable(tx, js, "rsv").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routable::parser::parse_spdu;
    use crate::routable::parser::tests::{element, goose_apdu, message_v2, sv_apdu};
    use crate::routable::parser::{SPDU_ID_GOOSE, SPDU_ID_SV};

    fn log(m: &[u8]) -> serde_json::Value {
        let (spdu, _) = parse_spdu(m).unwrap();
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_spdu(&mut js, m, &spdu).unwrap();
        js.close().unwrap();
        let out = unsafe {
            std::slice::from_raw_parts(
                crate::jsonbuilder::SCJbPtr(&mut js),
                crate::jsonbuilder::SCJbLen(&js),
            )
        };
        serde_json::from_slice(out).unwrap()
    }

    #[test]
    fn test_log_goose() {
        let m = message_v2(
            SPDU_ID_GOOSE,
            &element(APDU_GOOSE, 0x3001, &goose_apdu()),
            &[],
        );
        let v = log(&m);
        assert_eq!(v["spdu_id"], 0xa1);
        assert_eq!(v["spdu_number"], 5);
        assert_eq!(v["version"], 2);
        assert_eq!(v["key_id"], 7);
        assert_eq!(v["iv_length"], 0);
        assert_eq!(v["payload_decoded"], true);
        assert_eq!(v["signature_length"], 18);
        assert!(v.get("apdu_count").is_none());
        let apdu = &v["apdus"][0];
        assert_eq!(apdu["type"], "goose");
        assert_eq!(apdu["header_simulation"], false);
        assert_eq!(apdu["appid"], 0x3001);
        assert_eq!(apdu["gocbref"], "SUB1PROT/LLN0$GO$gcbTrip");
        assert_eq!(apdu["goid"], "SUB1_TRIP");
        assert_eq!(apdu["stnum"], 2);
        assert_eq!(apdu["data"][0]["boolean"], true);
    }

    #[test]
    fn test_log_sv_and_encrypted() {
        let m = message_v2(SPDU_ID_SV, &element(APDU_SV, 0x4001, &sv_apdu(9)), &[]);
        let v = log(&m);
        let apdu = &v["apdus"][0];
        assert_eq!(apdu["type"], "sv");
        assert_eq!(apdu["num_asdu"], 1);
        assert_eq!(apdu["asdu"][0]["svid"], "SUB1MU01/LLN0$MS$smv1");
        assert_eq!(apdu["asdu"][0]["smpcnt"], 9);
        assert_eq!(apdu["asdu"][0]["smpsynch"], 2);

        let m = message_v2(SPDU_ID_SV, &[0x5a; 40], &[0x11; 12]);
        let v = log(&m);
        assert_eq!(v["iv_length"], 12);
        assert_eq!(v["payload_length"], 40);
        assert_eq!(v["payload_decoded"], false);
        assert!(v.get("apdus").is_none());
    }
}
