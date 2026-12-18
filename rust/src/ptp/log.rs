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

//! EVE logging of PTP messages.

use super::parser::{
    management_action, parse_header, parse_message, Body, Header, MessageType, PortIdentity,
    TimeSource, Timestamp, Tlv, TlvType, FLAGS,
};
use crate::detect::EnumString;
use crate::jsonbuilder::{JsonBuilder, JsonError};

/// Format a clockIdentity as an EUI-64, as in 00:1b:19:ff:fe:00:00:01.
pub fn format_clock_identity(id: &[u8; 8]) -> String {
    id.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn log_timestamp(js: &mut JsonBuilder, key: &str, t: &Timestamp) -> Result<(), JsonError> {
    js.open_object(key)?;
    js.set_uint("seconds", t.seconds)?;
    js.set_uint("nanoseconds", t.nanoseconds)?;
    js.close()?;
    Ok(())
}

fn log_port_identity(js: &mut JsonBuilder, key: &str, p: &PortIdentity) -> Result<(), JsonError> {
    js.open_object(key)?;
    js.set_string("clock_identity", &format_clock_identity(&p.clock_identity))?;
    js.set_uint("port_number", p.port_number)?;
    js.close()?;
    Ok(())
}

/// The name of a timeSource: IEEE 1588-2019 Table 6.
fn time_source_name(v: u8) -> &'static str {
    match TimeSource::from_u(v) {
        Some(t) => t.to_str(),
        None if (0xf0..=0xfe).contains(&v) => "alternate_profile",
        None => "reserved",
    }
}

fn log_header(js: &mut JsonBuilder, h: &Header) -> Result<(), JsonError> {
    js.set_string(
        "message_type",
        h.message_type().map(|t| t.to_str()).unwrap_or("reserved"),
    )?;
    js.set_uint("version", h.version)?;
    js.set_uint("minor_version", h.minor_version)?;
    js.set_uint("length", h.length)?;
    js.set_uint("domain", h.domain)?;
    js.set_uint("major_sdo_id", h.major_sdo_id)?;
    js.set_uint("minor_sdo_id", h.minor_sdo_id)?;
    js.open_array("flags")?;
    for (bit, name) in FLAGS {
        if h.flags & bit != 0 {
            js.append_string(name)?;
        }
    }
    js.close()?;
    js.set_float("correction_ns", h.correction as f64 / 65536.0)?;
    log_port_identity(
        js,
        "source_port_identity",
        &PortIdentity {
            clock_identity: h.clock_identity,
            port_number: h.port_number,
        },
    )?;
    js.set_uint("sequence_id", h.sequence_id)?;
    js.set_int("log_message_interval", h.log_message_interval as i64)?;
    Ok(())
}

fn log_body(
    js: &mut JsonBuilder, message_type: Option<MessageType>, body: &Body,
) -> Result<(), JsonError> {
    match body {
        Body::Timestamp(t) => {
            let key = match message_type {
                Some(MessageType::FollowUp) => "precise_origin_timestamp",
                _ => "origin_timestamp",
            };
            log_timestamp(js, key, t)?;
        }
        Body::Response(t, port) => {
            let key = match message_type {
                Some(MessageType::PdelayResp) => "request_receipt_timestamp",
                Some(MessageType::PdelayRespFollowUp) => "response_origin_timestamp",
                _ => "receive_timestamp",
            };
            log_timestamp(js, key, t)?;
            log_port_identity(js, "requesting_port_identity", port)?;
        }
        Body::Announce(a) => {
            log_timestamp(js, "origin_timestamp", &a.origin_timestamp)?;
            js.set_int("current_utc_offset", a.current_utc_offset as i64)?;
            js.set_string(
                "grandmaster_identity",
                &format_clock_identity(&a.grandmaster_identity),
            )?;
            js.set_uint("priority1", a.priority1)?;
            js.set_uint("priority2", a.priority2)?;
            js.set_uint("clock_class", a.clock_class)?;
            js.set_uint("clock_accuracy", a.clock_accuracy)?;
            js.set_uint("offset_scaled_log_variance", a.offset_scaled_log_variance)?;
            js.set_uint("steps_removed", a.steps_removed)?;
            js.set_string("time_source", time_source_name(a.time_source))?;
        }
        Body::Signaling(port) => {
            log_port_identity(js, "target_port_identity", port)?;
        }
        Body::Management {
            target,
            starting_boundary_hops,
            boundary_hops,
            action,
        } => {
            log_port_identity(js, "target_port_identity", target)?;
            js.set_uint("starting_boundary_hops", *starting_boundary_hops)?;
            js.set_uint("boundary_hops", *boundary_hops)?;
            js.set_string("action", management_action(*action).unwrap_or("reserved"))?;
        }
        Body::Unknown => {}
    }
    Ok(())
}

fn log_tlv(js: &mut JsonBuilder, tlv: &Tlv) -> Result<(), JsonError> {
    js.start_object()?;
    let tlv_type = TlvType::from_u(tlv.tlv_type);
    if let Some(t) = tlv_type {
        js.set_string("type", t.to_str())?;
    }
    js.set_uint("type_code", tlv.tlv_type)?;
    js.set_uint("length", tlv.value.len() as u64)?;
    match tlv_type {
        Some(TlvType::Management) if tlv.value.len() >= 2 => {
            js.set_uint(
                "management_id",
                u16::from_be_bytes([tlv.value[0], tlv.value[1]]),
            )?;
        }
        Some(TlvType::ManagementErrorStatus) if tlv.value.len() >= 4 => {
            js.set_uint(
                "management_error_id",
                u16::from_be_bytes([tlv.value[0], tlv.value[1]]),
            )?;
            js.set_uint(
                "management_id",
                u16::from_be_bytes([tlv.value[2], tlv.value[3]]),
            )?;
        }
        Some(TlvType::OrganizationExtension)
        | Some(TlvType::OrganizationExtensionPropagate)
        | Some(TlvType::OrganizationExtensionDoNotPropagate)
            if tlv.value.len() >= 6 =>
        {
            js.set_hex("organization_id", &tlv.value[..3])?;
            js.set_hex("organization_subtype", &tlv.value[3..6])?;
        }
        _ => {}
    }
    js.close()?;
    Ok(())
}

/// Log a PTP message into the object that is open. Only the header is
/// logged if the body or the TLVs cannot be read.
pub fn log_ptp(js: &mut JsonBuilder, input: &[u8]) -> Result<(), JsonError> {
    let Some(header) = parse_header(input) else {
        return Ok(());
    };
    log_header(js, &header)?;
    let Ok(msg) = parse_message(input) else {
        return Ok(());
    };
    log_body(js, header.message_type(), &msg.body)?;
    if !msg.tlvs.is_empty() {
        js.open_array("tlvs")?;
        for tlv in &msg.tlvs {
            log_tlv(js, tlv)?;
        }
        js.close()?;
    }
    if msg.tlv_count > msg.tlvs.len() {
        js.set_uint("tlv_count", msg.tlv_count as u64)?;
    }
    Ok(())
}

/// Log the fields of a PTP message, from its first octet up to its
/// messageLength, into the object that is open.
///
/// # Safety
///
/// `msg` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn SCPtpLogJson(msg: *const u8, len: u32, js: &mut JsonBuilder) -> bool {
    if msg.is_null() {
        return false;
    }
    let input = build_slice!(msg, len as usize);
    log_ptp(js, input).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptp::parser::tests::{announce_body, message, CLOCK};

    fn log(input: &[u8]) -> serde_json::Value {
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_ptp(&mut js, input).unwrap();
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
    fn test_log_announce() {
        let gm = [0x00, 0x1b, 0x19, 0xff, 0xfe, 0x00, 0x00, 0x09];
        let mut body = announce_body(1, &gm);
        body.extend_from_slice(&[0x00, 0x03, 0x00, 0x06, 0x1c, 0x12, 0x9d, 0x00, 0x00, 0x01]);
        let v = log(&message(0xb, 4, &body));
        assert_eq!(v["message_type"], "announce");
        assert_eq!(v["version"], 2);
        assert_eq!(v["domain"], 0);
        assert_eq!(v["flags"], serde_json::json!(["ptp_timescale", "two_step"]));
        assert_eq!(v["correction_ns"], 0.0);
        assert_eq!(
            v["source_port_identity"]["clock_identity"],
            "00:1b:19:ff:fe:00:00:01"
        );
        assert_eq!(v["source_port_identity"]["port_number"], 1);
        assert_eq!(v["sequence_id"], 4);
        assert_eq!(v["log_message_interval"], 0);
        assert_eq!(v["origin_timestamp"]["seconds"], 0x6b254cce_u64);
        assert_eq!(v["current_utc_offset"], 37);
        assert_eq!(v["grandmaster_identity"], "00:1b:19:ff:fe:00:00:09");
        assert_eq!(v["priority1"], 1);
        assert_eq!(v["priority2"], 128);
        assert_eq!(v["clock_class"], 6);
        assert_eq!(v["clock_accuracy"], 0x21);
        assert_eq!(v["offset_scaled_log_variance"], 0x4e5d);
        assert_eq!(v["steps_removed"], 0);
        assert_eq!(v["time_source"], "gnss");
        assert_eq!(v["tlvs"][0]["type"], "organization_extension");
        assert_eq!(v["tlvs"][0]["type_code"], 3);
        assert_eq!(v["tlvs"][0]["organization_id"], "1c129d");
        assert_eq!(v["tlvs"][0]["organization_subtype"], "000001");
    }

    #[test]
    fn test_log_messages() {
        let mut m = message(0x8, 5, &[0, 0, 0, 0, 0, 1, 0, 0, 0, 2]);
        // correctionField of -1.5 ns.
        m[8..16].copy_from_slice(&(-0x18000i64).to_be_bytes());
        let v = log(&m);
        assert_eq!(v["message_type"], "follow_up");
        assert_eq!(v["correction_ns"], -1.5);
        assert_eq!(v["precise_origin_timestamp"]["seconds"], 1);
        assert_eq!(v["precise_origin_timestamp"]["nanoseconds"], 2);

        let mut body = vec![0; 10];
        body.extend_from_slice(&CLOCK);
        body.extend_from_slice(&3u16.to_be_bytes());
        let v = log(&message(0x3, 6, &body));
        assert_eq!(v["message_type"], "pdelay_resp");
        assert!(v["request_receipt_timestamp"].is_object());
        assert_eq!(v["requesting_port_identity"]["port_number"], 3);

        let mut body = vec![0xff; 10];
        body.extend_from_slice(&[1, 1, 0x01, 0]);
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 0x20, 0x00]);
        let v = log(&message(0xd, 7, &body));
        assert_eq!(v["message_type"], "management");
        assert_eq!(v["action"], "set");
        assert_eq!(v["target_port_identity"]["port_number"], 0xffff);
        assert_eq!(v["tlvs"][0]["type"], "management");
        assert_eq!(v["tlvs"][0]["management_id"], 0x2000);

        // A response with a MANAGEMENT_ERROR_STATUS TLV: NOT_SUPPORTED on
        // PRIORITY1.
        let mut body = CLOCK.to_vec();
        body.extend_from_slice(&[0x00, 0x01, 0, 0, 0x02, 0]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x08, 0x00, 0x06, 0x20, 0x05, 0, 0, 0, 0]);
        let v = log(&message(0xd, 8, &body));
        assert_eq!(v["action"], "response");
        assert_eq!(v["tlvs"][0]["type"], "management_error_status");
        assert_eq!(v["tlvs"][0]["management_error_id"], 6);
        assert_eq!(v["tlvs"][0]["management_id"], 0x2005);
    }

    #[test]
    fn test_log_invalid() {
        // A reserved type: the header only.
        let v = log(&message(0x5, 1, &[1, 2, 3]));
        assert_eq!(v["message_type"], "reserved");
        assert!(v.get("tlvs").is_none());
        // An Announce cut short: the header only.
        let v = log(&message(0xb, 1, &[0; 12]));
        assert_eq!(v["message_type"], "announce");
        assert!(v.get("grandmaster_identity").is_none());
        // An unknown TLV and an alternate profile time source.
        let mut body = announce_body(128, &CLOCK);
        body[29] = 0xf1;
        body.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        let v = log(&message(0xb, 1, &body));
        assert_eq!(v["time_source"], "alternate_profile");
        assert!(v["tlvs"][0].get("type").is_none());
        assert_eq!(v["tlvs"][0]["type_code"], 0x2000);
        assert_eq!(v["tlvs"][0]["length"], 0);
        assert_eq!(log(&[0; 10]), serde_json::json!({}));
        // More TLVs than are logged.
        let mut body = vec![0; 10];
        for _ in 0..70 {
            body.extend_from_slice(&[0x00, 0x08, 0x00, 0x00]);
        }
        let v = log(&message(0x0, 1, &body));
        assert_eq!(v["tlvs"].as_array().unwrap().len(), 64);
        assert_eq!(v["tlv_count"], 70);
    }
}
