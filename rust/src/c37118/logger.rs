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

//! EVE logger for IEEE C37.118.2 synchrophasor frames.

use super::c37118::C37118Transaction;
use super::parser::{
    f32_to_f64, is_user_command, Body, Command, Config, Frame, Header, PmuConfig, PmuData,
};
use crate::detect::EnumString;
use crate::jsonbuilder::{JsonBuilder, JsonError};

fn data_error(stat: u16) -> &'static str {
    match stat >> 14 {
        0 => "good",
        1 => "pmu_error",
        2 => "test_mode",
        _ => "pmu_error_do_not_use",
    }
}

/// Log a STAT word: C37.118.2-2011 Table 7.
fn log_stat(stat: u16, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("stat")?;
    js.set_uint("value", stat as u64)?;
    js.set_string("data_error", data_error(stat))?;
    js.set_bool("pmu_sync", stat & 0x2000 == 0)?;
    js.set_string(
        "sorting",
        if stat & 0x1000 != 0 {
            "arrival"
        } else {
            "timestamp"
        },
    )?;
    js.set_bool("trigger", stat & 0x0800 != 0)?;
    js.set_bool("config_change", stat & 0x0400 != 0)?;
    js.set_bool("data_modified", stat & 0x0200 != 0)?;
    js.set_uint("time_quality", ((stat >> 6) & 0x7) as u64)?;
    js.set_uint("unlocked_time", ((stat >> 4) & 0x3) as u64)?;
    js.set_uint("trigger_reason", (stat & 0xf) as u64)?;
    js.close()?;
    Ok(())
}

fn log_header(h: &Header, js: &mut JsonBuilder) -> Result<(), JsonError> {
    match h.frame_type() {
        Some(t) => js.set_string("frame_type", t.to_str())?,
        None => js.set_string("frame_type", "reserved")?,
    };
    js.set_uint("version", h.version as u64)?;
    js.set_uint("idcode", h.idcode as u64)?;
    js.set_uint("soc", h.soc as u64)?;
    js.set_uint("fracsec", h.fraction() as u64)?;
    js.set_uint("time_quality", h.time_quality() as u64)?;
    let (delete, occurred, pending) = h.leap_second();
    if occurred || pending {
        js.open_object("leap_second")?;
        js.set_string("direction", if delete { "delete" } else { "add" })?;
        js.set_bool("occurred", occurred)?;
        js.set_bool("pending", pending)?;
        js.close()?;
    }
    Ok(())
}

fn log_pmu_data(p: &PmuData, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.start_object()?;
    js.set_uint("idcode", p.idcode as u64)?;
    log_stat(p.stat, js)?;
    if !p.phasors.is_empty() {
        let (a, b) = if p.polar {
            ("magnitude", "angle")
        } else {
            ("real", "imaginary")
        };
        js.open_array("phasors")?;
        for phasor in &p.phasors {
            js.start_object()?;
            js.set_float(a, phasor.a)?;
            js.set_float(b, phasor.b)?;
            js.close()?;
        }
        js.close()?;
    }
    js.set_float("frequency", p.frequency)?;
    js.set_float("rocof", p.rocof)?;
    if !p.analogs.is_empty() {
        js.open_array("analogs")?;
        for v in &p.analogs {
            js.append_float(*v)?;
        }
        js.close()?;
    }
    if !p.digitals.is_empty() {
        js.open_array("digitals")?;
        for v in &p.digitals {
            js.append_uint(*v as u64)?;
        }
        js.close()?;
    }
    js.close()?;
    Ok(())
}

fn float_or_integer(float: bool) -> &'static str {
    if float {
        "float"
    } else {
        "integer"
    }
}

fn log_names(name: &str, names: &[Vec<u8>], js: &mut JsonBuilder) -> Result<(), JsonError> {
    if names.is_empty() {
        return Ok(());
    }
    js.open_array(name)?;
    for n in names {
        js.append_string_from_bytes(n)?;
    }
    js.close()?;
    Ok(())
}

fn log_pmu_config(p: &PmuConfig, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.start_object()?;
    js.set_string_from_bytes("station", &p.station)?;
    js.set_uint("idcode", p.idcode as u64)?;
    js.open_object("format")?;
    js.set_string(
        "phasor_notation",
        if p.polar() { "polar" } else { "rectangular" },
    )?;
    js.set_string("phasors", float_or_integer(p.phasors_float()))?;
    js.set_string("analogs", float_or_integer(p.analogs_float()))?;
    js.set_string("frequency", float_or_integer(p.frequency_float()))?;
    js.close()?;
    log_names("phasor_names", &p.phasor_names, js)?;
    log_names("analog_names", &p.analog_names, js)?;
    js.set_uint("digital_words", p.digitals as u64)?;
    js.set_uint("nominal_frequency", p.nominal_frequency as u64)?;
    js.set_uint("cfgcnt", p.cfgcnt as u64)?;
    if let Some(cfg3) = &p.cfg3 {
        js.set_hex("global_pmu_id", &cfg3.global_pmu_id)?;
        js.set_float("latitude", f32_to_f64(cfg3.latitude))?;
        js.set_float("longitude", f32_to_f64(cfg3.longitude))?;
        js.set_float("elevation", f32_to_f64(cfg3.elevation))?;
        js.set_string_from_bytes("service_class", &[cfg3.service_class])?;
        js.set_int("window", cfg3.window as i64)?;
        js.set_int("group_delay", cfg3.group_delay as i64)?;
    }
    js.close()?;
    Ok(())
}

fn log_config(c: &Config, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.set_uint("time_base", c.time_base as u64)?;
    js.set_int("data_rate", c.data_rate as i64)?;
    js.open_array("pmus")?;
    for p in &c.pmus {
        log_pmu_config(p, js)?;
    }
    js.close()?;
    Ok(())
}

fn log_frame(frame: &Frame, js: &mut JsonBuilder) -> Result<(), JsonError> {
    log_header(&frame.header, js)?;
    match &frame.body {
        Body::Data(data) => match &data.pmus {
            Some(pmus) => {
                js.open_array("pmus")?;
                for p in pmus {
                    log_pmu_data(p, js)?;
                }
                js.close()?;
            }
            None => {
                // Without the configuration, only the first STAT word
                // can be read.
                if let Some(stat) = data.first_stat {
                    log_stat(stat, js)?;
                }
            }
        },
        Body::Header(text) => {
            js.set_string_from_bytes("header", text)?;
        }
        Body::Config(config) => log_config(config, js)?,
        Body::ConfigFragment(cont_idx) => {
            js.set_uint("continuation_index", *cont_idx as u64)?;
        }
        Body::Command { code, extended_len } => {
            match Command::from_u(*code) {
                Some(c) => {
                    js.set_string("command", c.to_str())?;
                }
                None => {
                    let kind = if is_user_command(*code) {
                        "user_designated"
                    } else {
                        "reserved"
                    };
                    js.set_string("command", kind)?;
                    js.set_uint("command_code", *code as u64)?;
                }
            }
            if *extended_len > 0 {
                js.set_uint("extended_length", *extended_len as u64)?;
            }
        }
        Body::None => {}
    }
    Ok(())
}

fn log_c37118(tx: &C37118Transaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("c37118")?;
    if let Some(frame) = &tx.frame {
        log_frame(frame, js)?;
    }
    if let Some(data) = &tx.invalid_data {
        js.set_hex("invalid_data", data)?;
    }
    js.close()?;
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn SCC37118LoggerLog(
    tx: *const std::os::raw::c_void, js: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, C37118Transaction);
    let js = cast_pointer!(js, JsonBuilder);
    log_c37118(tx, js).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c37118::parser::tests::{cfg2_annex_d, cfg3_one_phasor, data_annex_d, CMD_CFG2};
    use crate::c37118::parser::{parse_frame, ConfigStore};

    fn log(frame: &[u8], configs: &ConfigStore) -> String {
        let (frame, _) = parse_frame(frame, configs).unwrap();
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_frame(&frame, &mut js).unwrap();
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
    fn test_log_command() {
        assert_eq!(
            log(CMD_CFG2, &ConfigStore::default()),
            r#"{"frame_type":"command","version":1,"idcode":7,"soc":1797606606,"fracsec":46800,"time_quality":0,"command":"send_cfg2"}"#
        );
    }

    #[test]
    fn test_log_config_and_data() {
        let mut configs = ConfigStore::default();
        assert_eq!(
            log(&data_annex_d(), &configs),
            r#"{"frame_type":"data","version":1,"idcode":7734,"soc":1797606606,"fracsec":46452,"time_quality":0,"stat":{"value":0,"data_error":"good","pmu_sync":true,"sorting":"timestamp","trigger":false,"config_change":false,"data_modified":false,"time_quality":0,"unlocked_time":0,"trigger_reason":0}}"#
        );
        let cfg = log(&cfg2_annex_d(), &configs);
        assert_eq!(
            cfg,
            r#"{"frame_type":"cfg2","version":1,"idcode":7734,"soc":1797606606,"fracsec":46452,"time_quality":0,"time_base":1000000,"data_rate":10,"pmus":[{"station":"Station A","idcode":7734,"format":{"phasor_notation":"rectangular","phasors":"integer","analogs":"float","frequency":"integer"},"phasor_names":["VA","VB","VC","I1"],"analog_names":["ANALOG1","ANALOG2","ANALOG3"],"digital_words":1,"nominal_frequency":60,"cfgcnt":22}]}"#
        );
        let (frame, _) = parse_frame(&cfg2_annex_d(), &configs).unwrap();
        if let Body::Config(c) = frame.body {
            configs.update(7734, c);
        }
        assert_eq!(
            log(&data_annex_d(), &configs),
            r#"{"frame_type":"data","version":1,"idcode":7734,"soc":1797606606,"fracsec":46452,"time_quality":0,"pmus":[{"idcode":7734,"stat":{"value":0,"data_error":"good","pmu_sync":true,"sorting":"timestamp","trigger":false,"config_change":false,"data_modified":false,"time_quality":0,"unlocked_time":0,"trigger_reason":0},"phasors":[{"real":14635,"imaginary":0},{"real":-7318,"imaginary":-12676},{"real":-7318,"imaginary":12675},{"real":1092,"imaginary":0}],"frequency":62.5,"rocof":0,"analogs":[100,1000,10000],"digitals":[15378]}]}"#
        );
    }

    #[test]
    fn test_log_cfg3() {
        let cfg = log(&cfg3_one_phasor(), &ConfigStore::default());
        assert!(
            cfg.contains(r#""frame_type":"cfg3","version":2"#),
            "{}",
            cfg
        );
        assert!(
            cfg.contains(r#""global_pmu_id":"11111111111111111111111111111111","latitude":48.85,"longitude":2.35,"elevation":35,"service_class":"M","window":0,"group_delay":0"#),
            "{}",
            cfg
        );
    }
}
