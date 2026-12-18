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

//! IEC 60870-5-104 application layer: one transaction per APDU.

use super::parser::{self, Apci, Apdu, ApduIssue, FrameError};
use crate::applayer::*;
use crate::conf::conf_get;
use crate::core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_TCP};
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::Frame;
use std;
use std::collections::VecDeque;
use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerProtoDetectConfProtoDetectionEnabled,
};

static mut IEC104_MAX_TX: usize = 256;

/// The number of octets kept from data that is not an APDU.
const IEC104_INVALID_DATA_MAX: usize = 16;

pub(super) static mut ALPROTO_IEC104: AppProto = ALPROTO_UNKNOWN;

#[derive(AppLayerFrameType)]
pub enum Iec104FrameType {
    Apdu,
    Asdu,
}

#[derive(AppLayerEvent)]
pub enum Iec104Event {
    InvalidApduStart,
    InvalidApduLength,
    InvalidControlField,
    MalformedAsdu,
    UnknownTypeId,
    TooManyTransactions,
}

impl From<ApduIssue> for Iec104Event {
    fn from(issue: ApduIssue) -> Self {
        match issue {
            ApduIssue::LengthTooLarge => Iec104Event::InvalidApduLength,
            ApduIssue::InvalidControlField => Iec104Event::InvalidControlField,
            ApduIssue::MalformedAsdu => Iec104Event::MalformedAsdu,
            ApduIssue::UnknownTypeId => Iec104Event::UnknownTypeId,
        }
    }
}

pub struct Iec104Transaction {
    tx_id: u64,
    pub apdu: Option<Apdu>,
    /// The first octets of data that could not be read as an APDU.
    pub invalid_data: Option<Vec<u8>>,
    tx_data: AppLayerTxData,
}

impl Iec104Transaction {
    fn new(direction: Direction) -> Iec104Transaction {
        Self {
            tx_id: 0,
            apdu: None,
            invalid_data: None,
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }
}

impl Transaction for Iec104Transaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

#[derive(Default)]
pub struct Iec104State {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<Iec104Transaction>,
    request_gap: bool,
    response_gap: bool,
}

impl State<Iec104Transaction> for Iec104State {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&Iec104Transaction> {
        self.transactions.get(index)
    }
}

/// What the start of a stream says about it being IEC 60870-5-104.
#[derive(Debug, PartialEq, Eq)]
enum ProbeResult {
    Match,
    NoMatch,
    NeedMore,
}

/// Check that the input starts with a plausible APDU header: start
/// octet, length and a control field that fits the length.
fn probe(i: &[u8]) -> ProbeResult {
    if i.is_empty() {
        return ProbeResult::NeedMore;
    }
    if i[0] != parser::IEC104_START {
        return ProbeResult::NoMatch;
    }
    if i.len() < 2 {
        return ProbeResult::NeedMore;
    }
    let length = i[1];
    if (length as usize) < parser::IEC104_CONTROL_LEN || length > parser::IEC104_MAX_APDU_LEN {
        return ProbeResult::NoMatch;
    }
    let header_len = parser::IEC104_FRAME_HEADER_LEN + parser::IEC104_CONTROL_LEN;
    if i.len() < header_len {
        return ProbeResult::NeedMore;
    }
    let (apci, valid) = parser::parse_control(&i[parser::IEC104_FRAME_HEADER_LEN..header_len]);
    if !valid {
        return ProbeResult::NoMatch;
    }
    let min_i_length = parser::IEC104_CONTROL_LEN + parser::IEC104_ASDU_HEADER_LEN;
    let length_fits = match apci {
        Apci::I { .. } => length as usize >= min_i_length,
        _ => length as usize == parser::IEC104_CONTROL_LEN,
    };
    if !length_fits {
        return ProbeResult::NoMatch;
    }
    ProbeResult::Match
}

impl Iec104State {
    pub fn new() -> Self {
        Default::default()
    }

    fn free_tx(&mut self, tx_id: u64) {
        if let Some(index) = self
            .transactions
            .iter()
            .position(|tx| tx.tx_id == tx_id + 1)
        {
            self.transactions.remove(index);
        }
    }

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&Iec104Transaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    fn new_tx(&mut self, direction: Direction) -> Iec104Transaction {
        let mut tx = Iec104Transaction::new(direction);
        self.tx_id += 1;
        tx.tx_id = self.tx_id;
        tx
    }

    /// Queue a transaction. Returns false once too many are queued.
    fn push_tx(&mut self, mut tx: Iec104Transaction) -> bool {
        let full = self.transactions.len() >= unsafe { IEC104_MAX_TX };
        if full {
            tx.tx_data.set_event(Iec104Event::TooManyTransactions as u8);
        }
        self.transactions.push_back(tx);
        !full
    }

    fn parse(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, direction: Direction,
    ) -> AppLayerResult {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        let gap = match direction {
            Direction::ToServer => &mut self.request_gap,
            Direction::ToClient => &mut self.response_gap,
        };
        let mut start = input;
        if *gap {
            // Look for the next plausible APDU after the gap.
            match (0..input.len()).find(|&n| probe(&input[n..]) == ProbeResult::Match) {
                Some(n) => {
                    start = &input[n..];
                    *gap = false;
                }
                None => return AppLayerResult::ok(),
            }
        }

        while !start.is_empty() {
            match parser::split_apdu(start) {
                Ok((rem, frame)) => {
                    let _apdu = Frame::new(
                        flow,
                        stream_slice,
                        frame,
                        frame.len() as i64,
                        Iec104FrameType::Apdu as u8,
                        None,
                    );
                    let (apdu, issues) = parser::parse_apdu(frame);
                    if apdu.asdu.is_some() {
                        let offset = parser::IEC104_FRAME_HEADER_LEN + parser::IEC104_CONTROL_LEN;
                        let _asdu = Frame::new(
                            flow,
                            stream_slice,
                            &frame[offset..],
                            (frame.len() - offset) as i64,
                            Iec104FrameType::Asdu as u8,
                            None,
                        );
                    }
                    let mut tx = self.new_tx(direction);
                    for issue in issues {
                        tx.tx_data.set_event(Iec104Event::from(issue) as u8);
                    }
                    tx.apdu = Some(apdu);
                    if !self.push_tx(tx) {
                        return AppLayerResult::err();
                    }
                    start = rem;
                }
                Err(FrameError::Incomplete(needed)) => {
                    let consumed = input.len() - start.len();
                    return AppLayerResult::incomplete(consumed as u32, needed as u32);
                }
                Err(error) => {
                    // The stream is out of step with the APDU framing. The
                    // stations close the connection in that case, so stop
                    // parsing it.
                    let mut tx = self.new_tx(direction);
                    let event = if error == FrameError::InvalidStart {
                        Iec104Event::InvalidApduStart
                    } else {
                        Iec104Event::InvalidApduLength
                    };
                    tx.tx_data.set_event(event as u8);
                    let keep = std::cmp::min(start.len(), IEC104_INVALID_DATA_MAX);
                    tx.invalid_data = Some(start[..keep].to_vec());
                    self.push_tx(tx);
                    return AppLayerResult::err();
                }
            }
        }

        AppLayerResult::ok()
    }
}

// C exports.

unsafe extern "C" fn iec104_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() || input_len == 0 {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);
    match probe(slice) {
        ProbeResult::Match => ALPROTO_IEC104,
        ProbeResult::NoMatch => ALPROTO_FAILED,
        ProbeResult::NeedMore => ALPROTO_UNKNOWN,
    }
}

extern "C" fn iec104_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = Iec104State::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut c_void;
}

unsafe extern "C" fn iec104_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut Iec104State));
}

unsafe extern "C" fn iec104_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, Iec104State);
    state.free_tx(tx_id);
}

unsafe extern "C" fn iec104_parse_request(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, Iec104State);
    if stream_slice.is_gap() {
        state.request_gap = true;
        return AppLayerResult::ok();
    }
    state.parse(flow, &stream_slice, Direction::ToServer)
}

unsafe extern "C" fn iec104_parse_response(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, Iec104State);
    if stream_slice.is_gap() {
        state.response_gap = true;
        return AppLayerResult::ok();
    }
    state.parse(flow, &stream_slice, Direction::ToClient)
}

unsafe extern "C" fn iec104_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, Iec104State);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn iec104_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, Iec104State);
    state.tx_id
}

unsafe extern "C" fn iec104_tx_get_alstate_progress(_tx: *mut c_void, _direction: u8) -> c_int {
    // A transaction is one APDU, complete as soon as it is parsed.
    1
}

export_tx_data_get!(iec104_get_tx_data, Iec104Transaction);
export_state_data_get!(iec104_get_state_data, Iec104State);

const PARSER_NAME: &[u8] = b"iec104\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterIec104Parser() {
    let default_port = CString::new("[2404]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(iec104_probing_parser),
        probe_tc: Some(iec104_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: iec104_state_new,
        state_free: iec104_state_free,
        tx_free: iec104_state_tx_free,
        parse_ts: iec104_parse_request,
        parse_tc: iec104_parse_response,
        get_tx_count: iec104_state_get_tx_count,
        get_tx: iec104_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: iec104_tx_get_alstate_progress,
        get_eventinfo: Some(Iec104Event::get_event_info),
        get_eventinfo_byid: Some(Iec104Event::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(state_get_tx_iterator::<Iec104State, Iec104Transaction>),
        get_tx_data: iec104_get_tx_data,
        get_state_data: iec104_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(Iec104FrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(Iec104FrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_IEC104 = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.iec104.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                IEC104_MAX_TX = v;
            } else {
                SCLogError!("Invalid value for iec104.max-tx");
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_IEC104);
        SCLogDebug!("Rust iec104 parser registered.");
    } else {
        SCLogDebug!("Protocol detector and parser disabled for IEC104.");
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const STARTDT_ACT: &[u8] = &[0x68, 0x04, 0x07, 0x00, 0x00, 0x00];
    /// C_IC_NA_1 station interrogation, CA 1.
    const INTERROGATION: &[u8] = &[
        0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x64, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x14,
    ];

    #[test]
    fn test_probe() {
        assert_eq!(probe(STARTDT_ACT), ProbeResult::Match);
        assert_eq!(probe(INTERROGATION), ProbeResult::Match);
        assert_eq!(probe(&STARTDT_ACT[..3]), ProbeResult::NeedMore);
        assert_eq!(probe(b"GET / HTTP/1.1"), ProbeResult::NoMatch);
        // U frame with an ASDU length.
        assert_eq!(
            probe(&[0x68, 0x0e, 0x07, 0x00, 0x00, 0x00]),
            ProbeResult::NoMatch
        );
        // Invalid U function.
        assert_eq!(
            probe(&[0x68, 0x04, 0xff, 0x00, 0x00, 0x00]),
            ProbeResult::NoMatch
        );
    }

    fn parse(state: &mut Iec104State, buf: &[u8]) -> AppLayerResult {
        let slice = StreamSlice::from_slice(buf, 0, 0);
        state.parse(std::ptr::null_mut(), &slice, Direction::ToServer)
    }

    #[test]
    fn test_parse_incomplete() {
        let mut state = Iec104State::new();
        let mut buf = STARTDT_ACT.to_vec();
        buf.extend_from_slice(INTERROGATION);

        assert_eq!(
            parse(&mut state, &buf[..1]),
            AppLayerResult::incomplete(0, 2)
        );
        assert_eq!(
            parse(&mut state, &buf[..4]),
            AppLayerResult::incomplete(0, 6)
        );
        assert_eq!(
            parse(&mut state, &buf[..10]),
            AppLayerResult::incomplete(6, 16)
        );
        assert_eq!(state.transactions.len(), 1);

        let mut state = Iec104State::new();
        assert_eq!(parse(&mut state, &buf), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 2);
        let asdu = state.transactions[1]
            .apdu
            .as_ref()
            .unwrap()
            .asdu
            .as_ref()
            .unwrap();
        assert_eq!(asdu.type_id, 100);
    }

    #[test]
    fn test_parse_invalid_start() {
        let mut state = Iec104State::new();
        let mut buf = STARTDT_ACT.to_vec();
        buf.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(parse(&mut state, &buf), AppLayerResult::err());
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(
            state.transactions[1].invalid_data.as_deref(),
            Some(&b"GET / HTTP/1.1\r\n"[..])
        );
    }

    #[test]
    fn test_parse_after_gap() {
        let mut state = Iec104State::new();
        state.request_gap = true;
        let mut buf = vec![0x00, 0x68, 0x01];
        buf.extend_from_slice(INTERROGATION);
        assert_eq!(parse(&mut state, &buf), AppLayerResult::ok());
        assert!(!state.request_gap);
        assert_eq!(state.transactions.len(), 1);
    }
}
