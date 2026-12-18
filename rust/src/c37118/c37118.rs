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

//! IEEE C37.118.2 synchrophasor application layer, over TCP and UDP: one
//! transaction per frame.

use super::parser::{self, Body, ConfigStore, FrameError, FrameIssue, FrameType, ProbeResult};
use crate::applayer::*;
use crate::conf::conf_get;
use crate::core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_TCP, IPPROTO_UDP};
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

static mut C37118_MAX_TX: usize = 256;

/// The number of octets kept from data that is not a frame.
const C37118_INVALID_DATA_MAX: usize = 16;

pub(super) static mut ALPROTO_C37118: AppProto = ALPROTO_UNKNOWN;

#[derive(AppLayerFrameType)]
pub enum C37118FrameType {
    Pdu,
}

#[derive(AppLayerEvent)]
pub enum C37118Event {
    InvalidSync,
    InvalidFrameSize,
    UnknownFrameType,
    ChecksumMismatch,
    MalformedFrame,
    DataSizeMismatch,
    UnknownCommand,
    TooManyTransactions,
}

impl From<FrameIssue> for C37118Event {
    fn from(issue: FrameIssue) -> Self {
        match issue {
            FrameIssue::ChecksumMismatch => C37118Event::ChecksumMismatch,
            FrameIssue::UnknownFrameType => C37118Event::UnknownFrameType,
            FrameIssue::Malformed => C37118Event::MalformedFrame,
            FrameIssue::DataSizeMismatch => C37118Event::DataSizeMismatch,
            FrameIssue::UnknownCommand => C37118Event::UnknownCommand,
        }
    }
}

pub struct C37118Transaction {
    tx_id: u64,
    pub frame: Option<parser::Frame>,
    /// The first octets of data that could not be read as a frame.
    pub invalid_data: Option<Vec<u8>>,
    tx_data: AppLayerTxData,
}

impl C37118Transaction {
    fn new(direction: Direction) -> C37118Transaction {
        Self {
            tx_id: 0,
            frame: None,
            invalid_data: None,
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }
}

impl Transaction for C37118Transaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

#[derive(Default)]
pub struct C37118State {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<C37118Transaction>,
    /// The configurations of the streams, to read their data frames.
    configs: ConfigStore,
    request_gap: bool,
    response_gap: bool,
}

impl State<C37118Transaction> for C37118State {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&C37118Transaction> {
        self.transactions.get(index)
    }
}

impl C37118State {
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

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&C37118Transaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    fn new_tx(&mut self, direction: Direction) -> C37118Transaction {
        let mut tx = C37118Transaction::new(direction);
        self.tx_id += 1;
        tx.tx_id = self.tx_id;
        tx
    }

    /// Queue a transaction. Returns false once too many are queued.
    fn push_tx(&mut self, mut tx: C37118Transaction) -> bool {
        let full = self.transactions.len() >= unsafe { C37118_MAX_TX };
        if full {
            tx.tx_data.set_event(C37118Event::TooManyTransactions as u8);
        }
        self.transactions.push_back(tx);
        !full
    }

    /// Queue a transaction for data that is not a frame.
    fn push_invalid(&mut self, direction: Direction, data: &[u8], event: C37118Event) {
        let mut tx = self.new_tx(direction);
        tx.tx_data.set_event(event as u8);
        let keep = std::cmp::min(data.len(), C37118_INVALID_DATA_MAX);
        tx.invalid_data = Some(data[..keep].to_vec());
        self.push_tx(tx);
    }

    fn handle_frame(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, frame: &[u8], direction: Direction,
    ) -> bool {
        let _pdu = Frame::new(
            flow,
            stream_slice,
            frame,
            frame.len() as i64,
            C37118FrameType::Pdu as u8,
            None,
        );
        let mut tx = self.new_tx(direction);
        if let Some((parsed, issues)) = parser::parse_frame(frame, &self.configs) {
            for issue in issues {
                tx.tx_data.set_event(C37118Event::from(issue) as u8);
            }
            if let Body::Config(config) = &parsed.body {
                let frame_type = parsed.header.frame_type();
                if frame_type == Some(FrameType::Cfg2) || frame_type == Some(FrameType::Cfg3) {
                    self.configs.update(parsed.header.idcode, config.clone());
                }
            }
            tx.frame = Some(parsed);
        }
        self.push_tx(tx)
    }

    /// Parse the frames of a TCP stream, or of a UDP datagram.
    fn parse(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, direction: Direction, udp: bool,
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
            // Look for the next plausible frame after the gap.
            match (0..input.len()).find(|&n| parser::probe(&input[n..]) == ProbeResult::Match) {
                Some(n) => {
                    start = &input[n..];
                    *gap = false;
                }
                None => return AppLayerResult::ok(),
            }
        }

        while !start.is_empty() {
            match parser::split_frame(start) {
                Ok((rem, frame)) => {
                    if !self.handle_frame(flow, stream_slice, frame, direction) {
                        return AppLayerResult::err();
                    }
                    start = rem;
                }
                Err(FrameError::Incomplete(needed)) if !udp => {
                    let consumed = input.len() - start.len();
                    return AppLayerResult::incomplete(consumed as u32, needed as u32);
                }
                Err(error) => {
                    let event = if error == FrameError::InvalidSync {
                        C37118Event::InvalidSync
                    } else {
                        C37118Event::InvalidFrameSize
                    };
                    self.push_invalid(direction, start, event);
                    if udp {
                        // The next datagram may be a whole frame again.
                        return AppLayerResult::ok();
                    }
                    // The stream is out of step with the framing.
                    return AppLayerResult::err();
                }
            }
        }

        AppLayerResult::ok()
    }
}

// C exports.

unsafe extern "C" fn c37118_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() || input_len == 0 {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);
    match parser::probe(slice) {
        ProbeResult::Match => ALPROTO_C37118,
        ProbeResult::NoMatch => ALPROTO_FAILED,
        ProbeResult::NeedMore => ALPROTO_UNKNOWN,
    }
}

extern "C" fn c37118_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = C37118State::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut c_void;
}

unsafe extern "C" fn c37118_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut C37118State));
}

unsafe extern "C" fn c37118_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, C37118State);
    state.free_tx(tx_id);
}

unsafe fn parse_tcp(
    flow: *mut Flow, state: *mut c_void, stream_slice: StreamSlice, direction: Direction,
) -> AppLayerResult {
    let state = cast_pointer!(state, C37118State);
    if stream_slice.is_gap() {
        match direction {
            Direction::ToServer => state.request_gap = true,
            Direction::ToClient => state.response_gap = true,
        }
        return AppLayerResult::ok();
    }
    state.parse(flow, &stream_slice, direction, false)
}

unsafe extern "C" fn c37118_parse_request_tcp(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    parse_tcp(flow, state, stream_slice, Direction::ToServer)
}

unsafe extern "C" fn c37118_parse_response_tcp(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    parse_tcp(flow, state, stream_slice, Direction::ToClient)
}

unsafe extern "C" fn c37118_parse_request_udp(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, C37118State);
    state.parse(flow, &stream_slice, Direction::ToServer, true)
}

unsafe extern "C" fn c37118_parse_response_udp(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, C37118State);
    state.parse(flow, &stream_slice, Direction::ToClient, true)
}

unsafe extern "C" fn c37118_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, C37118State);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn c37118_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, C37118State);
    state.tx_id
}

unsafe extern "C" fn c37118_tx_get_alstate_progress(_tx: *mut c_void, _direction: u8) -> c_int {
    // A transaction is one frame, complete as soon as it is parsed.
    1
}

export_tx_data_get!(c37118_get_tx_data, C37118Transaction);
export_state_data_get!(c37118_get_state_data, C37118State);

const PARSER_NAME: &[u8] = b"c37118\0";

/// Register the parser for one transport. Returns false when it is not
/// enabled.
unsafe fn register(parser: &RustParser, proto: &str) -> bool {
    let ip_proto_str = CString::new(proto).unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) == 0 {
        SCLogDebug!(
            "Protocol detector and parser disabled for C37.118 over {}.",
            proto
        );
        return false;
    }
    let alproto = applayer_register_protocol_detection(parser, 1);
    ALPROTO_C37118 = alproto;
    if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let _ = AppLayerRegisterParser(parser, alproto);
    }
    SCAppLayerParserRegisterLogger(parser.ipproto, ALPROTO_C37118);
    true
}

#[no_mangle]
pub unsafe extern "C" fn SCRegisterC37118Parser() {
    // C37.118.2 names TCP 4712 and UDP 4713; UDP 4712 is common too.
    let tcp_port = CString::new("[4712]").unwrap();
    let udp_port = CString::new("[4712,4713]").unwrap();
    let mut parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: tcp_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(c37118_probing_parser),
        probe_tc: Some(c37118_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: c37118_state_new,
        state_free: c37118_state_free,
        tx_free: c37118_state_tx_free,
        parse_ts: c37118_parse_request_tcp,
        parse_tc: c37118_parse_response_tcp,
        get_tx_count: c37118_state_get_tx_count,
        get_tx: c37118_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: c37118_tx_get_alstate_progress,
        get_eventinfo: Some(C37118Event::get_event_info),
        get_eventinfo_byid: Some(C37118Event::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(state_get_tx_iterator::<C37118State, C37118Transaction>),
        get_tx_data: c37118_get_tx_data,
        get_state_data: c37118_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(C37118FrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(C37118FrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };
    let tcp = register(&parser, "tcp");

    parser.default_port = udp_port.as_ptr();
    parser.ipproto = IPPROTO_UDP;
    parser.parse_ts = c37118_parse_request_udp;
    parser.parse_tc = c37118_parse_response_udp;
    parser.flags = 0;
    let udp = register(&parser, "udp");

    if tcp || udp {
        if let Some(val) = conf_get("app-layer.protocols.c37118.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                C37118_MAX_TX = v;
            } else {
                SCLogError!("Invalid value for c37118.max-tx");
            }
        }
        SCLogDebug!("Rust c37118 parser registered.");
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::c37118::parser::tests::{cfg2_annex_d, data_annex_d, CMD_CFG2};

    fn slice(data: &[u8]) -> StreamSlice {
        StreamSlice::from_slice(data, 0, 0)
    }

    #[test]
    fn test_parse_split_frames() {
        let mut state = C37118State::new();
        let mut stream = CMD_CFG2.to_vec();
        let cfg = cfg2_annex_d();
        stream.extend_from_slice(&cfg[..20]);
        let r = state.parse(
            std::ptr::null_mut(),
            &slice(&stream),
            Direction::ToServer,
            false,
        );
        assert_eq!(r, AppLayerResult::incomplete(18, cfg.len() as u32));
        assert_eq!(state.transactions.len(), 1);

        let mut stream = cfg.clone();
        stream.extend_from_slice(&data_annex_d());
        let r = state.parse(
            std::ptr::null_mut(),
            &slice(&stream),
            Direction::ToClient,
            false,
        );
        assert_eq!(r, AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 3);
        let data = state.transactions[2].frame.as_ref().unwrap();
        match &data.body {
            Body::Data(d) => assert!(d.pmus.is_some()),
            _ => panic!("not a data frame"),
        }
    }

    #[test]
    fn test_parse_invalid_tcp_and_udp() {
        let junk = [0x16, 0x03, 0x01, 0x00, 0x05];
        let mut state = C37118State::new();
        let r = state.parse(
            std::ptr::null_mut(),
            &slice(&junk),
            Direction::ToServer,
            false,
        );
        assert_eq!(r, AppLayerResult::err());
        assert_eq!(
            state.transactions[0].invalid_data.as_deref(),
            Some(&junk[..])
        );

        // Over UDP the flow goes on, and a truncated datagram is an
        // invalid size.
        let mut state = C37118State::new();
        let r = state.parse(
            std::ptr::null_mut(),
            &slice(&junk),
            Direction::ToServer,
            true,
        );
        assert_eq!(r, AppLayerResult::ok());
        let r = state.parse(
            std::ptr::null_mut(),
            &slice(&CMD_CFG2[..10]),
            Direction::ToServer,
            true,
        );
        assert_eq!(r, AppLayerResult::ok());
        let r = state.parse(
            std::ptr::null_mut(),
            &slice(CMD_CFG2),
            Direction::ToServer,
            true,
        );
        assert_eq!(r, AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 3);
        assert!(state.transactions[2].frame.is_some());
    }
}
