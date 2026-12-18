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

//! R-GOOSE and R-SV application layers, over UDP: one transaction per
//! message. The two protocols share this code; a flow is one or the
//! other by the SPDU identifier of its first message.

use super::parser::{
    self, Issue, ParseError, Spdu, APDU_GOOSE, APDU_SV, SPDU_ID_GOOSE, SPDU_ID_SV,
};
use crate::applayer::*;
use crate::conf::conf_get;
use crate::core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_UDP};
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::Frame;
use crate::goose::parser::parse_pdu as parse_goose_pdu;
use crate::sv::parser::{parse_pdu as parse_sv_pdu, SvAsduIter};
use std;
use std::collections::VecDeque;
use std::ffi::CString;
use std::ops::Range;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerProtoDetectConfProtoDetectionEnabled,
};

pub(super) static mut ALPROTO_RGOOSE: AppProto = ALPROTO_UNKNOWN;
pub(super) static mut ALPROTO_RSV: AppProto = ALPROTO_UNKNOWN;

static mut RGOOSE_MAX_TX: usize = 256;
static mut RSV_MAX_TX: usize = 256;

/// The number of octets kept from a message that could not be read.
const INVALID_DATA_MAX: usize = 16;

/// The number of Sampled Values ASDUs kept for a message.
const MAX_SV_ASDUS: usize = 256;

#[derive(AppLayerFrameType)]
pub enum RoutableFrameType {
    Pdu,
}

#[derive(AppLayerEvent, Debug, PartialEq, Eq)]
pub enum RoutableEvent {
    InvalidTransportHeader,
    InvalidSessionHeader,
    UnexpectedSpduId,
    UnsupportedVersion,
    InvalidPayloadLength,
    InvalidPayload,
    TooManyTransactions,
}

/// The svID and smpCnt of a Sampled Values ASDU, for the keywords.
/// The fields of a GOOSE APDU that rules match on, as ranges of the
/// message.
pub struct GooseApduRef {
    pub gocbref: Range<usize>,
    pub datset: Range<usize>,
    pub goid: Option<Range<usize>>,
    pub stnum: u32,
    pub sqnum: u32,
}

/// The fields of a Sampled Values ASDU that rules match on.
pub struct SvAsduRef {
    pub svid: Range<usize>,
    pub smpcnt: u16,
}

/// The range of `part`, a slice of `data`, in `data`.
fn range_in(data: &[u8], part: &[u8]) -> Range<usize> {
    let start = part.as_ptr() as usize - data.as_ptr() as usize;
    start..start + part.len()
}

pub struct RoutableTransaction {
    tx_id: u64,
    /// The message, when it could be read.
    pub data: Vec<u8>,
    pub spdu: Option<Spdu>,
    /// The GOOSE APDUs of the message that could be read, in order.
    pub goose_apdus: Vec<GooseApduRef>,
    /// The Sampled Values ASDUs of the message, in order.
    pub sv_asdus: Vec<SvAsduRef>,
    /// The first octets of a message that could not be read.
    pub invalid_data: Option<Vec<u8>>,
    tx_data: AppLayerTxData,
}

impl RoutableTransaction {
    fn new(direction: Direction) -> RoutableTransaction {
        Self {
            tx_id: 0,
            data: Vec::new(),
            spdu: None,
            goose_apdus: Vec::new(),
            sv_asdus: Vec::new(),
            invalid_data: None,
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }

    /// The APDUs of the message.
    pub fn apdus(&self) -> &[parser::Apdu] {
        match self.spdu.as_ref().and_then(|s| s.session.as_ref()) {
            Some(session) => &session.apdus,
            None => &[],
        }
    }

    /// Index the fields of the GOOSE APDUs and Sampled Values ASDUs
    /// that rules match on.
    fn index_apdus(&mut self) {
        let data = &self.data;
        let mut goose = Vec::new();
        let mut asdus = Vec::new();
        for apdu in self.apdus() {
            let content = &data[apdu.range.clone()];
            match apdu.apdu_type {
                APDU_GOOSE => {
                    if let Ok((_, pdu)) = parse_goose_pdu(content) {
                        goose.push(GooseApduRef {
                            gocbref: range_in(data, pdu.gocbref),
                            datset: range_in(data, pdu.datset),
                            goid: pdu.goid.map(|g| range_in(data, g)),
                            stnum: pdu.stnum,
                            sqnum: pdu.sqnum,
                        });
                    }
                }
                APDU_SV => {
                    let Ok((_, pdu)) = parse_sv_pdu(content) else {
                        continue;
                    };
                    for asdu in SvAsduIter::new(pdu.seq_asdu).map_while(Result::ok) {
                        if asdus.len() == MAX_SV_ASDUS {
                            break;
                        }
                        asdus.push(SvAsduRef {
                            svid: range_in(data, asdu.svid),
                            smpcnt: asdu.smpcnt,
                        });
                    }
                }
                _ => {}
            }
        }
        self.goose_apdus = goose;
        self.sv_asdus = asdus;
    }
}

impl Transaction for RoutableTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

pub struct RoutableState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<RoutableTransaction>,
    /// The SPDU identifier of the protocol of the flow.
    spdu_id: u8,
    max_tx: usize,
}

impl State<RoutableTransaction> for RoutableState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&RoutableTransaction> {
        self.transactions.get(index)
    }
}

impl RoutableState {
    pub fn new(spdu_id: u8, max_tx: usize) -> Self {
        Self {
            state_data: AppLayerStateData::default(),
            tx_id: 0,
            transactions: VecDeque::new(),
            spdu_id,
            max_tx,
        }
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

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&RoutableTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    /// Read one message into a new transaction. Returns false once too
    /// many transactions are queued.
    fn parse(&mut self, flow: *mut Flow, stream_slice: &StreamSlice, direction: Direction) -> bool {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return true;
        }
        let _pdu = Frame::new(
            flow,
            stream_slice,
            input,
            input.len() as i64,
            RoutableFrameType::Pdu as u8,
            None,
        );
        let mut tx = RoutableTransaction::new(direction);
        self.tx_id += 1;
        tx.tx_id = self.tx_id;
        let result = parser::parse_spdu(input);
        for event in events(&result, self.spdu_id) {
            tx.tx_data.set_event(event as u8);
        }
        match result {
            Ok((spdu, _)) => {
                tx.data = input.to_vec();
                tx.spdu = Some(spdu);
                tx.index_apdus();
            }
            Err(_) => {
                let keep = std::cmp::min(input.len(), INVALID_DATA_MAX);
                tx.invalid_data = Some(input[..keep].to_vec());
            }
        }
        let full = self.transactions.len() >= self.max_tx;
        if full {
            tx.tx_data
                .set_event(RoutableEvent::TooManyTransactions as u8);
        }
        self.transactions.push_back(tx);
        !full
    }
}

/// The events of a message, on a flow of the protocol of `spdu_id`.
fn events(result: &Result<(Spdu, Vec<Issue>), ParseError>, spdu_id: u8) -> Vec<RoutableEvent> {
    match result {
        Ok((spdu, issues)) => {
            let mut events = Vec::new();
            if spdu.spdu_id != spdu_id {
                events.push(RoutableEvent::UnexpectedSpduId);
            }
            events.extend(issues.iter().map(|issue| match issue {
                Issue::TruncatedHeader => RoutableEvent::InvalidSessionHeader,
                Issue::UnsupportedVersion => RoutableEvent::UnsupportedVersion,
                Issue::InvalidPayloadLength => RoutableEvent::InvalidPayloadLength,
                Issue::InvalidPayload => RoutableEvent::InvalidPayload,
            }));
            events
        }
        Err(ParseError::InvalidTransportHeader) => vec![RoutableEvent::InvalidTransportHeader],
        Err(ParseError::InvalidSessionHeader) => vec![RoutableEvent::InvalidSessionHeader],
    }
}

// C exports.

unsafe fn probe(input: *const u8, input_len: u32, spdu_id: u8, alproto: AppProto) -> AppProto {
    if input.is_null() || input_len == 0 {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);
    match parser::probe(slice) {
        Some(id) if id == spdu_id => alproto,
        _ => ALPROTO_FAILED,
    }
}

unsafe extern "C" fn rgoose_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    probe(input, input_len, SPDU_ID_GOOSE, ALPROTO_RGOOSE)
}

unsafe extern "C" fn rsv_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    probe(input, input_len, SPDU_ID_SV, ALPROTO_RSV)
}

extern "C" fn rgoose_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = RoutableState::new(SPDU_ID_GOOSE, unsafe { RGOOSE_MAX_TX });
    Box::into_raw(Box::new(state)) as *mut c_void
}

extern "C" fn rsv_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = RoutableState::new(SPDU_ID_SV, unsafe { RSV_MAX_TX });
    Box::into_raw(Box::new(state)) as *mut c_void
}

unsafe extern "C" fn routable_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut RoutableState));
}

unsafe extern "C" fn routable_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, RoutableState);
    state.free_tx(tx_id);
}

unsafe fn parse(
    flow: *mut Flow, state: *mut c_void, stream_slice: StreamSlice, direction: Direction,
) -> AppLayerResult {
    let state = cast_pointer!(state, RoutableState);
    if state.parse(flow, &stream_slice, direction) {
        AppLayerResult::ok()
    } else {
        AppLayerResult::err()
    }
}

unsafe extern "C" fn routable_parse_request(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    parse(flow, state, stream_slice, Direction::ToServer)
}

unsafe extern "C" fn routable_parse_response(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    parse(flow, state, stream_slice, Direction::ToClient)
}

unsafe extern "C" fn routable_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, RoutableState);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn routable_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, RoutableState);
    state.tx_id
}

unsafe extern "C" fn routable_tx_get_alstate_progress(_tx: *mut c_void, _direction: u8) -> c_int {
    // A transaction is one message, complete as soon as it is parsed.
    1
}

export_tx_data_get!(routable_get_tx_data, RoutableTransaction);
export_state_data_get!(routable_get_state_data, RoutableState);

/// Register the parser of one protocol. Returns its AppProto, or None
/// when it is not enabled.
unsafe fn register(
    name: &'static [u8], probe: ProbeFn, state_new: StateAllocFn, max_tx: *mut usize,
) -> Option<AppProto> {
    // IEC 61850-90-5 uses UDP port 102.
    let port = CString::new("[102]").unwrap();
    let parser = RustParser {
        name: name.as_ptr() as *const c_char,
        default_port: port.as_ptr(),
        ipproto: IPPROTO_UDP,
        probe_ts: Some(probe),
        probe_tc: Some(probe),
        min_depth: 0,
        max_depth: 16,
        state_new,
        state_free: routable_state_free,
        tx_free: routable_state_tx_free,
        parse_ts: routable_parse_request,
        parse_tc: routable_parse_response,
        get_tx_count: routable_state_get_tx_count,
        get_tx: routable_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: routable_tx_get_alstate_progress,
        get_eventinfo: Some(RoutableEvent::get_event_info),
        get_eventinfo_byid: Some(RoutableEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(state_get_tx_iterator::<RoutableState, RoutableTransaction>),
        get_tx_data: routable_get_tx_data,
        get_state_data: routable_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: Some(RoutableFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(RoutableFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };
    let ip_proto_str = CString::new("udp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) == 0 {
        return None;
    }
    let alproto = applayer_register_protocol_detection(&parser, 1);
    if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let _ = AppLayerRegisterParser(&parser, alproto);
    }
    SCAppLayerParserRegisterLogger(IPPROTO_UDP, alproto);
    let proto = std::str::from_utf8(&name[..name.len() - 1]).unwrap();
    if let Some(val) = conf_get(&format!("app-layer.protocols.{}.max-tx", proto)) {
        match val.parse::<usize>() {
            Ok(v) => *max_tx = v,
            Err(_) => {
                SCLogError!("Invalid value for {}.max-tx", proto);
            }
        }
    }
    Some(alproto)
}

#[no_mangle]
pub unsafe extern "C" fn SCRegisterRoutableParsers() {
    if let Some(alproto) = register(
        b"rgoose\0",
        rgoose_probing_parser,
        rgoose_state_new,
        &raw mut RGOOSE_MAX_TX,
    ) {
        ALPROTO_RGOOSE = alproto;
        SCLogDebug!("Rust rgoose parser registered.");
    }
    if let Some(alproto) = register(
        b"rsv\0",
        rsv_probing_parser,
        rsv_state_new,
        &raw mut RSV_MAX_TX,
    ) {
        ALPROTO_RSV = alproto;
        SCLogDebug!("Rust rsv parser registered.");
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::routable::parser::tests::{element, goose_apdu, message_v2, sv_apdu};
    use crate::routable::parser::{APDU_GOOSE, APDU_SV};

    fn slice(data: &[u8]) -> StreamSlice {
        StreamSlice::from_slice(data, 0, 0)
    }

    #[test]
    fn test_parse_messages() {
        let mut state = RoutableState::new(SPDU_ID_SV, 2);
        let mut payload = element(APDU_SV, 0x4001, &sv_apdu(7));
        let len = (payload.len() - 6) as u16;
        payload[4..6].copy_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(&element(APDU_SV, 0x4002, &sv_apdu(8)));
        let m = message_v2(SPDU_ID_SV, &payload, &[]);
        assert!(events(&parser::parse_spdu(&m), SPDU_ID_SV).is_empty());
        assert!(state.parse(std::ptr::null_mut(), &slice(&m), Direction::ToServer));
        let tx = &state.transactions[0];
        assert_eq!(tx.apdus().len(), 2);
        assert_eq!(tx.sv_asdus.len(), 2);
        assert_eq!(tx.sv_asdus[1].smpcnt, 8);
        assert_eq!(
            &tx.data[tx.sv_asdus[0].svid.clone()],
            b"SUB1MU01/LLN0$MS$smv1"
        );

        // A GOOSE message on a Sampled Values flow.
        let m = message_v2(SPDU_ID_GOOSE, &element(APDU_GOOSE, 1, &goose_apdu()), &[]);
        assert_eq!(
            events(&parser::parse_spdu(&m), SPDU_ID_SV),
            vec![RoutableEvent::UnexpectedSpduId]
        );
        assert!(state.parse(std::ptr::null_mut(), &slice(&m), Direction::ToServer));
        let tx = &state.transactions[1];
        assert_eq!(tx.goose_apdus.len(), 1);
        let goose = &tx.goose_apdus[0];
        assert_eq!(&tx.data[goose.gocbref.clone()], b"SUB1PROT/LLN0$GO$gcbTrip");
        assert_eq!(&tx.data[goose.datset.clone()], b"SUB1PROT/LLN0$dsTrip");
        assert_eq!(&tx.data[goose.goid.clone().unwrap()], b"SUB1_TRIP");
        assert_eq!((goose.stnum, goose.sqnum), (2, 0));

        // Junk, kept in part, and one transaction too many.
        let junk = [0x16u8; 40];
        assert_eq!(
            events(&parser::parse_spdu(&junk), SPDU_ID_SV),
            vec![RoutableEvent::InvalidTransportHeader]
        );
        assert!(!state.parse(std::ptr::null_mut(), &slice(&junk), Direction::ToServer));
        let tx = &state.transactions[2];
        assert!(tx.spdu.is_none());
        assert_eq!(tx.invalid_data.as_deref(), Some(&junk[..INVALID_DATA_MAX]));
    }

    #[test]
    fn test_probe() {
        let m = message_v2(SPDU_ID_GOOSE, &element(APDU_GOOSE, 1, &goose_apdu()), &[]);
        let p = m.as_ptr();
        let n = m.len() as u32;
        unsafe {
            assert_eq!(probe(p, n, SPDU_ID_GOOSE, 1000), 1000);
            assert_eq!(probe(p, n, SPDU_ID_SV, 1001), ALPROTO_FAILED);
            assert_eq!(probe(p, 3, SPDU_ID_GOOSE, 1000), ALPROTO_FAILED);
        }
    }
}
