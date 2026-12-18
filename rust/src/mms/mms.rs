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

//! MMS application layer over TPKT and COTP. One transaction per COTP
//! connection TPDU, per session connection SPDU with the ACSE APDU and
//! MMS PDU it carries, and per MMS PDU of the data transfer.

use super::ber::{self, CLASS_APPLICATION};
use super::cotp::{self, CotpControl, Tpdu, TpktError};
use super::osi::{self, Acse, PresentationSelectors, SessionKind};
use super::parser::{self, Application, MmsPdu};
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

static mut MMS_MAX_TX: usize = 256;
/// Largest TSDU reassembled from COTP data TPDUs.
static mut MMS_MAX_TSDU_SIZE: usize = 131072;

/// The number of octets kept from data that could not be read.
const MMS_INVALID_DATA_MAX: usize = 16;

pub(super) static mut ALPROTO_MMS: AppProto = ALPROTO_UNKNOWN;

#[derive(AppLayerFrameType)]
pub enum MmsFrameType {
    Tpkt,
    Tpdu,
}

#[derive(AppLayerEvent)]
pub enum MmsEvent {
    InvalidTpkt,
    InvalidTpdu,
    InvalidSpdu,
    InvalidPpdu,
    InvalidPdu,
    MalformedPdu,
    TsduTooLarge,
    TooManyTransactions,
}

pub struct MmsTransaction {
    tx_id: u64,
    pub cotp: Option<CotpControl>,
    pub session: Option<SessionKind>,
    /// Reason of a refuse SPDU.
    pub session_reason: Option<u8>,
    pub presentation: Option<PresentationSelectors>,
    pub acse: Option<Acse>,
    pub pdu: Option<MmsPdu>,
    /// The application of the association, once a PDU has shown it.
    pub application: Option<Application>,
    /// The first octets of data that could not be read.
    pub invalid_data: Option<Vec<u8>>,
    tx_data: AppLayerTxData,
}

impl MmsTransaction {
    fn new(direction: Direction) -> MmsTransaction {
        Self {
            tx_id: 0,
            cotp: None,
            session: None,
            session_reason: None,
            presentation: None,
            acse: None,
            pdu: None,
            application: None,
            invalid_data: None,
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }
}

impl Transaction for MmsTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

/// Reassembly of the TSDU in one direction.
#[derive(Default)]
struct Reassembly {
    buf: Vec<u8>,
    /// Drop data TPDUs up to the end of the TSDU, which was too large.
    skip: bool,
    gap: bool,
}

#[derive(Default)]
pub struct MmsState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<MmsTransaction>,
    to_server: Reassembly,
    to_client: Reassembly,
    application: Option<Application>,
}

impl State<MmsTransaction> for MmsState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&MmsTransaction> {
        self.transactions.get(index)
    }
}

fn invalid_data(data: &[u8]) -> Vec<u8> {
    data[..std::cmp::min(data.len(), MMS_INVALID_DATA_MAX)].to_vec()
}

#[derive(Debug, PartialEq, Eq)]
enum ProbeResult {
    Match,
    NoMatch,
    NeedMore,
}

/// Whether the first octets of a TSDU are those of the session layer
/// of MMS: a connection SPDU, or the give tokens and data transfer
/// SPDUs that start the data of an association.
fn probe_tsdu(d: &[u8]) -> ProbeResult {
    match d.first() {
        None => ProbeResult::NoMatch,
        Some(&osi::SPDU_CONNECT) | Some(&osi::SPDU_ACCEPT) | Some(&osi::SPDU_REFUSE) => {
            ProbeResult::Match
        }
        Some(&osi::SPDU_GIVE_TOKENS_OR_DATA) => {
            if d.len() < 4 {
                return ProbeResult::NoMatch;
            }
            if d[1] == 0 && d[2] == osi::SPDU_GIVE_TOKENS_OR_DATA && d[3] == 0 {
                ProbeResult::Match
            } else {
                ProbeResult::NoMatch
            }
        }
        _ => ProbeResult::NoMatch,
    }
}

/// Walk the TPKTs at the start of a stream: connection TPDUs, then the
/// first data TPDU, whose session SPDU says whether this is MMS. Other
/// protocols over COTP on port 102, such as S7comm, do not start their
/// data with a session SPDU.
fn probe(mut i: &[u8]) -> ProbeResult {
    loop {
        match cotp::split_tpkt(i) {
            Err(TpktError::Invalid) => return ProbeResult::NoMatch,
            Err(TpktError::Incomplete(_)) => return ProbeResult::NeedMore,
            Ok((rem, tpdu)) => match cotp::parse_tpdu(tpdu) {
                Some(Tpdu::Control(CotpControl::ConnectionRequest(_)))
                | Some(Tpdu::Control(CotpControl::ConnectionConfirm(_))) => {
                    i = rem;
                }
                Some(Tpdu::Data { data, .. }) => return probe_tsdu(data),
                _ => return ProbeResult::NoMatch,
            },
        }
    }
}

impl MmsState {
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

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&MmsTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    fn new_tx(&mut self, direction: Direction) -> MmsTransaction {
        let mut tx = MmsTransaction::new(direction);
        self.tx_id += 1;
        tx.tx_id = self.tx_id;
        tx
    }

    /// Queue a transaction. Returns false once too many are queued.
    fn push_tx(&mut self, mut tx: MmsTransaction) -> bool {
        let full = self.transactions.len() >= unsafe { MMS_MAX_TX };
        if full {
            tx.tx_data.set_event(MmsEvent::TooManyTransactions as u8);
        }
        self.transactions.push_back(tx);
        !full
    }

    /// Queue a transaction that reports an event about data that could
    /// not be read.
    fn push_event(&mut self, direction: Direction, event: MmsEvent, data: &[u8]) -> bool {
        let mut tx = self.new_tx(direction);
        tx.tx_data.set_event(event as u8);
        tx.invalid_data = Some(invalid_data(data));
        self.push_tx(tx)
    }

    fn reassembly(&mut self, direction: Direction) -> &mut Reassembly {
        match direction {
            Direction::ToServer => &mut self.to_server,
            Direction::ToClient => &mut self.to_client,
        }
    }

    /// Fill a transaction with a MMS PDU, and note the application of
    /// the association.
    fn set_pdu(&mut self, tx: &mut MmsTransaction, pdu: MmsPdu) {
        if pdu.malformed {
            tx.tx_data.set_event(MmsEvent::MalformedPdu as u8);
        }
        if let Some(app) = pdu.application() {
            self.application = Some(app);
        }
        tx.application = self.application;
        tx.pdu = Some(pdu);
    }

    /// Handle a presentation data value of the data transfer: a MMS PDU.
    fn handle_pdv(&mut self, value: &[u8], direction: Direction) -> bool {
        let mut tx = self.new_tx(direction);
        match ber::parse(value) {
            Ok((_, t)) if parser::is_mms_pdu(&t) => {
                if let Some(pdu) = parser::parse_mms_pdu(value) {
                    self.set_pdu(&mut tx, pdu);
                } else {
                    tx.tx_data.set_event(MmsEvent::InvalidPdu as u8);
                    tx.invalid_data = Some(invalid_data(value));
                }
            }
            Ok((_, t)) if t.tag.class == CLASS_APPLICATION => match osi::parse_acse(&t) {
                Some((acse, _)) => tx.acse = Some(acse),
                None => {
                    tx.tx_data.set_event(MmsEvent::InvalidPdu as u8);
                    tx.invalid_data = Some(invalid_data(value));
                }
            },
            _ => {
                tx.tx_data.set_event(MmsEvent::InvalidPdu as u8);
                tx.invalid_data = Some(invalid_data(value));
            }
        }
        self.push_tx(tx)
    }

    /// Handle a whole TSDU: the session SPDU and what it carries.
    fn handle_tsdu(&mut self, tsdu: &[u8], direction: Direction) -> bool {
        let Some(spdu) = osi::parse_spdu(tsdu) else {
            return self.push_event(direction, MmsEvent::InvalidSpdu, tsdu);
        };
        let Some((pdvs, selectors)) = osi::parse_ppdu(spdu.user_data) else {
            let mut tx = self.new_tx(direction);
            if spdu.kind != SessionKind::Data {
                tx.session = Some(spdu.kind);
            }
            tx.tx_data.set_event(MmsEvent::InvalidPpdu as u8);
            tx.invalid_data = Some(invalid_data(spdu.user_data));
            return self.push_tx(tx);
        };
        if spdu.kind == SessionKind::Data {
            for pdv in pdvs {
                if !self.handle_pdv(pdv.value, direction) {
                    return false;
                }
            }
            return true;
        }
        // A connection SPDU: the ACSE APDU and the MMS PDU inside it.
        let mut tx = self.new_tx(direction);
        tx.session = Some(spdu.kind);
        tx.session_reason = spdu.reason;
        if matches!(spdu.kind, SessionKind::Connect | SessionKind::Accept) {
            tx.presentation = Some(selectors);
        }
        if let Some(pdv) = pdvs.first() {
            let acse = ber::parse(pdv.value)
                .ok()
                .and_then(|(_, t)| osi::parse_acse(&t));
            match acse {
                Some((acse, info)) => {
                    tx.acse = Some(acse);
                    if let Some(info) = info {
                        match parser::parse_mms_pdu(info) {
                            Some(pdu) => self.set_pdu(&mut tx, pdu),
                            None => {
                                tx.tx_data.set_event(MmsEvent::InvalidPdu as u8);
                                tx.invalid_data = Some(invalid_data(info));
                            }
                        }
                    }
                }
                None => {
                    tx.tx_data.set_event(MmsEvent::InvalidPpdu as u8);
                    tx.invalid_data = Some(invalid_data(pdv.value));
                }
            }
        }
        self.push_tx(tx)
    }

    /// Handle one TPDU. Returns false when parsing must stop.
    fn handle_tpdu(&mut self, tpdu: &[u8], direction: Direction) -> bool {
        match cotp::parse_tpdu(tpdu) {
            None => self.push_event(direction, MmsEvent::InvalidTpdu, tpdu),
            Some(Tpdu::Control(c)) => {
                let r = self.reassembly(direction);
                r.buf.clear();
                r.skip = false;
                let mut tx = self.new_tx(direction);
                tx.cotp = Some(c);
                self.push_tx(tx)
            }
            Some(Tpdu::Data { eot, data }) => {
                let max = unsafe { MMS_MAX_TSDU_SIZE };
                let r = self.reassembly(direction);
                if r.skip {
                    r.skip = !eot;
                    return true;
                }
                if r.buf.len() + data.len() > max {
                    let start = invalid_data(if r.buf.is_empty() { data } else { &r.buf });
                    r.buf.clear();
                    r.skip = !eot;
                    return self.push_event(direction, MmsEvent::TsduTooLarge, &start);
                }
                if !eot {
                    r.buf.extend_from_slice(data);
                    return true;
                }
                if r.buf.is_empty() {
                    return self.handle_tsdu(data, direction);
                }
                let mut tsdu = std::mem::take(&mut r.buf);
                tsdu.extend_from_slice(data);
                self.handle_tsdu(&tsdu, direction)
            }
            Some(Tpdu::Other { .. }) => true,
        }
    }

    fn parse(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, direction: Direction,
    ) -> AppLayerResult {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        let mut start = input;
        let r = self.reassembly(direction);
        if r.gap {
            // The TSDU being reassembled lost data: look for the next
            // TPKT and start over from there.
            match (0..input.len()).find(|&n| cotp::tpkt_plausible(&input[n..])) {
                Some(n) => {
                    start = &input[n..];
                    r.gap = false;
                    r.buf.clear();
                    r.skip = false;
                }
                None => return AppLayerResult::ok(),
            }
        }

        while !start.is_empty() {
            match cotp::split_tpkt(start) {
                Ok((rem, tpdu)) => {
                    let tpkt_len = start.len() - rem.len();
                    let _tpkt = Frame::new(
                        flow,
                        stream_slice,
                        start,
                        tpkt_len as i64,
                        MmsFrameType::Tpkt as u8,
                        None,
                    );
                    let _tpdu = Frame::new(
                        flow,
                        stream_slice,
                        tpdu,
                        tpdu.len() as i64,
                        MmsFrameType::Tpdu as u8,
                        None,
                    );
                    if !self.handle_tpdu(tpdu, direction) {
                        return AppLayerResult::err();
                    }
                    start = rem;
                }
                Err(TpktError::Incomplete(needed)) => {
                    let consumed = input.len() - start.len();
                    return AppLayerResult::incomplete(consumed as u32, needed as u32);
                }
                Err(TpktError::Invalid) => {
                    // Out of step with the TPKT framing: stop parsing the
                    // stream.
                    self.push_event(direction, MmsEvent::InvalidTpkt, start);
                    return AppLayerResult::err();
                }
            }
        }

        AppLayerResult::ok()
    }
}

// C exports.

unsafe extern "C" fn mms_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() || input_len == 0 {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);
    match probe(slice) {
        ProbeResult::Match => ALPROTO_MMS,
        ProbeResult::NoMatch => ALPROTO_FAILED,
        ProbeResult::NeedMore => ALPROTO_UNKNOWN,
    }
}

extern "C" fn mms_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = MmsState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut c_void;
}

unsafe extern "C" fn mms_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut MmsState));
}

unsafe extern "C" fn mms_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, MmsState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn mms_parse_request(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, MmsState);
    if stream_slice.is_gap() {
        state.to_server.gap = true;
        return AppLayerResult::ok();
    }
    state.parse(flow, &stream_slice, Direction::ToServer)
}

unsafe extern "C" fn mms_parse_response(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, MmsState);
    if stream_slice.is_gap() {
        state.to_client.gap = true;
        return AppLayerResult::ok();
    }
    state.parse(flow, &stream_slice, Direction::ToClient)
}

unsafe extern "C" fn mms_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, MmsState);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn mms_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, MmsState);
    state.tx_id
}

unsafe extern "C" fn mms_tx_get_alstate_progress(_tx: *mut c_void, _direction: u8) -> c_int {
    // A transaction is complete as soon as it is parsed.
    1
}

export_tx_data_get!(mms_get_tx_data, MmsTransaction);
export_state_data_get!(mms_get_state_data, MmsState);

const PARSER_NAME: &[u8] = b"mms\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterMmsParser() {
    let default_port = CString::new("[102]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(mms_probing_parser),
        probe_tc: Some(mms_probing_parser),
        min_depth: 0,
        max_depth: 2048,
        state_new: mms_state_new,
        state_free: mms_state_free,
        tx_free: mms_state_tx_free,
        parse_ts: mms_parse_request,
        parse_tc: mms_parse_response,
        get_tx_count: mms_state_get_tx_count,
        get_tx: mms_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: mms_tx_get_alstate_progress,
        get_eventinfo: Some(MmsEvent::get_event_info),
        get_eventinfo_byid: Some(MmsEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(state_get_tx_iterator::<MmsState, MmsTransaction>),
        get_tx_data: mms_get_tx_data,
        get_state_data: mms_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(MmsFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(MmsFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_MMS = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.mms.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                MMS_MAX_TX = v;
            } else {
                SCLogError!("Invalid value for mms.max-tx");
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.mms.max-tsdu-size") {
            if let Ok(v) = val.parse::<usize>() {
                MMS_MAX_TSDU_SIZE = v;
            } else {
                SCLogError!("Invalid value for mms.max-tsdu-size");
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_MMS);
        SCLogDebug!("Rust mms parser registered.");
    } else {
        SCLogDebug!("Protocol detector and parser disabled for MMS.");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mms::osi::tests::{aarq, cp, tlv, user_data};
    use crate::mms::parser::tests::write_operate;
    use crate::mms::parser::{ConfirmedService, MmsPduType};

    /// Connection request of class 0.
    pub const CR: &[u8] = &[
        0x03, 0x00, 0x00, 0x16, 0x11, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xc1, 0x02, 0x00, 0x01,
        0xc2, 0x02, 0x00, 0x01, 0xc0, 0x01, 0x0a,
    ];

    /// TPKTs of data TPDUs carrying a TSDU, cut in segments of at most
    /// `seg` octets.
    pub fn dt(tsdu: &[u8], seg: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = tsdu.chunks(seg).collect();
        for (n, c) in chunks.iter().enumerate() {
            let len = 4 + 3 + c.len();
            out.extend_from_slice(&[0x03, 0x00, (len >> 8) as u8, len as u8, 0x02, 0xf0]);
            out.push(if n + 1 == chunks.len() { 0x80 } else { 0x00 });
            out.extend_from_slice(c);
        }
        out
    }

    /// Connect SPDU with an AARQ and an initiate request.
    pub fn connect() -> Vec<u8> {
        let ppdu = cp(&user_data(1, &aarq(&[0xa8, 0x00])));
        let mut params = vec![0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02];
        params.extend_from_slice(&[0xc1, 0xff]);
        params.extend_from_slice(&(ppdu.len() as u16).to_be_bytes());
        params.extend(&ppdu);
        let mut tsdu = vec![osi::SPDU_CONNECT, 0xff];
        tsdu.extend_from_slice(&(params.len() as u16).to_be_bytes());
        tsdu.extend(&params);
        tsdu
    }

    /// Data transfer TSDU with these MMS PDUs, one PDV each.
    pub fn data(pdus: &[Vec<u8>]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in pdus {
            let mut pdv = tlv(&[0x02], &[3]);
            pdv.extend(tlv(&[0xa0], p));
            list.extend(tlv(&[0x30], &pdv));
        }
        let mut tsdu = vec![0x01, 0x00, 0x01, 0x00];
        tsdu.extend(tlv(&[0x61], &list));
        tsdu
    }

    fn parse(state: &mut MmsState, buf: &[u8]) -> AppLayerResult {
        let slice = StreamSlice::from_slice(buf, 0, 0);
        state.parse(std::ptr::null_mut(), &slice, Direction::ToServer)
    }

    /// The transactions of a stream sent to the server.
    pub fn transactions(buf: &[u8]) -> VecDeque<MmsTransaction> {
        let mut state = MmsState::new();
        parse(&mut state, buf);
        state.transactions
    }

    #[test]
    fn test_probe() {
        assert_eq!(probe(CR), ProbeResult::NeedMore);
        let mut buf = CR.to_vec();
        buf.extend(dt(&connect(), 4096));
        assert_eq!(probe(&buf), ProbeResult::Match);
        assert_eq!(probe(&buf[..30]), ProbeResult::NeedMore);
        // Midstream data transfer.
        assert_eq!(
            probe(&dt(&data(&[write_operate(1)]), 4096)),
            ProbeResult::Match
        );
        // S7comm job after the connection request.
        let mut s7 = CR.to_vec();
        s7.extend(dt(&[0x32, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08], 4096));
        assert_eq!(probe(&s7), ProbeResult::NoMatch);
        assert_eq!(probe(b"GET / HTTP/1.1"), ProbeResult::NoMatch);
    }

    #[test]
    fn test_association() {
        let mut state = MmsState::new();
        let mut buf = CR.to_vec();
        buf.extend(dt(&connect(), 4096));
        buf.extend(dt(&data(&[write_operate(7), write_operate(8)]), 4096));
        assert_eq!(parse(&mut state, &buf), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 4);
        assert!(matches!(
            state.transactions[0].cotp,
            Some(CotpControl::ConnectionRequest(_))
        ));
        let tx = &state.transactions[1];
        assert_eq!(tx.session, Some(SessionKind::Connect));
        assert_eq!(tx.acse.as_ref().unwrap().kind, osi::AcseKind::Aarq);
        assert_eq!(
            tx.pdu.as_ref().unwrap().pdu_type,
            MmsPduType::InitiateRequest
        );
        assert_eq!(tx.application, None);
        let tx = &state.transactions[3];
        let pdu = tx.pdu.as_ref().unwrap();
        assert_eq!(pdu.confirmed_service, Some(ConfirmedService::Write));
        assert_eq!(pdu.invoke_id, Some(8));
        assert_eq!(tx.application, Some(Application::Iec61850));
    }

    #[test]
    fn test_segments() {
        // The TSDU in 16 octet data TPDUs, fed one octet at a time.
        let buf = dt(&data(&[write_operate(9)]), 16);
        let mut state = MmsState::new();
        // As the stream engine does: keep what was not consumed, and
        // call again once the needed octets are there.
        let mut pending: Vec<u8> = Vec::new();
        let mut needed = 0;
        for b in &buf {
            pending.push(*b);
            if pending.len() < needed {
                continue;
            }
            let r = parse(&mut state, &pending);
            if r.is_incomplete() {
                pending.drain(..r.consumed as usize);
                needed = r.needed as usize;
            } else {
                assert!(r.is_ok());
                pending.clear();
                needed = 0;
            }
        }
        assert_eq!(state.transactions.len(), 1);
        let pdu = state.transactions[0].pdu.as_ref().unwrap();
        assert_eq!(pdu.invoke_id, Some(9));
    }

    #[test]
    fn test_too_large() {
        let mut state = MmsState::new();
        let big = data(&[tlv(&[0xa0], &vec![0u8; 140000])]);
        let mut buf = dt(&big, 8000);
        buf.extend(dt(&data(&[write_operate(3)]), 4096));
        assert_eq!(parse(&mut state, &buf), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions[0].pdu.is_none());
        assert_eq!(
            state.transactions[1].pdu.as_ref().unwrap().invoke_id,
            Some(3)
        );
    }

    #[test]
    fn test_invalid() {
        let mut state = MmsState::new();
        let mut buf = dt(&[0x63, 0x00], 4096);
        buf.extend(dt(&data(&[vec![0x30, 0x00]]), 4096));
        buf.extend_from_slice(b"GET / HTTP/1.1\r\n");
        assert_eq!(parse(&mut state, &buf), AppLayerResult::err());
        assert_eq!(state.transactions.len(), 3);
    }

    #[test]
    fn test_gap() {
        let mut state = MmsState::new();
        state.to_server.gap = true;
        state.to_server.buf = vec![1, 2, 3];
        let mut buf = vec![0x00, 0x03, 0x00];
        buf.extend(dt(&data(&[write_operate(4)]), 4096));
        assert_eq!(parse(&mut state, &buf), AppLayerResult::ok());
        assert!(!state.to_server.gap);
        assert_eq!(state.transactions.len(), 1);
    }
}
