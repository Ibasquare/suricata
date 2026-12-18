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

//! IEEE C37.118.2 synchrophasor frames: framing, checksum and the data,
//! header, configuration and command frames.
//!
//! A data frame can only be read with the configuration of its stream,
//! which a CFG-2 or CFG-3 frame of the same IDCODE gives. The
//! configurations seen on a flow are kept in a [`ConfigStore`].

use crate::detect::EnumString;
use std::collections::VecDeque;
use std::sync::Arc;
use suricata_derive::{EnumStringU16, EnumStringU8};

/// The first octet of every frame.
pub const C37118_SYNC: u8 = 0xaa;
/// SYNC, FRAMESIZE, IDCODE, SOC and FRACSEC.
pub const C37118_HEADER_LEN: usize = 14;
/// The CRC-CCITT that ends every frame.
pub const C37118_CHK_LEN: usize = 2;
/// The smallest frame: the common header and the checksum.
pub const C37118_MIN_FRAME_LEN: usize = C37118_HEADER_LEN + C37118_CHK_LEN;
/// The number of stream configurations kept for a flow.
const C37118_MAX_CONFIGS: usize = 4;

/// The frame types, bits 6-4 of the second SYNC octet. 6 and 7 are
/// reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum FrameType {
    Data = 0,
    Header = 1,
    Cfg1 = 2,
    Cfg2 = 3,
    Command = 4,
    Cfg3 = 5,
}

/// The commands that C37.118.2-2011 Table 15 designates. Codes 0x0100 to
/// 0x0fff are for user designation, the others are reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU16)]
#[repr(u16)]
pub enum Command {
    TransmissionOff = 1,
    TransmissionOn = 2,
    SendHeader = 3,
    SendCfg1 = 4,
    SendCfg2 = 5,
    SendCfg3 = 6,
    ExtendedFrame = 8,
}

/// Whether a command code is one of those left for user designation.
pub fn is_user_command(code: u16) -> bool {
    (0x0100..=0x0fff).contains(&code)
}

/// CRC-CCITT as C37.118.2 Annex B gives it: polynomial 0x1021, initial
/// value 0xffff, no reflection and no final XOR.
pub fn crc_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The frame is not complete: this many octets are needed from its
    /// start.
    Incomplete(usize),
    /// The first octet is not SYNC, or the reserved bit of the second is
    /// set.
    InvalidSync,
    /// FRAMESIZE is smaller than a header and a checksum.
    InvalidSize,
}

/// Split the first frame off `input`, returning the rest and the frame.
pub fn split_frame(input: &[u8]) -> Result<(&[u8], &[u8]), FrameError> {
    if let Some(&b) = input.first() {
        if b != C37118_SYNC {
            return Err(FrameError::InvalidSync);
        }
    }
    if let Some(&b) = input.get(1) {
        if b & 0x80 != 0 {
            return Err(FrameError::InvalidSync);
        }
    }
    if input.len() < 4 {
        return Err(FrameError::Incomplete(4));
    }
    let size = u16::from_be_bytes([input[2], input[3]]) as usize;
    if size < C37118_MIN_FRAME_LEN {
        return Err(FrameError::InvalidSize);
    }
    if input.len() < size {
        return Err(FrameError::Incomplete(size));
    }
    Ok((&input[size..], &input[..size]))
}

/// What the start of a flow says about it being C37.118.
#[derive(Debug, PartialEq, Eq)]
pub enum ProbeResult {
    Match,
    NoMatch,
    NeedMore,
}

/// Check that the input starts with a plausible frame header: SYNC, a
/// frame type that is not reserved, a version and a size that fits the
/// frame type.
pub fn probe(i: &[u8]) -> ProbeResult {
    if i.is_empty() {
        return ProbeResult::NeedMore;
    }
    if i[0] != C37118_SYNC {
        return ProbeResult::NoMatch;
    }
    if i.len() < 2 {
        return ProbeResult::NeedMore;
    }
    let frame_type = (i[1] >> 4) & 0x7;
    if i[1] & 0x80 != 0 || frame_type > FrameType::Cfg3 as u8 || i[1] & 0x0f == 0 {
        return ProbeResult::NoMatch;
    }
    if i.len() < 4 {
        return ProbeResult::NeedMore;
    }
    let size = u16::from_be_bytes([i[2], i[3]]) as usize;
    let min = if frame_type == FrameType::Command as u8 {
        C37118_MIN_FRAME_LEN + 2
    } else {
        C37118_MIN_FRAME_LEN
    };
    if size < min {
        return ProbeResult::NoMatch;
    }
    ProbeResult::Match
}

/// A reader of big-endian fields that never reads past its input.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn remaining(&self) -> usize {
        self.buf.len()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn i16(&mut self) -> Option<i16> {
        self.u16().map(|v| v as i16)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }

    fn f32(&mut self) -> Option<f32> {
        self.u32().map(f32::from_bits)
    }
}

/// The common header of every frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The frame type, bits 6-4 of the second SYNC octet.
    pub frame_type: u8,
    /// The version, bits 3-0 of the second SYNC octet: 1 for
    /// C37.118-2005, 2 for C37.118.2-2011.
    pub version: u8,
    pub size: u16,
    /// The stream source: the PMU or PDC that sends data, or that a
    /// command is for.
    pub idcode: u16,
    pub soc: u32,
    /// The time quality flags in the top octet, the fraction of second in
    /// the others.
    pub fracsec: u32,
}

impl Header {
    pub fn frame_type(&self) -> Option<FrameType> {
        FrameType::from_u(self.frame_type)
    }

    /// The fraction of second, in units of the TIME_BASE of the
    /// configuration.
    pub fn fraction(&self) -> u32 {
        self.fracsec & 0x00ff_ffff
    }

    /// The message time quality, from 0 (locked to UTC) to 0xf (fault).
    pub fn time_quality(&self) -> u8 {
        ((self.fracsec >> 24) & 0x0f) as u8
    }

    /// The leap second flags: direction (1 for a deleted second),
    /// occurred and pending.
    pub fn leap_second(&self) -> (bool, bool, bool) {
        let flags = (self.fracsec >> 24) as u8;
        (flags & 0x40 != 0, flags & 0x20 != 0, flags & 0x10 != 0)
    }
}

fn parse_header(r: &mut Reader) -> Option<Header> {
    let sync = r.u16()?;
    Some(Header {
        frame_type: ((sync >> 4) & 0x7) as u8,
        version: (sync & 0x0f) as u8,
        size: r.u16()?,
        idcode: r.u16()?,
        soc: r.u32()?,
        fracsec: r.u32()?,
    })
}

/// Measurements of a CFG-3 frame that CFG-1 and CFG-2 do not carry.
#[derive(Clone, Debug, PartialEq)]
pub struct Cfg3Details {
    pub global_pmu_id: [u8; 16],
    pub latitude: f32,
    pub longitude: f32,
    pub elevation: f32,
    /// 'M' for measurement, 'P' for protection.
    pub service_class: u8,
    pub window: i32,
    pub group_delay: i32,
}

/// The configuration of one PMU of a stream.
#[derive(Clone, Debug, PartialEq)]
pub struct PmuConfig {
    /// The station name, without its padding.
    pub station: Vec<u8>,
    pub idcode: u16,
    /// Bit 0 polar phasors, 1 floating-point phasors, 2 floating-point
    /// analogs, 3 floating-point frequency and ROCOF.
    pub format: u16,
    pub phasor_names: Vec<Vec<u8>>,
    pub analog_names: Vec<Vec<u8>>,
    /// The number of 16-bit digital status words.
    pub digitals: u16,
    /// 50 or 60 Hz.
    pub nominal_frequency: u16,
    /// The configuration change count.
    pub cfgcnt: u16,
    pub cfg3: Option<Cfg3Details>,
}

impl PmuConfig {
    pub fn polar(&self) -> bool {
        self.format & 0x1 != 0
    }

    pub fn phasors_float(&self) -> bool {
        self.format & 0x2 != 0
    }

    pub fn analogs_float(&self) -> bool {
        self.format & 0x4 != 0
    }

    pub fn frequency_float(&self) -> bool {
        self.format & 0x8 != 0
    }

    /// The size of this PMU's block in a data frame.
    fn data_len(&self) -> usize {
        let phasor = if self.phasors_float() { 8 } else { 4 };
        let freq = if self.frequency_float() { 4 } else { 2 };
        let analog = if self.analogs_float() { 4 } else { 2 };
        2 + self.phasor_names.len() * phasor
            + 2 * freq
            + self.analog_names.len() * analog
            + self.digitals as usize * 2
    }
}

/// The content of a CFG-1, CFG-2 or unfragmented CFG-3 frame.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// The resolution of FRACSEC, in parts of a second.
    pub time_base: u32,
    pub pmus: Vec<PmuConfig>,
    /// Frames per second when positive, seconds per frame when negative.
    pub data_rate: i16,
}

/// Remove the padding of a fixed-size name.
fn trim_name(name: &[u8]) -> Vec<u8> {
    let end = name
        .iter()
        .rposition(|&c| c != b' ' && c != 0)
        .map_or(0, |p| p + 1);
    name[..end].to_vec()
}

fn parse_nominal_frequency(fnom: u16) -> u16 {
    if fnom & 0x1 != 0 {
        50
    } else {
        60
    }
}

/// Parse the body of a CFG-1 or CFG-2 frame: everything between the
/// common header and the checksum.
fn parse_config12(body: &[u8]) -> Option<Config> {
    let mut r = Reader::new(body);
    let time_base = r.u32()? & 0x00ff_ffff;
    let num_pmu = r.u16()?;
    let mut pmus = Vec::new();
    for _ in 0..num_pmu {
        let station = trim_name(r.take(16)?);
        let idcode = r.u16()?;
        let format = r.u16()?;
        let phnmr = r.u16()? as usize;
        let annmr = r.u16()? as usize;
        let dgnmr = r.u16()?;
        // Check the size of the names and units before reading them.
        let names = phnmr + annmr + 16 * dgnmr as usize;
        let units = 4 * (phnmr + annmr + dgnmr as usize);
        if r.remaining() < 16 * names + units + 4 {
            return None;
        }
        let mut phasor_names = Vec::new();
        for _ in 0..phnmr {
            phasor_names.push(trim_name(r.take(16)?));
        }
        let mut analog_names = Vec::new();
        for _ in 0..annmr {
            analog_names.push(trim_name(r.take(16)?));
        }
        // The digital labels and the conversion factors are not kept.
        r.take(16 * 16 * dgnmr as usize)?;
        r.take(units)?;
        let nominal_frequency = parse_nominal_frequency(r.u16()?);
        let cfgcnt = r.u16()?;
        pmus.push(PmuConfig {
            station,
            idcode,
            format,
            phasor_names,
            analog_names,
            digitals: dgnmr,
            nominal_frequency,
            cfgcnt,
            cfg3: None,
        });
    }
    let data_rate = r.i16()?;
    if r.remaining() != 0 {
        return None;
    }
    Some(Config {
        time_base,
        pmus,
        data_rate,
    })
}

/// Read a name of a CFG-3 frame: a length octet and that many octets.
fn take_name(r: &mut Reader) -> Option<Vec<u8>> {
    let len = r.u8()? as usize;
    Some(r.take(len)?.to_vec())
}

/// Parse the body of an unfragmented CFG-3 frame, after CONT_IDX.
fn parse_config3(body: &[u8]) -> Option<Config> {
    let mut r = Reader::new(body);
    let time_base = r.u32()? & 0x00ff_ffff;
    let num_pmu = r.u16()?;
    let mut pmus = Vec::new();
    for _ in 0..num_pmu {
        let station = take_name(&mut r)?;
        let idcode = r.u16()?;
        let mut global_pmu_id = [0u8; 16];
        global_pmu_id.copy_from_slice(r.take(16)?);
        let format = r.u16()?;
        let phnmr = r.u16()? as usize;
        let annmr = r.u16()? as usize;
        let dgnmr = r.u16()?;
        let mut phasor_names = Vec::new();
        for _ in 0..phnmr {
            phasor_names.push(take_name(&mut r)?);
        }
        let mut analog_names = Vec::new();
        for _ in 0..annmr {
            analog_names.push(take_name(&mut r)?);
        }
        for _ in 0..16 * dgnmr as usize {
            take_name(&mut r)?;
        }
        // PHSCALE, ANSCALE and DIGUNIT are not kept.
        r.take(12 * phnmr + 8 * annmr + 4 * dgnmr as usize)?;
        let latitude = r.f32()?;
        let longitude = r.f32()?;
        let elevation = r.f32()?;
        let service_class = r.u8()?;
        let window = r.i32()?;
        let group_delay = r.i32()?;
        let nominal_frequency = parse_nominal_frequency(r.u16()?);
        let cfgcnt = r.u16()?;
        pmus.push(PmuConfig {
            station,
            idcode,
            format,
            phasor_names,
            analog_names,
            digitals: dgnmr,
            nominal_frequency,
            cfgcnt,
            cfg3: Some(Cfg3Details {
                global_pmu_id,
                latitude,
                longitude,
                elevation,
                service_class,
                window,
                group_delay,
            }),
        });
    }
    let data_rate = r.i16()?;
    if r.remaining() != 0 {
        return None;
    }
    Some(Config {
        time_base,
        pmus,
        data_rate,
    })
}

/// A phasor of a data frame: magnitude and angle in polar form, real and
/// imaginary parts in rectangular form. 16-bit integers are kept as
/// sent: the configuration frame gives their scale.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Phasor {
    pub a: f64,
    pub b: f64,
}

/// The measurements of one PMU in a data frame.
#[derive(Clone, Debug, PartialEq)]
pub struct PmuData {
    pub idcode: u16,
    pub stat: u16,
    pub polar: bool,
    pub phasors: Vec<Phasor>,
    /// The frequency, in Hz.
    pub frequency: f64,
    /// The rate of change of frequency, in Hz per second.
    pub rocof: f64,
    /// Analog values: 16-bit integers are kept as sent.
    pub analogs: Vec<f64>,
    pub digitals: Vec<u16>,
}

/// The content of a data frame.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DataFrame {
    /// The STAT word of the first PMU, which does not need the
    /// configuration to be read.
    pub first_stat: Option<u16>,
    /// The measurements of every PMU, when the configuration of the
    /// stream is known and the frame fits it.
    pub pmus: Option<Vec<PmuData>>,
}

impl DataFrame {
    /// The STAT words that are known: every PMU's, or the first one's.
    pub fn stats(&self) -> Vec<u16> {
        match &self.pmus {
            Some(pmus) => pmus.iter().map(|p| p.stat).collect(),
            None => self.first_stat.into_iter().collect(),
        }
    }
}

/// Convert an IEEE single to f64 through its shortest decimal form, so
/// that 0.1 is logged as 0.1 and not as 0.10000000149011612.
pub fn f32_to_f64(v: f32) -> f64 {
    if !v.is_finite() {
        return v as f64;
    }
    v.to_string().parse().unwrap_or(v as f64)
}

fn parse_pmu_data(r: &mut Reader, cfg: &PmuConfig) -> Option<PmuData> {
    let stat = r.u16()?;
    let mut phasors = Vec::new();
    for _ in 0..cfg.phasor_names.len() {
        let phasor = if cfg.phasors_float() {
            Phasor {
                a: f32_to_f64(r.f32()?),
                b: f32_to_f64(r.f32()?),
            }
        } else if cfg.polar() {
            // An unsigned magnitude and an angle in 10^-4 radians.
            Phasor {
                a: r.u16()? as f64,
                b: r.i16()? as f64,
            }
        } else {
            Phasor {
                a: r.i16()? as f64,
                b: r.i16()? as f64,
            }
        };
        phasors.push(phasor);
    }
    // C37.118.2-2011 Table 5: as an integer, FREQ is the deviation from
    // nominal in mHz and DFREQ the ROCOF times 100; as a float, both are
    // the actual values.
    let (frequency, rocof) = if cfg.frequency_float() {
        (f32_to_f64(r.f32()?), f32_to_f64(r.f32()?))
    } else {
        let freq = r.i16()? as f64;
        let dfreq = r.i16()? as f64;
        // Divide whole numbers, so that 59.997 is not 59.997000000000004.
        (
            (cfg.nominal_frequency as f64 * 1000.0 + freq) / 1000.0,
            dfreq / 100.0,
        )
    };
    let mut analogs = Vec::new();
    for _ in 0..cfg.analog_names.len() {
        let v = if cfg.analogs_float() {
            f32_to_f64(r.f32()?)
        } else {
            r.i16()? as f64
        };
        analogs.push(v);
    }
    let mut digitals = Vec::new();
    for _ in 0..cfg.digitals {
        digitals.push(r.u16()?);
    }
    Some(PmuData {
        idcode: cfg.idcode,
        stat,
        polar: cfg.polar(),
        phasors,
        frequency,
        rocof,
        analogs,
        digitals,
    })
}

/// Read the PMU blocks of a data frame with the configuration of its
/// stream. None when the body does not have the size the configuration
/// gives.
fn parse_data(body: &[u8], config: &Config) -> Option<Vec<PmuData>> {
    let expected = config
        .pmus
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.data_len()))?;
    if body.len() != expected {
        return None;
    }
    let mut r = Reader::new(body);
    config
        .pmus
        .iter()
        .map(|cfg| parse_pmu_data(&mut r, cfg))
        .collect()
}

/// The content of a frame, by frame type.
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    Data(DataFrame),
    /// The text of a header frame.
    Header(Vec<u8>),
    Config(Arc<Config>),
    /// A CFG-3 frame that is one fragment of a configuration: CONT_IDX.
    /// The fragments are not reassembled.
    ConfigFragment(u16),
    Command {
        code: u16,
        /// The length of the data of an extended frame command.
        extended_len: usize,
    },
    /// A frame of a reserved type, or whose body could not be read.
    None,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub header: Header,
    pub body: Body,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameIssue {
    ChecksumMismatch,
    UnknownFrameType,
    /// The body does not have the layout of its frame type.
    Malformed,
    /// A data frame does not fit the configuration of its stream.
    DataSizeMismatch,
    UnknownCommand,
}

/// The configurations of the streams of a flow, by IDCODE, from the CFG-2
/// and CFG-3 frames. CFG-1 tells what a PMU can send, not what it sends,
/// so it is not used to read data frames.
#[derive(Default)]
pub struct ConfigStore {
    configs: VecDeque<(u16, Arc<Config>)>,
}

impl ConfigStore {
    pub fn get(&self, idcode: u16) -> Option<&Arc<Config>> {
        self.configs
            .iter()
            .find(|(id, _)| *id == idcode)
            .map(|(_, c)| c)
    }

    /// Keep the configuration of a stream, dropping the oldest stream
    /// when too many are kept.
    pub fn update(&mut self, idcode: u16, config: Arc<Config>) {
        if let Some(pos) = self.configs.iter().position(|(id, _)| *id == idcode) {
            self.configs.remove(pos);
        } else if self.configs.len() >= C37118_MAX_CONFIGS {
            self.configs.pop_front();
        }
        self.configs.push_back((idcode, config));
    }
}

/// Parse a whole frame, as [`split_frame`] gives it. Data frames are read
/// with the configurations in `configs`.
pub fn parse_frame(frame: &[u8], configs: &ConfigStore) -> Option<(Frame, Vec<FrameIssue>)> {
    if frame.len() < C37118_MIN_FRAME_LEN {
        return None;
    }
    let mut issues = Vec::new();
    let header = parse_header(&mut Reader::new(frame))?;
    let (content, chk) = frame.split_at(frame.len() - C37118_CHK_LEN);
    if crc_ccitt(content) != u16::from_be_bytes([chk[0], chk[1]]) {
        issues.push(FrameIssue::ChecksumMismatch);
    }
    let body = &content[C37118_HEADER_LEN..];
    let parsed = match header.frame_type() {
        None => {
            issues.push(FrameIssue::UnknownFrameType);
            Some(Body::None)
        }
        Some(FrameType::Data) => {
            let first_stat = body.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
            if first_stat.is_none() {
                None
            } else {
                let pmus = match configs.get(header.idcode) {
                    Some(config) => {
                        let pmus = parse_data(body, config);
                        if pmus.is_none() {
                            issues.push(FrameIssue::DataSizeMismatch);
                        }
                        pmus
                    }
                    None => None,
                };
                Some(Body::Data(DataFrame { first_stat, pmus }))
            }
        }
        Some(FrameType::Header) => Some(Body::Header(body.to_vec())),
        Some(FrameType::Cfg1) | Some(FrameType::Cfg2) => {
            parse_config12(body).map(|c| Body::Config(Arc::new(c)))
        }
        Some(FrameType::Cfg3) => {
            let mut r = Reader::new(body);
            match r.u16() {
                Some(0) => parse_config3(&body[2..]).map(|c| Body::Config(Arc::new(c))),
                Some(cont_idx) => Some(Body::ConfigFragment(cont_idx)),
                None => None,
            }
        }
        Some(FrameType::Command) => {
            let mut r = Reader::new(body);
            r.u16().map(|code| {
                if Command::from_u(code).is_none() && !is_user_command(code) {
                    issues.push(FrameIssue::UnknownCommand);
                }
                Body::Command {
                    code,
                    extended_len: r.remaining(),
                }
            })
        }
    };
    let body = parsed.unwrap_or_else(|| {
        issues.push(FrameIssue::Malformed);
        Body::None
    });
    Some((Frame { header, body }, issues))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Append the checksum to a frame without one.
    pub fn with_chk(mut frame: Vec<u8>) -> Vec<u8> {
        let size = (frame.len() + 2) as u16;
        frame[2..4].copy_from_slice(&size.to_be_bytes());
        let chk = crc_ccitt(&frame);
        frame.extend_from_slice(&chk.to_be_bytes());
        frame
    }

    /// A common header with FRAMESIZE left to [`with_chk`].
    pub fn header(sync2: u8, idcode: u16) -> Vec<u8> {
        let mut h = vec![0xaa, sync2, 0, 0];
        h.extend_from_slice(&idcode.to_be_bytes());
        h.extend_from_slice(&0x6b254cceu32.to_be_bytes());
        h.extend_from_slice(&0x0000b574u32.to_be_bytes());
        h
    }

    /// The send-CFG-2 command of a pypmu PDC to PMU 7.
    pub const CMD_CFG2: &[u8] = &[
        0xaa, 0x41, 0x00, 0x12, 0x00, 0x07, 0x6b, 0x25, 0x4c, 0xce, 0x00, 0x00, 0xb6, 0xd0, 0x00,
        0x05, 0x64, 0x99,
    ];

    /// The CFG-2 of IEEE C37.118.2 Annex D, as pypmu sends it: station
    /// A, four 16-bit rectangular phasors, three float analogs and one
    /// digital word.
    pub fn cfg2_annex_d() -> Vec<u8> {
        let mut f = header(0x31, 7734);
        f.extend_from_slice(&1_000_000u32.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(b"Station A       ");
        f.extend_from_slice(&7734u16.to_be_bytes());
        f.extend_from_slice(&0x0004u16.to_be_bytes());
        f.extend_from_slice(&[0, 4, 0, 3, 0, 1]);
        for name in ["VA", "VB", "VC", "I1", "ANALOG1", "ANALOG2", "ANALOG3"] {
            f.extend_from_slice(format!("{:<16}", name).as_bytes());
        }
        for c in "123456789ABCDEFG".chars() {
            f.extend_from_slice(format!("BREAKER {} STATUS", c).as_bytes());
        }
        for unit in [0x000df847u32, 0x000df847, 0x000df847, 0x0100b2d0] {
            f.extend_from_slice(&unit.to_be_bytes());
        }
        for unit in [0x00000001u32, 0x01000001, 0x02000001, 0x0000ffff] {
            f.extend_from_slice(&unit.to_be_bytes());
        }
        f.extend_from_slice(&[0x00, 0x00, 0x00, 0x16, 0x00, 0x0a]);
        with_chk(f)
    }

    /// The data frame of IEEE C37.118.2 Annex D, as pypmu sends it.
    pub fn data_annex_d() -> Vec<u8> {
        let mut f = header(0x01, 7734);
        f.extend_from_slice(&[
            0x00, 0x00, 0x39, 0x2b, 0x00, 0x00, 0xe3, 0x6a, 0xce, 0x7c, 0xe3, 0x6a, 0x31, 0x83,
            0x04, 0x44, 0x00, 0x00, 0x09, 0xc4, 0x00, 0x00, 0x42, 0xc8, 0x00, 0x00, 0x44, 0x7a,
            0x00, 0x00, 0x46, 0x1c, 0x40, 0x00, 0x3c, 0x12,
        ]);
        with_chk(f)
    }

    /// A one-PMU CFG-3 with one float polar phasor, as Table 10 of
    /// C37.118.2-2011 lays it out.
    pub fn cfg3_one_phasor() -> Vec<u8> {
        let mut f = header(0x52, 1410);
        f.extend_from_slice(&0u16.to_be_bytes()); // CONT_IDX
        f.extend_from_slice(&1_000_000u32.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.push(9);
        f.extend_from_slice(b"NORD 400K");
        f.extend_from_slice(&1410u16.to_be_bytes());
        f.extend_from_slice(&[0x11; 16]);
        f.extend_from_slice(&0x000fu16.to_be_bytes());
        f.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        f.push(2);
        f.extend_from_slice(b"VA");
        f.extend_from_slice(&0u32.to_be_bytes());
        f.extend_from_slice(&1.0f32.to_be_bytes());
        f.extend_from_slice(&0.0f32.to_be_bytes());
        f.extend_from_slice(&48.85f32.to_be_bytes());
        f.extend_from_slice(&2.35f32.to_be_bytes());
        f.extend_from_slice(&35.0f32.to_be_bytes());
        f.push(b'M');
        f.extend_from_slice(&0i32.to_be_bytes());
        f.extend_from_slice(&0i32.to_be_bytes());
        f.extend_from_slice(&[0x00, 0x01, 0x00, 0x03]);
        f.extend_from_slice(&50i16.to_be_bytes());
        with_chk(f)
    }

    #[test]
    fn test_crc_ccitt() {
        // The check value of CRC-16/CCITT-FALSE.
        assert_eq!(crc_ccitt(b"123456789"), 0x29b1);
        let (content, chk) = CMD_CFG2.split_at(CMD_CFG2.len() - 2);
        assert_eq!(crc_ccitt(content), u16::from_be_bytes([chk[0], chk[1]]));
    }

    #[test]
    fn test_probe() {
        assert_eq!(probe(CMD_CFG2), ProbeResult::Match);
        assert_eq!(probe(&CMD_CFG2[..3]), ProbeResult::NeedMore);
        assert_eq!(probe(&[]), ProbeResult::NeedMore);
        // Not SYNC, reserved bit, reserved frame type, version 0.
        assert_eq!(probe(&[0xab, 0x41, 0x00, 0x12]), ProbeResult::NoMatch);
        assert_eq!(probe(&[0xaa, 0xc1, 0x00, 0x12]), ProbeResult::NoMatch);
        assert_eq!(probe(&[0xaa, 0x61, 0x00, 0x12]), ProbeResult::NoMatch);
        assert_eq!(probe(&[0xaa, 0x40, 0x00, 0x12]), ProbeResult::NoMatch);
        // A command frame too short for a command.
        assert_eq!(probe(&[0xaa, 0x41, 0x00, 0x10]), ProbeResult::NoMatch);
        // TPKT on the same port is not C37.118.
        assert_eq!(probe(&[0x03, 0x00, 0x00, 0x16]), ProbeResult::NoMatch);
    }

    #[test]
    fn test_split_frame() {
        let mut two = CMD_CFG2.to_vec();
        two.extend_from_slice(CMD_CFG2);
        let (rem, frame) = split_frame(&two).unwrap();
        assert_eq!(frame, CMD_CFG2);
        assert_eq!(rem, CMD_CFG2);
        assert_eq!(split_frame(&CMD_CFG2[..2]), Err(FrameError::Incomplete(4)));
        assert_eq!(
            split_frame(&CMD_CFG2[..10]),
            Err(FrameError::Incomplete(18))
        );
        assert_eq!(split_frame(&[0x55, 0x41]), Err(FrameError::InvalidSync));
        assert_eq!(split_frame(&[0xaa, 0x81]), Err(FrameError::InvalidSync));
        assert_eq!(
            split_frame(&[0xaa, 0x41, 0x00, 0x0f]),
            Err(FrameError::InvalidSize)
        );
    }

    #[test]
    fn test_command() {
        let (frame, issues) = parse_frame(CMD_CFG2, &ConfigStore::default()).unwrap();
        assert!(issues.is_empty());
        assert_eq!(frame.header.frame_type(), Some(FrameType::Command));
        assert_eq!(frame.header.version, 1);
        assert_eq!(frame.header.idcode, 7);
        assert_eq!(frame.header.fraction(), 0xb6d0);
        assert_eq!(
            frame.body,
            Body::Command {
                code: Command::SendCfg2 as u16,
                extended_len: 0
            }
        );

        // Reserved and user-designated codes.
        let mut f = header(0x41, 7);
        f.extend_from_slice(&0x0007u16.to_be_bytes());
        let (_, issues) = parse_frame(&with_chk(f), &ConfigStore::default()).unwrap();
        assert_eq!(issues, vec![FrameIssue::UnknownCommand]);
        let mut f = header(0x41, 7);
        f.extend_from_slice(&0x0123u16.to_be_bytes());
        let (_, issues) = parse_frame(&with_chk(f), &ConfigStore::default()).unwrap();
        assert!(issues.is_empty());
    }

    #[test]
    fn test_checksum_mismatch() {
        let mut f = CMD_CFG2.to_vec();
        f[17] ^= 0xff;
        let (frame, issues) = parse_frame(&f, &ConfigStore::default()).unwrap();
        assert_eq!(issues, vec![FrameIssue::ChecksumMismatch]);
        // The frame is still read.
        assert!(matches!(frame.body, Body::Command { code: 5, .. }));
    }

    #[test]
    fn test_config_and_data() {
        let mut configs = ConfigStore::default();
        // Without the configuration, only the first STAT is known.
        let (frame, issues) = parse_frame(&data_annex_d(), &configs).unwrap();
        assert!(issues.is_empty());
        let Body::Data(data) = frame.body else {
            panic!("not a data frame");
        };
        assert_eq!(data.first_stat, Some(0));
        assert_eq!(data.pmus, None);
        assert_eq!(data.stats(), vec![0]);

        let (frame, issues) = parse_frame(&cfg2_annex_d(), &configs).unwrap();
        assert!(issues.is_empty());
        let Body::Config(config) = frame.body else {
            panic!("not a configuration frame");
        };
        assert_eq!(config.time_base, 1_000_000);
        assert_eq!(config.data_rate, 10);
        let pmu = &config.pmus[0];
        assert_eq!(pmu.station, b"Station A");
        assert_eq!(pmu.idcode, 7734);
        assert!(!pmu.polar() && !pmu.phasors_float() && pmu.analogs_float());
        assert_eq!(pmu.phasor_names.len(), 4);
        assert_eq!(pmu.phasor_names[3], b"I1");
        assert_eq!(pmu.analog_names[2], b"ANALOG3");
        assert_eq!(pmu.digitals, 1);
        assert_eq!(pmu.nominal_frequency, 60);
        assert_eq!(pmu.cfgcnt, 22);
        configs.update(7734, config);

        let (frame, issues) = parse_frame(&data_annex_d(), &configs).unwrap();
        assert!(issues.is_empty());
        let Body::Data(data) = frame.body else {
            panic!("not a data frame");
        };
        let pmus = data.pmus.unwrap();
        assert_eq!(pmus.len(), 1);
        let pmu = &pmus[0];
        assert!(!pmu.polar);
        assert_eq!(pmu.phasors[0], Phasor { a: 14635.0, b: 0.0 });
        assert_eq!(
            pmu.phasors[1],
            Phasor {
                a: -7318.0,
                b: -12676.0
            }
        );
        // FREQ 2500 mHz above 60 Hz, DFREQ 0.
        assert_eq!(pmu.frequency, 62.5);
        assert_eq!(pmu.rocof, 0.0);
        assert_eq!(pmu.analogs, vec![100.0, 1000.0, 10000.0]);
        assert_eq!(pmu.digitals, vec![0x3c12]);

        // A frame that does not fit the configuration.
        let mut f = data_annex_d();
        f.truncate(f.len() - 4);
        let (frame, issues) = parse_frame(&with_chk(f), &configs).unwrap();
        assert_eq!(issues, vec![FrameIssue::DataSizeMismatch]);
        let Body::Data(data) = frame.body else {
            panic!("not a data frame");
        };
        assert_eq!(data.pmus, None);
        assert_eq!(data.first_stat, Some(0));
    }

    #[test]
    fn test_cfg1_not_used_for_data() {
        let mut f = cfg2_annex_d();
        f[1] = 0x21;
        let (frame, issues) = parse_frame(
            &with_chk(f[..f.len() - 2].to_vec()),
            &ConfigStore::default(),
        )
        .unwrap();
        assert!(issues.is_empty());
        assert_eq!(frame.header.frame_type(), Some(FrameType::Cfg1));
        assert!(matches!(frame.body, Body::Config(_)));
    }

    #[test]
    fn test_cfg3() {
        let (frame, issues) = parse_frame(&cfg3_one_phasor(), &ConfigStore::default()).unwrap();
        assert!(issues.is_empty());
        let Body::Config(config) = frame.body else {
            panic!("not a configuration frame");
        };
        assert_eq!(config.data_rate, 50);
        let pmu = &config.pmus[0];
        assert_eq!(pmu.station, b"NORD 400K");
        assert_eq!(pmu.phasor_names, vec![b"VA".to_vec()]);
        assert_eq!(pmu.nominal_frequency, 50);
        let cfg3 = pmu.cfg3.as_ref().unwrap();
        assert_eq!(cfg3.service_class, b'M');
        assert_eq!(cfg3.latitude, 48.85);

        // A fragment is not read.
        let mut f = cfg3_one_phasor();
        f[15] = 1;
        let f = with_chk(f[..f.len() - 2].to_vec());
        let (frame, issues) = parse_frame(&f, &ConfigStore::default()).unwrap();
        assert!(issues.is_empty());
        assert_eq!(frame.body, Body::ConfigFragment(1));
    }

    #[test]
    fn test_malformed() {
        // NUM_PMU says two PMUs, the frame has one.
        let mut f = cfg2_annex_d();
        f[19] = 2;
        let f = with_chk(f[..f.len() - 2].to_vec());
        let (frame, issues) = parse_frame(&f, &ConfigStore::default()).unwrap();
        assert_eq!(issues, vec![FrameIssue::Malformed]);
        assert_eq!(frame.body, Body::None);
        // A digital word count that would need more names than the frame
        // has.
        let mut f = cfg2_annex_d();
        f[44..46].copy_from_slice(&0xffffu16.to_be_bytes());
        let f = with_chk(f[..f.len() - 2].to_vec());
        let (_, issues) = parse_frame(&f, &ConfigStore::default()).unwrap();
        assert_eq!(issues, vec![FrameIssue::Malformed]);
        // A command frame without a command.
        let f = with_chk(header(0x41, 7));
        let (_, issues) = parse_frame(&f, &ConfigStore::default()).unwrap();
        assert_eq!(issues, vec![FrameIssue::Malformed]);
    }

    #[test]
    fn test_reserved_frame_type() {
        let f = with_chk(header(0x61, 7));
        let (frame, issues) = parse_frame(&f, &ConfigStore::default()).unwrap();
        assert_eq!(issues, vec![FrameIssue::UnknownFrameType]);
        assert_eq!(frame.header.frame_type, 6);
        assert_eq!(frame.body, Body::None);
    }

    #[test]
    fn test_config_store() {
        let mut store = ConfigStore::default();
        let config = Arc::new(Config {
            time_base: 1,
            pmus: Vec::new(),
            data_rate: 1,
        });
        for id in 0..10 {
            store.update(id, config.clone());
        }
        assert!(store.get(5).is_none());
        assert!(store.get(9).is_some());
        assert_eq!(store.configs.len(), C37118_MAX_CONFIGS);
    }
}
