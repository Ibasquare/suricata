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

//! Checks of GOOSE PDUs for the decoder.

use super::parser::{check_data_list, parse_pdu, GOOSE_TAG_MNGT_PDU};

/// The PDU is a valid GOOSE PDU.
pub const GOOSE_CHECK_OK: u8 = 0;
/// The PDU is not a valid BER encoded IECGoosePdu.
pub const GOOSE_CHECK_INVALID_PDU: u8 = 1;
/// The PDU is a GSE management PDU, which is not decoded.
pub const GOOSE_CHECK_UNSUPPORTED_PDU: u8 = 2;
/// numDatSetEntries differs from the number of values in allData.
pub const GOOSE_CHECK_ENTRIES_MISMATCH: u8 = 3;

/// Check a GOOSE PDU, starting at its tag, and return one of the
/// GOOSE_CHECK_* values.
pub fn check_pdu(input: &[u8]) -> u8 {
    if input.first() == Some(&GOOSE_TAG_MNGT_PDU) {
        return GOOSE_CHECK_UNSUPPORTED_PDU;
    }
    let Ok((_, pdu)) = parse_pdu(input) else {
        return GOOSE_CHECK_INVALID_PDU;
    };
    let Some(count) = check_data_list(pdu.all_data, 0) else {
        return GOOSE_CHECK_INVALID_PDU;
    };
    if count != pdu.num_dataset_entries {
        return GOOSE_CHECK_ENTRIES_MISMATCH;
    }
    GOOSE_CHECK_OK
}

/// Check the PDU of a GOOSE frame, the bytes after the 8 byte header
/// up to the Length of the header. Returns one of the GOOSE_CHECK_*
/// values.
///
/// # Safety
///
/// `pdu` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn SCGooseCheckPdu(pdu: *const u8, len: u32) -> u8 {
    if pdu.is_null() {
        return GOOSE_CHECK_INVALID_PDU;
    }
    let input = build_slice!(pdu, len as usize);
    check_pdu(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goose::parser::GOOSE_HEADER_LEN;

    /// The PDU of a GOOSE frame with three values in its data set.
    const FRAME: &str = "1001007500000000616b8016494544314354524c2f4c4c4e3024474f246763623031\
810207d08215494544314354524c2f4c4c4e302444535f547269708309494544315f54726970\
84086b23b2a08000000a8501018601008801018901008a0103ab12830100840303000091086b\
23b2a08000000a";

    fn pdu() -> Vec<u8> {
        (0..FRAME.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&FRAME[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
            .split_off(GOOSE_HEADER_LEN)
    }

    #[test]
    fn test_check_pdu() {
        let mut buf = pdu();
        assert_eq!(check_pdu(&buf), GOOSE_CHECK_OK);
        // numDatSetEntries of 4 for 3 values.
        let pos = buf
            .windows(3)
            .position(|w| w == [0x8a, 0x01, 0x03])
            .unwrap();
        buf[pos + 2] = 4;
        assert_eq!(check_pdu(&buf), GOOSE_CHECK_ENTRIES_MISMATCH);
        buf[pos] = 0x9a;
        assert_eq!(check_pdu(&buf), GOOSE_CHECK_INVALID_PDU);
        assert_eq!(
            check_pdu(&[0x60, 0x03, 0x80, 0x01, 0x00]),
            GOOSE_CHECK_UNSUPPORTED_PDU
        );
        assert_eq!(check_pdu(&[]), GOOSE_CHECK_INVALID_PDU);
    }
}
