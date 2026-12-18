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

//! Checks of Sampled Values PDUs for the decoder.

use super::parser::{parse_pdu, SvAsduIter};

/// The PDU is a valid savPdu.
pub const SV_CHECK_OK: u8 = 0;
/// The PDU is not a valid BER encoded savPdu, or one of its ASDUs is
/// not valid.
pub const SV_CHECK_INVALID_PDU: u8 = 1;
/// noASDU differs from the number of ASDUs sent.
pub const SV_CHECK_ASDU_COUNT_MISMATCH: u8 = 2;

/// Check a savPdu, starting at its tag, and return one of the
/// SV_CHECK_* values.
pub fn check_pdu(input: &[u8]) -> u8 {
    let Ok((_, pdu)) = parse_pdu(input) else {
        return SV_CHECK_INVALID_PDU;
    };
    let mut count: u32 = 0;
    for asdu in SvAsduIter::new(pdu.seq_asdu) {
        if asdu.is_err() {
            return SV_CHECK_INVALID_PDU;
        }
        count += 1;
    }
    if count != pdu.no_asdu as u32 {
        return SV_CHECK_ASDU_COUNT_MISMATCH;
    }
    SV_CHECK_OK
}

/// Check the PDU of a Sampled Values frame, the bytes after the 8 byte
/// header up to the Length of the header. Returns one of the
/// SV_CHECK_* values.
///
/// # Safety
///
/// `pdu` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn SCSvCheckPdu(pdu: *const u8, len: u32) -> u8 {
    if pdu.is_null() {
        return SV_CHECK_INVALID_PDU;
    }
    let input = build_slice!(pdu, len as usize);
    check_pdu(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goose::parser::GOOSE_HEADER_LEN;
    use crate::sv::parser::tests::{asdu_9_2le, frame};

    #[test]
    fn test_check_pdu() {
        let asdus = [asdu_9_2le("MU01", 10), asdu_9_2le("MU01", 11)];
        let f = frame(0x4000, 2, &asdus);
        assert_eq!(check_pdu(&f[GOOSE_HEADER_LEN..]), SV_CHECK_OK);
        let f = frame(0x4000, 3, &asdus);
        assert_eq!(
            check_pdu(&f[GOOSE_HEADER_LEN..]),
            SV_CHECK_ASDU_COUNT_MISMATCH
        );
        // An ASDU cut short inside seqASDU.
        let mut bad = asdus[1].clone();
        bad[1] -= 1;
        bad.pop();
        let f = frame(0x4000, 2, &[asdus[0].clone(), bad]);
        assert_eq!(check_pdu(&f[GOOSE_HEADER_LEN..]), SV_CHECK_INVALID_PDU);
        assert_eq!(check_pdu(&[]), SV_CHECK_INVALID_PDU);
        assert_eq!(check_pdu(&[0x60, 0x00]), SV_CHECK_INVALID_PDU);
    }
}
