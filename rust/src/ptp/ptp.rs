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

//! Checks of PTP messages for the decoder.

use super::parser::parse_message;

/// The message is valid.
pub const PTP_CHECK_OK: u8 = 0;
/// The versionPTP is not 2.
pub const PTP_CHECK_UNSUPPORTED_VERSION: u8 = 1;
/// The messageType is reserved.
pub const PTP_CHECK_UNKNOWN_MESSAGE_TYPE: u8 = 2;
/// The body is shorter than the message type requires, or a TLV goes
/// past the end of the message.
pub const PTP_CHECK_INVALID_MESSAGE: u8 = 3;

/// Check a message whose messageLength the decoder checked, and return
/// one of the PTP_CHECK_* values.
pub fn check_message(input: &[u8]) -> u8 {
    match parse_message(input) {
        Ok(msg) => {
            if msg.header.version != 2 {
                PTP_CHECK_UNSUPPORTED_VERSION
            } else if msg.header.message_type().is_none() {
                PTP_CHECK_UNKNOWN_MESSAGE_TYPE
            } else {
                PTP_CHECK_OK
            }
        }
        Err(_) => PTP_CHECK_INVALID_MESSAGE,
    }
}

/// Check a PTP message, from its first octet up to its messageLength.
/// Returns one of the PTP_CHECK_* values.
///
/// # Safety
///
/// `msg` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn SCPtpCheckMessage(msg: *const u8, len: u32) -> u8 {
    if msg.is_null() {
        return PTP_CHECK_INVALID_MESSAGE;
    }
    check_message(build_slice!(msg, len as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptp::parser::tests::{announce_body, message, CLOCK};

    #[test]
    fn test_check_message() {
        assert_eq!(check_message(&message(0x0, 1, &[0; 10])), PTP_CHECK_OK);
        assert_eq!(
            check_message(&message(0xb, 1, &announce_body(128, &CLOCK))),
            PTP_CHECK_OK
        );
        let mut v1 = message(0x0, 1, &[0; 10]);
        v1[1] = 0x01;
        assert_eq!(check_message(&v1), PTP_CHECK_UNSUPPORTED_VERSION);
        // A version 2.1 message of IEEE 1588-2019.
        let mut v21 = message(0x0, 1, &[0; 10]);
        v21[1] = 0x12;
        assert_eq!(check_message(&v21), PTP_CHECK_OK);
        assert_eq!(
            check_message(&message(0x6, 1, &[])),
            PTP_CHECK_UNKNOWN_MESSAGE_TYPE
        );
        assert_eq!(
            check_message(&message(0xb, 1, &[0; 10])),
            PTP_CHECK_INVALID_MESSAGE
        );
        assert_eq!(check_message(&[]), PTP_CHECK_INVALID_MESSAGE);
    }
}
