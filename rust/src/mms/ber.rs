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

//! A BER reader for the OSI upper layers and MMS: tags of any number,
//! definite lengths and, for constructed values, the indefinite length
//! that some presentation and ACSE implementations use.

/// Tag classes.
pub const CLASS_UNIVERSAL: u8 = 0;
pub const CLASS_APPLICATION: u8 = 1;
pub const CLASS_CONTEXT: u8 = 2;

/// Universal tags.
pub const TAG_BOOLEAN: u32 = 1;
pub const TAG_INTEGER: u32 = 2;
pub const TAG_BIT_STRING: u32 = 3;
pub const TAG_NULL: u32 = 5;
pub const TAG_OID: u32 = 6;
pub const TAG_EXTERNAL: u32 = 8;
pub const TAG_SEQUENCE: u32 = 16;
pub const TAG_SET: u32 = 17;
pub const TAG_VISIBLE_STRING: u32 = 26;
pub const TAG_GRAPHIC_STRING: u32 = 25;

/// Nesting allowed for indefinite lengths, which have to be walked.
const MAX_INDEFINITE_DEPTH: u32 = 16;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Tag {
    pub class: u8,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    pub const fn context(number: u32, constructed: bool) -> Self {
        Tag {
            class: CLASS_CONTEXT,
            constructed,
            number,
        }
    }

    pub const fn application(number: u32, constructed: bool) -> Self {
        Tag {
            class: CLASS_APPLICATION,
            constructed,
            number,
        }
    }

    pub const fn universal(number: u32, constructed: bool) -> Self {
        Tag {
            class: CLASS_UNIVERSAL,
            constructed,
            number,
        }
    }

    /// The same class and number, primitive or constructed.
    pub fn is(&self, class: u8, number: u32) -> bool {
        self.class == class && self.number == number
    }
}

/// A BER element: its tag and the content octets.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: Tag,
    pub value: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum BerError {
    /// The input ends inside the element.
    Incomplete,
    /// The element is not valid BER.
    Invalid,
}

fn parse_tag(i: &[u8]) -> Result<(&[u8], Tag), BerError> {
    let first = *i.first().ok_or(BerError::Incomplete)?;
    let class = first >> 6;
    let constructed = first & 0x20 != 0;
    let mut number = (first & 0x1f) as u32;
    let mut i = &i[1..];
    if number == 0x1f {
        number = 0;
        // At most 4 octets: tag numbers up to 2^28.
        for n in 0.. {
            let b = *i.first().ok_or(BerError::Incomplete)?;
            i = &i[1..];
            if n == 4 || (n == 0 && b == 0x80) {
                return Err(BerError::Invalid);
            }
            number = (number << 7) | (b & 0x7f) as u32;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    Ok((
        i,
        Tag {
            class,
            constructed,
            number,
        },
    ))
}

/// The length, or None for the indefinite form.
fn parse_length(i: &[u8]) -> Result<(&[u8], Option<usize>), BerError> {
    let first = *i.first().ok_or(BerError::Incomplete)?;
    let i = &i[1..];
    if first < 0x80 {
        return Ok((i, Some(first as usize)));
    }
    if first == 0x80 {
        return Ok((i, None));
    }
    let n = (first & 0x7f) as usize;
    if n > 4 {
        return Err(BerError::Invalid);
    }
    if i.len() < n {
        return Err(BerError::Incomplete);
    }
    let len = i[..n]
        .iter()
        .fold(0usize, |acc, b| (acc << 8) | *b as usize);
    Ok((&i[n..], Some(len)))
}

fn parse_inner(i: &[u8], depth: u32) -> Result<(&[u8], Tlv<'_>), BerError> {
    let (i, tag) = parse_tag(i)?;
    let (i, len) = parse_length(i)?;
    match len {
        Some(len) => {
            if i.len() < len {
                return Err(BerError::Incomplete);
            }
            Ok((
                &i[len..],
                Tlv {
                    tag,
                    value: &i[..len],
                },
            ))
        }
        None => {
            if !tag.constructed || depth >= MAX_INDEFINITE_DEPTH {
                return Err(BerError::Invalid);
            }
            // Walk the elements up to the end-of-contents octets.
            let mut rem = i;
            loop {
                if rem.len() < 2 {
                    return Err(BerError::Incomplete);
                }
                if rem[0] == 0 && rem[1] == 0 {
                    let len = i.len() - rem.len();
                    return Ok((
                        &rem[2..],
                        Tlv {
                            tag,
                            value: &i[..len],
                        },
                    ));
                }
                rem = parse_inner(rem, depth + 1)?.0;
            }
        }
    }
}

/// Parse one element.
pub fn parse(i: &[u8]) -> Result<(&[u8], Tlv<'_>), BerError> {
    parse_inner(i, 0)
}

/// The elements of a constructed value, one after the other. The
/// iterator ends at the first element that is not valid.
pub struct Elements<'a> {
    rem: &'a [u8],
    /// Set when the iterator stopped on an element that is not valid.
    pub error: bool,
}

impl<'a> Elements<'a> {
    pub fn new(i: &'a [u8]) -> Self {
        Elements {
            rem: i,
            error: false,
        }
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Tlv<'a>;

    fn next(&mut self) -> Option<Tlv<'a>> {
        if self.rem.is_empty() {
            return None;
        }
        match parse(self.rem) {
            Ok((rem, tlv)) => {
                self.rem = rem;
                Some(tlv)
            }
            Err(_) => {
                self.rem = &[];
                self.error = true;
                None
            }
        }
    }
}

/// Collect the elements of a constructed value, or None if one is not
/// valid.
pub fn elements(i: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut it = Elements::new(i);
    let v: Vec<Tlv> = it.by_ref().collect();
    if it.error {
        return None;
    }
    Some(v)
}

/// The first element of a constructed value with this class and number.
pub fn find(i: &[u8], class: u8, number: u32) -> Option<Tlv<'_>> {
    Elements::new(i).find(|t| t.tag.is(class, number))
}

/// Content of an INTEGER that fits an u32.
pub fn as_u32(v: &[u8]) -> Option<u32> {
    if v.is_empty() || v.len() > 5 || v[0] & 0x80 != 0 {
        return None;
    }
    if v.len() == 5 && v[0] != 0 {
        return None;
    }
    Some(v.iter().fold(0u32, |acc, b| (acc << 8) | *b as u32))
}

/// Content of an INTEGER that fits an i64.
pub fn as_i64(v: &[u8]) -> Option<i64> {
    if v.is_empty() || v.len() > 8 {
        return None;
    }
    let init: i64 = if v[0] & 0x80 != 0 { -1 } else { 0 };
    Some(v.iter().fold(init, |acc, b| (acc << 8) | *b as i64))
}

/// Content of a BOOLEAN.
pub fn as_bool(v: &[u8]) -> Option<bool> {
    if v.len() != 1 {
        return None;
    }
    Some(v[0] != 0)
}

/// Content of an OBJECT IDENTIFIER in dotted form.
pub fn format_oid(v: &[u8]) -> Option<String> {
    if v.is_empty() || v[v.len() - 1] & 0x80 != 0 {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut n: u64 = 0;
    let mut octets = 0;
    for b in v {
        if octets == 0 && *b == 0x80 {
            // Leading 0x80 octets are not allowed.
            return None;
        }
        octets += 1;
        if octets > 9 {
            return None;
        }
        n = (n << 7) | (*b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = std::cmp::min(n / 40, 2);
                arcs.push(first);
                arcs.push(n - first * 40);
            } else {
                arcs.push(n);
            }
            n = 0;
            octets = 0;
        }
    }
    Some(
        arcs.iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        // [APPLICATION 1] constructed, short length.
        let (rem, t) = parse(&[0x61, 0x02, 0x05, 0x00, 0xff]).unwrap();
        assert_eq!(rem, &[0xff]);
        assert_eq!(t.tag, Tag::application(1, true));
        assert_eq!(t.value, &[0x05, 0x00]);
        // [72] constructed, two octet tag, long length.
        let mut v = vec![0xbf, 0x48, 0x81, 0x80];
        v.extend_from_slice(&[0u8; 128]);
        let (rem, t) = parse(&v).unwrap();
        assert!(rem.is_empty());
        assert_eq!(t.tag, Tag::context(72, true));
        assert_eq!(t.value.len(), 128);
        // Indefinite length.
        let (rem, t) = parse(&[0x30, 0x80, 0x02, 0x01, 0x03, 0x00, 0x00, 0x01]).unwrap();
        assert_eq!(rem, &[0x01]);
        assert_eq!(t.value, &[0x02, 0x01, 0x03]);
        // Indefinite length on a primitive.
        assert_eq!(parse(&[0x02, 0x80, 0x00, 0x00]), Err(BerError::Invalid));
        assert_eq!(parse(&[0x30, 0x05, 0x00]), Err(BerError::Incomplete));
        assert_eq!(parse(&[0x30, 0x85, 0, 0, 0, 0, 1]), Err(BerError::Invalid));
        assert_eq!(parse(&[0x1f, 0x80, 0x01, 0x00]), Err(BerError::Invalid));
        assert_eq!(parse(&[]), Err(BerError::Incomplete));
    }

    #[test]
    fn test_indefinite_depth() {
        let mut v = Vec::new();
        for _ in 0..32 {
            v.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..32 {
            v.extend_from_slice(&[0x00, 0x00]);
        }
        assert_eq!(parse(&v), Err(BerError::Invalid));
    }

    #[test]
    fn test_integers() {
        assert_eq!(as_u32(&[0x00, 0xff, 0xff, 0xff, 0xff]), Some(u32::MAX));
        assert_eq!(as_u32(&[0x80]), None);
        assert_eq!(as_u32(&[]), None);
        assert_eq!(as_i64(&[0xff]), Some(-1));
        assert_eq!(as_bool(&[0xff]), Some(true));
    }

    #[test]
    fn test_format_oid() {
        // MMS application context, 1.0.9506.2.3.
        assert_eq!(
            format_oid(&[0x28, 0xca, 0x22, 0x02, 0x03]).as_deref(),
            Some("1.0.9506.2.3")
        );
        // ACSE abstract syntax, 2.2.1.0.1.
        assert_eq!(
            format_oid(&[0x52, 0x01, 0x00, 0x01]).as_deref(),
            Some("2.2.1.0.1")
        );
        assert_eq!(format_oid(&[0x28, 0xca]), None);
        assert_eq!(format_oid(&[]), None);
    }
}
