//! Writing: a tag, the shortest definite length, the contents.

/// One tag, length and contents.
#[must_use]
pub fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contents.len().saturating_add(6));
    write_tlv(&mut out, tag, contents);
    out
}

/// Append one tag, length and contents to `out`.
pub fn write_tlv(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
    out.push(tag);
    write_length(out, contents.len());
    out.extend_from_slice(contents);
}

/// A length, short form under 128 and the fewest bytes of long form from
/// there.
///
/// # Panics
/// Never: a `usize` is at most eight bytes, a count a byte holds.
#[expect(
    clippy::expect_used,
    reason = "a usize is at most eight bytes, so its count of digits fits a byte"
)]
fn write_length(out: &mut Vec<u8>, len: usize) {
    if let Ok(short @ ..0x80) = u8::try_from(len) {
        out.push(short);
        return;
    }
    let bytes = len.to_be_bytes();
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let digits = bytes.get(zeros..).unwrap_or_default();
    let width = u8::try_from(digits.len()).expect("a usize should be at most eight bytes");
    out.push(0x80 | width);
    out.extend_from_slice(digits);
}

/// An unsigned `INTEGER`'s contents — a counter, a gauge — the fewest
/// bytes, and a zero in front where the top bit would read as a sign.
#[must_use]
pub fn unsigned(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or_else(|| bytes.len().saturating_sub(1));
    let digits = bytes.get(first..).unwrap_or_default();
    let mut out = Vec::with_capacity(9);
    if digits.first().is_some_and(|top| top & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(digits);
    out
}

/// An `INTEGER`'s contents: two's complement, the fewest bytes that keep the
/// sign. The tag is the caller's, since `ENUMERATED` and an implicitly tagged
/// integer are written the same way.
#[must_use]
pub fn integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    // Each leading byte that only repeats the sign the byte after it holds.
    let first = bytes
        .windows(2)
        .take_while(|pair| match pair {
            [0x00, next] => next & 0x80 == 0,
            [0xff, next] => next & 0x80 != 0,
            _ => false,
        })
        .count();
    bytes.get(first..).unwrap_or_default().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NULL, OCTET_STRING, read_integer, read_unsigned};

    const READ: &str = "an INTEGER written should read back";

    #[test]
    fn a_length_is_short_below_128_and_the_fewest_long_bytes_from_there() {
        assert_eq!(tlv(OCTET_STRING, b"hi"), [0x04, 2, b'h', b'i']);
        assert_eq!(
            tlv(OCTET_STRING, &[7; 128]).get(..3),
            Some([0x04, 0x81, 0x80].as_slice())
        );
        assert_eq!(
            tlv(OCTET_STRING, &[7; 300]).get(..4),
            Some([0x04, 0x82, 0x01, 0x2c].as_slice())
        );
        let mut appended = vec![0xff];
        write_tlv(&mut appended, NULL, &[]);
        assert_eq!(appended, [0xff, NULL, 0]);
    }

    #[test]
    fn integers_are_the_shortest_twos_complement() {
        for (value, bytes) in [
            (0, vec![0x00]),
            (1, vec![0x01]),
            (127, vec![0x7f]),
            (128, vec![0x00, 0x80]),
            (-1, vec![0xff]),
            (-128, vec![0x80]),
            (-129, vec![0xff, 0x7f]),
            (65_535, vec![0x00, 0xff, 0xff]),
        ] {
            assert_eq!(integer(value), bytes, "{value}");
            assert_eq!(read_integer(&bytes).expect(READ), value, "{value}");
        }
        for value in [i64::MAX, i64::MIN] {
            assert_eq!(read_integer(&integer(value)).expect(READ), value);
        }
    }

    #[test]
    fn unsigned_integers_keep_a_zero_where_the_top_bit_is_set() {
        assert_eq!(unsigned(0), [0x00]);
        assert_eq!(unsigned(200), [0x00, 200]);
        assert_eq!(unsigned(127), [0x7f]);
        for value in [0, 127, 128, u64::from(u32::MAX), u64::MAX] {
            assert_eq!(read_unsigned(&unsigned(value)).expect(READ), value);
        }
    }
}
