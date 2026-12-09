//! One element as a value, for structures of explicitly tagged fields.
//!
//! Kerberos and SPNEGO are `SEQUENCE`s whose fields are each wrapped in
//! `[n]`; [`Element::field`] finds and unwraps one. Nothing is copied: an
//! element borrows its contents from the bytes it was read out of. What a
//! `GeneralString` or a `GeneralizedTime` means to Kerberos is Kerberos's
//! (`identify::kerberos`), not this reader's.

use crate::{Asn1Error, INTEGER, Result, context};

/// One element: its tag and its contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Element<'a> {
    /// The tag byte.
    pub tag: u8,
    /// The contents.
    pub content: &'a [u8],
}

impl<'a> Element<'a> {
    /// The element at the head of `input`, and what follows it.
    ///
    /// # Errors
    /// As [`crate::read`].
    pub fn read(input: &'a [u8]) -> Result<(Self, &'a [u8])> {
        let (tag, content, rest) = crate::read(input)?;
        Ok((Self { tag, content }, rest))
    }

    /// The element at the head of `input`, which must carry `tag`.
    ///
    /// # Errors
    /// As [`Element::read`], and where the tag is another: the error names
    /// `what` was expected.
    pub fn expect(input: &'a [u8], tag: u8, what: &str) -> Result<Self> {
        let (element, _) = Self::read(input)?;
        if element.tag == tag {
            Ok(element)
        } else {
            Err(Asn1Error::new(format!(
                "expected {what} (tag {tag:#04x}) and found tag {:#04x}",
                element.tag
            )))
        }
    }

    /// The elements inside this one, in order.
    ///
    /// # Errors
    /// As [`Element::read`], for any of them.
    pub fn children(&self) -> Result<Vec<Element<'a>>> {
        self.walk().collect()
    }

    /// The elements inside this one, read one at a time where they lie; the
    /// walk ends after the first that cannot be read.
    fn walk(&self) -> impl Iterator<Item = Result<Element<'a>>> + use<'a> {
        let mut rest = self.content;
        core::iter::from_fn(move || {
            if rest.is_empty() {
                return None;
            }
            let read = Self::read(rest);
            rest = read.as_ref().map_or(&[], |(_, after)| *after);
            Some(read.map(|(child, _)| child))
        })
    }

    /// What `[number]`, explicitly tagged, wraps among this element's
    /// children, where it is there.
    ///
    /// # Errors
    /// As [`Element::read`], or the wrapper holds more than the one element
    /// an explicit tag wraps (X.690 8.14.3).
    pub fn field(&self, number: u8) -> Result<Option<Element<'a>>> {
        let tag = context(number, true);
        // Every child is read, as `children` reads them, and the first
        // tagged `[number]` kept: no list of them is made to search.
        let found = self.walk().try_fold(None, |found, child| {
            let child = child?;
            Ok::<_, Asn1Error>(found.or_else(|| (child.tag == tag).then_some(child)))
        })?;
        found
            .map(|wrapper: Element<'a>| {
                let (inner, rest) = Self::read(wrapper.content)?;
                if rest.is_empty() {
                    Ok(inner)
                } else {
                    Err(Asn1Error::new(format!(
                        "[{number}] holds {} bytes after the one element it wraps",
                        rest.len()
                    )))
                }
            })
            .transpose()
    }

    /// The contents as a non-negative `INTEGER` that fits 32 bits, read by
    /// [`crate::read_unsigned`].
    #[must_use]
    pub fn integer(&self) -> Option<u32> {
        if self.tag != INTEGER {
            return None;
        }
        crate::read_unsigned(self.content)
            .ok()
            .and_then(|value| u32::try_from(value).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OCTET_STRING, SEQUENCE, tlv};

    const READ: &str = "a DER element should read";

    #[test]
    fn a_long_form_length_is_read_and_a_truncated_element_is_refused() {
        let element = tlv(OCTET_STRING, &[7; 300]);

        let (read, rest) = Element::read(&element).expect(READ);
        let (cut, _) = element.split_at(100);
        let failure = Element::read(cut).expect_err("a cut element should be refused");

        assert_eq!(
            (read.tag, read.content.len(), rest.len()),
            (OCTET_STRING, 300, 0)
        );
        assert!(
            failure.message.contains("ends inside"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_tagged_field_is_found_among_its_siblings_and_unwrapped() {
        let fields = [
            tlv(context(0, true), &tlv(INTEGER, &[5])),
            tlv(context(1, true), &tlv(OCTET_STRING, b"HTTP")),
        ]
        .concat();
        let sequence = tlv(SEQUENCE, &fields);
        let (element, _) = Element::read(&sequence).expect(READ);

        assert_eq!(
            element.field(0).expect(READ).and_then(|e| e.integer()),
            Some(5)
        );
        assert_eq!(
            element.field(1).expect(READ).map(|e| e.content),
            Some(&b"HTTP"[..])
        );
        assert_eq!(element.field(3).expect(READ), None);
        let broken = tlv(SEQUENCE, &[fields.as_slice(), &[0x04, 0x05]].concat());
        let (broken, _) = Element::read(&broken).expect(READ);
        assert!(broken.field(0).is_err(), "every child is read, as before");
    }

    #[test]
    fn a_tagged_field_with_bytes_after_its_element_is_refused() {
        let smuggled = [tlv(INTEGER, &[5]), tlv(OCTET_STRING, b"x")].concat();
        let sequence = tlv(SEQUENCE, &tlv(context(0, true), &smuggled));
        let (element, _) = Element::read(&sequence).expect(READ);
        let failure = element
            .field(0)
            .expect_err("bytes after the wrapped element should be refused");
        assert!(
            failure.message.contains("3 bytes after"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn an_unexpected_tag_names_what_was_expected() {
        let failure = Element::expect(&tlv(OCTET_STRING, &[]), SEQUENCE, "a Ticket")
            .expect_err("an OCTET STRING should be refused where a SEQUENCE is expected");
        assert!(
            failure.message.contains("expected a Ticket"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn an_integer_is_read_only_where_it_is_non_negative_and_fits() {
        let at = |content: &[u8]| {
            Element {
                tag: INTEGER,
                content,
            }
            .integer()
        };
        assert_eq!(at(&[0x00, 0xff, 0xff, 0xff, 0xff]), Some(u32::MAX));
        assert_eq!(at(&[0x80]), None);
        assert_eq!(at(&[1, 0, 0, 0, 0]), None);
        assert_eq!(
            Element {
                tag: OCTET_STRING,
                content: &[1]
            }
            .integer(),
            None
        );
    }
}
