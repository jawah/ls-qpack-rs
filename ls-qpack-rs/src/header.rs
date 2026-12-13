// Copyright 2022 Biagio Festa

use std::convert::TryFrom;
use std::fmt::Debug;

/// Error during Header construction.
pub enum HeaderError {
    NameTooLong,
    ValueTooLong,
    NameInvalidUtf8,
    ValueInvalidUtf8,
}

// Keep short fields in the Header itself. The four u16 offsets and lengths
// leave room for 32 inline bytes without increasing Header's size on 64-bit.
const INLINE_SIZE: usize = 32;

#[derive(Clone, Debug)]
pub(crate) enum HeaderBuffer {
    Inline([u8; INLINE_SIZE]),
    Heap(Vec<u8>),
}

impl Default for HeaderBuffer {
    fn default() -> Self {
        Self::Inline([0; INLINE_SIZE])
    }
}

impl HeaderBuffer {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Inline(bytes) => bytes,
            Self::Heap(bytes) => bytes,
        }
    }

    /// Keep the prefix when the decoder grows a partially written field.
    pub(crate) fn prepare(&mut self, space: u16) -> &mut [u8] {
        let space = usize::from(space);
        match self {
            Self::Inline(bytes) if space > INLINE_SIZE => {
                let mut larger = Vec::with_capacity(space);
                larger.extend_from_slice(bytes);
                larger.resize(space, 0);
                *self = Self::Heap(larger);
            }
            Self::Heap(bytes) => {
                // ls-qpack estimates Huffman output at 1.5 times the input.
                // Five-bit symbols can need 1.6 times. Grow by an eighth to
                // cover that gap without retaining twice the field size.
                let grown = bytes.len() + bytes.len() / 8;
                let len = space.max(grown.min(u16::MAX as usize));
                bytes.reserve_exact(len - bytes.len());
                bytes.resize(len, 0);
            }
            Self::Inline(_) => {}
        }
        match self {
            Self::Inline(bytes) => bytes,
            Self::Heap(bytes) => bytes,
        }
    }
}

/// A QPACK field with an owned UTF-8 name and value.
#[derive(Clone)]
pub struct Header {
    buffer: HeaderBuffer,
    name_offset: u16,
    name_len: u16,
    value_offset: u16,
    value_len: u16,
}

impl Header {
    pub const MAX_LEN_NAME: usize = u16::MAX as usize;
    pub const MAX_LEN_VALUE: usize = u16::MAX as usize;

    /// Builds a new header from a name and a string.
    ///
    /// # Example
    /// ```
    /// use ls_qpack_rs::Header;
    ///
    /// let header = Header::new("name", "bob");
    /// ```
    pub fn new<N, V>(name: N, value: V) -> Result<Self, HeaderError>
    where
        N: AsRef<str>,
        V: AsRef<str>,
    {
        let name = name.as_ref();
        let value = value.as_ref();

        if name.len() > Self::MAX_LEN_NAME {
            return Err(HeaderError::NameTooLong);
        }

        if value.len() > Self::MAX_LEN_VALUE {
            return Err(HeaderError::ValueTooLong);
        }

        let len = name.len() + value.len();
        let buffer = if len <= INLINE_SIZE {
            let mut data = [0; INLINE_SIZE];
            data[..name.len()].copy_from_slice(name.as_bytes());
            data[name.len()..len].copy_from_slice(value.as_bytes());
            HeaderBuffer::Inline(data)
        } else {
            HeaderBuffer::Heap([name.as_bytes(), value.as_bytes()].concat())
        };
        Ok(Self {
            buffer,
            name_offset: 0,
            name_len: name.len() as u16,
            value_offset: name.len() as u16,
            value_len: value.len() as u16,
        })
    }

    /// Returns the `name` field.
    #[inline]
    pub fn name(&self) -> &str {
        // UTF-8 validity is guaranteed at construction time: `new()` takes `AsRef<str>` and
        // `with_buffer()` validates with `std::str::from_utf8`. We use the checked version
        // here as a defense-in-depth measure, avoiding `unsafe`.
        std::str::from_utf8(
            &self.buffer.bytes()[self.name_offset as usize..][..self.name_len as usize],
        )
        .expect("Header name must be valid UTF-8 (validated at construction)")
    }

    /// Returns the `value` field.
    #[inline]
    pub fn value(&self) -> &str {
        // UTF-8 validity is guaranteed at construction time: `new()` takes `AsRef<str>` and
        // `with_buffer()` validates with `std::str::from_utf8`. We use the checked version
        // here as a defense-in-depth measure, avoiding `unsafe`.
        std::str::from_utf8(
            &self.buffer.bytes()[self.value_offset as usize..][..self.value_len as usize],
        )
        .expect("Header value must be valid UTF-8 (validated at construction)")
    }

    pub(crate) fn with_buffer(
        buffer: HeaderBuffer,
        name_offset: i32,
        name_len: u16,
        value_offset: i32,
        value_len: u16,
    ) -> Result<Self, HeaderError> {
        let name_offset = u16::try_from(name_offset).map_err(|_| HeaderError::NameTooLong)?;
        let value_offset = u16::try_from(value_offset).map_err(|_| HeaderError::ValueTooLong)?;
        let name_end = usize::from(name_offset) + usize::from(name_len);
        let value_end = usize::from(value_offset) + usize::from(value_len);
        let name = buffer
            .bytes()
            .get(name_offset as usize..name_end)
            .ok_or(HeaderError::NameTooLong)?;
        let value = buffer
            .bytes()
            .get(value_offset as usize..value_end)
            .ok_or(HeaderError::ValueTooLong)?;
        std::str::from_utf8(name).map_err(|_| HeaderError::NameInvalidUtf8)?;
        std::str::from_utf8(value).map_err(|_| HeaderError::ValueInvalidUtf8)?;

        Ok(Self {
            buffer,
            name_offset,
            name_len,
            value_offset,
            value_len,
        })
    }
}

impl Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name())
            .field("value", &self.value())
            .finish()
    }
}

/// Tries to convert something into a [`Header`].
///
/// # Examples
/// ```
/// use ls_qpack_rs::TryIntoHeader;
///
/// let header = ("name", "bob").try_into_header();
/// ```
pub trait TryIntoHeader {
    fn try_into_header(self) -> Result<Header, HeaderError>;

    /// Optionally borrow the same name and value without building an owned
    /// header. The encoder checks their lengths before copying them.
    /// Return `None` to use [`Self::try_into_header`] instead.
    fn as_header_pair(&self) -> Option<(&str, &str)> {
        None
    }
}

impl<N, V> TryFrom<(N, V)> for Header
where
    N: AsRef<str>,
    V: AsRef<str>,
{
    type Error = HeaderError;

    fn try_from(value: (N, V)) -> Result<Self, Self::Error> {
        Header::new(value.0, value.1)
    }
}

impl<N, V> TryIntoHeader for (N, V)
where
    N: AsRef<str>,
    V: AsRef<str>,
{
    fn try_into_header(self) -> Result<Header, HeaderError> {
        Header::new(self.0, self.1)
    }

    fn as_header_pair(&self) -> Option<(&str, &str)> {
        Some((self.0.as_ref(), self.1.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_headers_handle_inline_and_maximum_byte_lengths() {
        for len in [16, 17, u16::MAX as usize] {
            let name = "x".repeat(len);
            let value = "y".repeat(len);
            let Ok(header) = Header::new(&name, &value) else {
                panic!("unexpected rejection at {len} bytes");
            };
            assert_eq!(header.name(), name);
            assert_eq!(header.value(), value);
            assert_eq!(matches!(header.buffer, HeaderBuffer::Inline(_)), len == 16);
        }
    }
}
