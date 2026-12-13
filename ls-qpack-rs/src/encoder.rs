// Copyright 2022 Biagio Festa

//! Module for encoding operations.
//!
//! The main struct of this module is [`Encoder`].
//!
//! # Examples
//!
//! ## Only Static Table
//! ```
//! use ls_qpack_rs::encoder::Encoder;
//! use ls_qpack_rs::StreamId;
//!
//! let (enc_hdr, enc_stream) = Encoder::new()
//!     .encode_all(
//!         StreamId::new(0),
//!         [(":status", "404"), (":method", "connect")],
//!     )
//!     .unwrap()
//!     .into();
//!
//! // Using only static table. We don't expect stream data.
//! assert_eq!(enc_stream.len(), 0);
//! println!("Encoded data: {:?}", enc_hdr);
//! ```
use crate::header::TryIntoHeader;
use crate::StreamId;
use std::collections::HashMap;
use std::fmt::Debug;
use std::fmt::Display;
use std::marker::PhantomPinned;
use std::pin::Pin;

/// The kind of encoder error that occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncoderErrorKind {
    /// The header could not be converted (e.g., invalid UTF-8 or too long).
    InvalidHeader,
    /// The C encoder returned an error during initialization.
    InitFailed,
    /// The C encoder returned an error during encoding.
    EncodeFailed,
    /// The C encoder failed to finalize the header block.
    EndHeaderFailed,
    /// The C encoder returned an error when processing decoder stream data.
    FeedFailed,
}

/// Error during encoding operations.
pub struct EncoderError {
    kind: EncoderErrorKind,
}

impl EncoderError {
    /// Returns the kind of encoder error.
    pub fn kind(&self) -> EncoderErrorKind {
        self.kind
    }

    fn new(kind: EncoderErrorKind) -> Self {
        Self { kind }
    }
}

/// A QPACK encoder.
pub struct Encoder {
    inner: Pin<Box<InnerEncoder>>,
    // Staged names and values are packed contiguously, in field order.
    lengths: Vec<(u16, u16)>,
    input: Vec<u8>,
}

impl Encoder {
    /// Creates a new encoder.
    ///
    /// If not configured, this encoder will only make use of a static table.
    ///
    /// Once peer's settings has been received, you might want to allocate
    /// the dynamic table by means of [`Self::configure`].
    #[inline]
    pub fn new() -> Self {
        Self {
            inner: InnerEncoder::new(),
            lengths: Vec::new(),
            input: Vec::new(),
        }
    }

    /// Sets dynamic table size and it applies peer's settings.
    ///
    /// # Returns
    /// SDTC instruction (Set Dynamic Table Capacity) data. This should be
    /// transmitted to the peer via encoder stream.
    ///
    /// # Notes
    ///   * `dyn_table_size` can be `0` to avoid dynamic table.
    ///   * `dyn_table_size` cannot be larger than `max_table_size`.
    #[inline]
    pub fn configure(
        &mut self,
        max_table_size: u32,
        dyn_table_size: u32,
        max_blocked_streams: u32,
    ) -> Result<SDTCInstruction, EncoderError> {
        self.inner
            .as_mut()
            .init(max_table_size, dyn_table_size, max_blocked_streams)
            .map(SDTCInstruction)
    }

    /// Encodes an entire header block (a list of headers).
    ///
    /// # Returns
    /// The encoded data (see [`BuffersEncoded`]).
    ///
    /// # Examples
    /// ```
    /// use ls_qpack_rs::encoder::Encoder;
    /// use ls_qpack_rs::StreamId;
    ///
    /// let mut encoder = Encoder::new();
    /// let (enc_hdr, enc_stream) = encoder
    ///     .encode_all(
    ///         StreamId::new(0),
    ///         [(":status", "404"), (":method", "connect")],
    ///     )
    ///     .unwrap()
    ///     .into();
    /// ```
    pub fn encode_all<I, H>(
        &mut self,
        stream_id: StreamId,
        headers: I,
    ) -> Result<BuffersEncoded, EncoderError>
    where
        I: IntoIterator<Item = H>,
        H: TryIntoHeader,
    {
        let mut encoding = self.encoding(stream_id);

        for header in headers {
            encoding.append(header)?;
        }

        encoding.encode()
    }

    /// Encodes a list of headers in a sequential fashion way.
    ///
    /// This method is similar to [`Self::encode_all`]. However, instead of
    /// providing the entire list of header, it is possible to append a header step by step.
    ///
    /// See [`EncodingBlock`].
    ///
    /// # Examples
    /// ```
    /// use ls_qpack_rs::encoder::Encoder;
    /// use ls_qpack_rs::StreamId;
    ///
    /// let mut encoder = Encoder::new();
    /// let mut encoding_block = encoder.encoding(StreamId::new(0));
    ///
    /// encoding_block.append((":status", "404"));
    /// encoding_block.append((":method", "connect"));
    ///
    /// let (enc_hdr, enc_stream) = encoding_block.encode().unwrap().into();
    /// ```
    #[inline]
    pub fn encoding(&mut self, stream_id: StreamId) -> EncodingBlock<'_> {
        self.lengths.clear();
        self.input.clear();
        EncodingBlock {
            encoder: self,
            stream_id,
        }
    }

    /// Feeds data from decoder's buffer stream.
    pub fn feed<D>(&mut self, data: D) -> Result<(), EncoderError>
    where
        D: AsRef<[u8]>,
    {
        self.inner.as_mut().feed_decoder_data(data.as_ref())
    }

    /// Return estimated compression ratio until this point.
    ///
    /// Compression ratio is defined as size of the output divided by the size of the
    /// input, where output includes both header blocks and instructions sent
    /// on the encoder stream.
    #[inline]
    pub fn ratio(&self) -> f32 {
        self.inner.as_ref().ratio()
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// SDTC instruction
///
/// *Set Dynamic Table Capacity* data.
/// It is a buffer of data to be fed to the peer's decoder.
#[derive(Debug)]
pub struct SDTCInstruction(Box<[u8]>);

impl SDTCInstruction {
    /// Returns the buffer data.
    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.0
    }

    /// Takes the ownership returning the inner buffer data.
    #[inline]
    pub fn take(self) -> Box<[u8]> {
        self.0
    }
}

impl AsRef<[u8]> for SDTCInstruction {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.data()
    }
}

impl From<SDTCInstruction> for Box<[u8]> {
    fn from(sdtc_instruction: SDTCInstruction) -> Self {
        sdtc_instruction.0
    }
}

/// A header block being prepared for encoding.
///
/// Fields are validated on append and held until [`Self::encode`]. Dropping
/// the block before encoding leaves the encoder unchanged.
pub struct EncodingBlock<'a> {
    encoder: &'a mut Encoder,
    stream_id: StreamId,
}

impl EncodingBlock<'_> {
    /// Appends a header to encode.
    pub fn append<H>(&mut self, header: H) -> Result<&mut Self, EncoderError>
    where
        H: TryIntoHeader,
    {
        let invalid = |_| EncoderError::new(EncoderErrorKind::InvalidHeader);
        let owned;
        let (name, value) = match header.as_header_pair() {
            Some(pair) => pair,
            None => {
                owned = header
                    .try_into_header()
                    .map_err(|_| EncoderError::new(EncoderErrorKind::InvalidHeader))?;
                (owned.name(), owned.value())
            }
        };
        let name_len = u16::try_from(name.len()).map_err(invalid)?;
        let value_len = u16::try_from(value.len()).map_err(invalid)?;
        self.encoder.lengths.push((name_len, value_len));
        self.encoder.input.extend_from_slice(name.as_bytes());
        self.encoder.input.extend_from_slice(value.as_bytes());
        Ok(self)
    }

    /// Encodes the header block.
    pub fn encode(self) -> Result<BuffersEncoded, EncoderError> {
        // ls-qpack cannot cancel a block once it references the dynamic table.
        // Start only after all fallible conversions and user iteration are done.
        let mut inner = self.encoder.inner.as_mut();
        inner.as_mut().start_header_block(self.stream_id)?;
        let result = inner
            .as_mut()
            .encode_fields(&self.encoder.lengths, &mut self.encoder.input)
            .and_then(|()| inner.as_mut().end_header_block());
        if result.is_err() {
            inner.abort_header_block();
        }
        result
    }
}

/// The result of the encoding operation.
///
/// This is the result of [`Encoder::encode_all`] or [`EncodingBlock::encode`].
#[derive(Debug)]
pub struct BuffersEncoded {
    header: Box<[u8]>,
    stream: Box<[u8]>,
}

impl BuffersEncoded {
    /// The data buffer of encoded headers.
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    /// The buffer of the stream data for the decoder.
    pub fn stream(&self) -> &[u8] {
        &self.stream
    }

    pub fn take(self) -> (Box<[u8]>, Box<[u8]>) {
        self.into()
    }
}

impl From<BuffersEncoded> for (Box<[u8]>, Box<[u8]>) {
    fn from(buffers_encoded: BuffersEncoded) -> Self {
        (buffers_encoded.header, buffers_encoded.stream)
    }
}

// A QPACK instruction contains at most two prefixed integers, each up to
// 11 bytes for a u64. The block prefix has the same bound (lsqpack.h).
const MAX_PREFIX_SIZE: usize = 2 * 11;

/// Keep initialized storage across fields and blocks. Only the written prefix
/// is copied into the owned result.
#[derive(Default)]
struct OutputBuffer {
    bytes: Vec<u8>,
    written: usize,
}

impl OutputBuffer {
    fn prepare(&mut self, space: usize) -> &mut [u8] {
        let end = self.written + space;
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        &mut self.bytes[self.written..end]
    }

    fn data(&self) -> &[u8] {
        &self.bytes[..self.written]
    }
}

struct InnerEncoder {
    encoder: ls_qpack_rs_sys::lsqpack_enc,
    seqnos: Option<HashMap<StreamId, u32>>,
    enc_buffer: OutputBuffer,
    hdr_buffer: OutputBuffer,
    _marker: PhantomPinned,
}

impl InnerEncoder {
    fn new() -> Pin<Box<Self>> {
        let mut this = Box::new(Self {
            encoder: ls_qpack_rs_sys::lsqpack_enc::default(),
            seqnos: None,
            enc_buffer: OutputBuffer::default(),
            hdr_buffer: OutputBuffer::default(),
            _marker: PhantomPinned,
        });

        // SAFETY: `this.encoder` is a valid, default-initialized `lsqpack_enc` struct.
        // The null second argument indicates no logging context. `this` is a live Box
        // allocation so `&mut this.encoder` is a valid pointer.
        unsafe {
            ls_qpack_rs_sys::lsqpack_enc_preinit(&mut this.encoder, std::ptr::null_mut());
        }

        Box::into_pin(this)
    }

    fn init(
        self: Pin<&mut Self>,
        max_table_size: u32,
        dyn_table_size: u32,
        max_blocked_streams: u32,
    ) -> Result<Box<[u8]>, EncoderError> {
        // SAFETY: We only access plain data fields (encoder, buffer, sdtc_buffer_size)
        // through the unpinned reference — none of which are address-sensitive.
        // The PhantomPinned marker is never moved.
        let this = unsafe { self.get_unchecked_mut() };

        let mut buffer = vec![0; ls_qpack_rs_sys::LSQPACK_LONGEST_SDTC as usize];
        let mut sdtc_buffer_size = buffer.len();

        // SAFETY: `this.encoder` was pre-initialized by `lsqpack_enc_preinit` in `new()`.
        // The buffer is a freshly allocated Vec with `LSQPACK_LONGEST_SDTC` bytes of space.
        // `sdtc_buffer_size` is set to the buffer's capacity. All pointer arguments are valid.
        let result = unsafe {
            ls_qpack_rs_sys::lsqpack_enc_init(
                &mut this.encoder,
                std::ptr::null_mut(),
                max_table_size,
                dyn_table_size,
                max_blocked_streams,
                ls_qpack_rs_sys::lsqpack_enc_opts_LSQPACK_ENC_OPT_STAGE_2,
                buffer.as_mut_ptr(),
                &mut sdtc_buffer_size,
            )
        };

        if result == 0 {
            // Only dynamic references can leave a stream with outstanding blocks.
            if dyn_table_size > 0 {
                this.seqnos.get_or_insert_with(HashMap::new);
            }
            buffer.truncate(sdtc_buffer_size);
            Ok(buffer.into_boxed_slice())
        } else {
            Err(EncoderError::new(EncoderErrorKind::InitFailed))
        }
    }

    /// Returns error if another block is started before completing the previous.
    fn start_header_block(self: Pin<&mut Self>, stream_id: StreamId) -> Result<(), EncoderError> {
        // SAFETY: We only access plain data fields — none are address-sensitive.
        let this = unsafe { self.get_unchecked_mut() };

        let mut static_seqno = 0;
        let seqno = match &mut this.seqnos {
            Some(seqnos) => seqnos.entry(stream_id).or_default(),
            None => &mut static_seqno,
        };
        // SAFETY: `this.encoder` is a fully initialized encoder (preinit was called in `new()`).
        // `stream_id` and `seqno` are plain integer values.
        let result = unsafe {
            ls_qpack_rs_sys::lsqpack_enc_start_header(&mut this.encoder, stream_id.value(), *seqno)
        };

        if result == 0 {
            *seqno = seqno.wrapping_add(1);
            // Only a successful end takes the pending encoder instructions.
            this.hdr_buffer.written = 0;

            Ok(())
        } else {
            Err(EncoderError::new(EncoderErrorKind::EncodeFailed))
        }
    }

    fn abort_header_block(self: Pin<&mut Self>) {
        // SAFETY: The encoder remains pinned and start_header_block succeeded.
        let this = unsafe { self.get_unchecked_mut() };
        // SAFETY: If dynamic references prevent cancellation, close the block
        // with the maximum prefix space documented in lsqpack.h. Keep any
        // encoder instructions for the peer with the next successful block.
        unsafe {
            if ls_qpack_rs_sys::lsqpack_enc_cancel_header(&mut this.encoder) != 0 {
                let mut prefix = [0; MAX_PREFIX_SIZE];
                ls_qpack_rs_sys::lsqpack_enc_end_header(
                    &mut this.encoder,
                    prefix.as_mut_ptr(),
                    prefix.len(),
                    std::ptr::null_mut(),
                );
            }
        }
    }

    fn encode_fields(
        self: Pin<&mut Self>,
        lengths: &[(u16, u16)],
        mut input: &mut [u8],
    ) -> Result<(), EncoderError> {
        // SAFETY: The pinned encoder stays in place while we resize the buffers.
        let this = unsafe { self.get_unchecked_mut() };
        for &(name_len, value_len) in lengths {
            let (bytes, rest) = input.split_at_mut(usize::from(name_len) + usize::from(value_len));
            input = rest;
            let field = ls_qpack_rs_sys::lsxpack_header {
                buf: bytes.as_mut_ptr().cast(),
                name_len,
                val_offset: i32::from(name_len),
                val_len: value_len,
                ..Default::default()
            };

            // ls-qpack only uses Huffman when shorter. Reserve space for the raw
            // literal and its two integers up front to avoid re-encoding long fields.
            let space = bytes.len() + MAX_PREFIX_SIZE;
            // Static encoders never emit instructions. Give C a valid pointer
            // even in this case without reserving another copy of a large field.
            let enc = this
                .enc_buffer
                .prepare(if this.seqnos.is_some() { space } else { 1 });
            let hdr = this.hdr_buffer.prepare(space);
            let mut enc_size = enc.len();
            let mut hdr_size = hdr.len();

            // SAFETY: The split above bounds both strings within bytes. C only
            // borrows the field during this call. The output sizes match the slices.
            let status = unsafe {
                ls_qpack_rs_sys::lsqpack_enc_encode(
                    &mut this.encoder,
                    enc.as_mut_ptr(),
                    &mut enc_size,
                    hdr.as_mut_ptr(),
                    &mut hdr_size,
                    &field,
                    0,
                )
            };
            if status != ls_qpack_rs_sys::lsqpack_enc_status_LQES_OK {
                return Err(EncoderError::new(EncoderErrorKind::EncodeFailed));
            }
            this.enc_buffer.written += enc_size;
            this.hdr_buffer.written += hdr_size;
        }
        Ok(())
    }

    fn end_header_block(self: Pin<&mut Self>) -> Result<BuffersEncoded, EncoderError> {
        // SAFETY: The pinned encoder stays in place.
        let this = unsafe { self.get_unchecked_mut() };
        let mut prefix = [0; MAX_PREFIX_SIZE];
        // SAFETY: A block is active and the prefix fits in this stack buffer.
        let len = unsafe {
            ls_qpack_rs_sys::lsqpack_enc_end_header(
                &mut this.encoder,
                prefix.as_mut_ptr(),
                prefix.len(),
                std::ptr::null_mut(),
            )
        };
        if len <= 0 {
            return Err(EncoderError::new(EncoderErrorKind::EndHeaderFailed));
        }

        let header = [&prefix[..len as usize], this.hdr_buffer.data()].concat();
        let stream = Box::from(this.enc_buffer.data());
        this.enc_buffer.written = 0;
        Ok(BuffersEncoded {
            header: header.into_boxed_slice(),
            stream,
        })
    }

    fn feed_decoder_data(self: Pin<&mut Self>, data: &[u8]) -> Result<(), EncoderError> {
        // SAFETY: We only access plain data fields — none are address-sensitive.
        let this = unsafe { self.get_unchecked_mut() };

        // SAFETY: `this.encoder` is initialized. `data.as_ptr()` and `data.len()` describe
        // a valid byte slice. The C function reads exactly `data.len()` bytes.
        let result = unsafe {
            ls_qpack_rs_sys::lsqpack_enc_decoder_in(&mut this.encoder, data.as_ptr(), data.len())
        };

        if result == 0 {
            Ok(())
        } else {
            Err(EncoderError::new(EncoderErrorKind::FeedFailed))
        }
    }

    fn ratio(self: Pin<&Self>) -> f32 {
        // SAFETY: `self.encoder` is initialized. This is a read-only query.
        unsafe { ls_qpack_rs_sys::lsqpack_enc_ratio(&self.encoder) }
    }
}

impl Drop for InnerEncoder {
    fn drop(&mut self) {
        // SAFETY: `self.encoder` was initialized by `lsqpack_enc_preinit` (and possibly
        // `lsqpack_enc_init`). `lsqpack_enc_cleanup` frees all resources owned by the
        // C encoder. This is called exactly once during drop.
        unsafe { ls_qpack_rs_sys::lsqpack_enc_cleanup(&mut self.encoder) }
    }
}

// SAFETY: The C `lsqpack_enc` struct is a self-contained state machine. It uses no
// thread-local storage, no global mutable state, and no thread-affine resources. All
// internal raw pointers reference memory owned by the struct itself (allocated during
// init, freed during cleanup). It is safe to move an InnerEncoder to another thread.
unsafe impl Send for InnerEncoder {}

// SAFETY: All access to InnerEncoder goes through Pin<&mut Self> methods, meaning Rust's
// borrow checker guarantees exclusive access. The public Encoder API only exposes &mut self
// methods, so no concurrent &self access is possible. Shared references to the outer
// Encoder cannot invoke any mutation on the C state.
unsafe impl Sync for InnerEncoder {}

const _: () = {
    fn _assert_send<T: Send>() {}
    fn _assert_sync<T: Sync>() {}
    fn _assert_all() {
        _assert_send::<Encoder>();
        _assert_sync::<Encoder>();
    }
};

impl Debug for EncoderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncoderError")
            .field("kind", &self.kind)
            .finish()
    }
}

impl Display for EncoderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            EncoderErrorKind::InvalidHeader => write!(f, "invalid header"),
            EncoderErrorKind::InitFailed => write!(f, "encoder initialization failed"),
            EncoderErrorKind::EncodeFailed => write!(f, "encoding operation failed"),
            EncoderErrorKind::EndHeaderFailed => write!(f, "failed to finalize header block"),
            EncoderErrorKind::FeedFailed => write!(f, "failed to process decoder stream data"),
        }
    }
}

impl std::error::Error for EncoderError {}

#[cfg(test)]
mod tests {
    use super::Encoder;
    use super::EncoderErrorKind;
    use super::StreamId;
    use crate::decoder::Decoder;
    use crate::Header;

    #[test]
    fn custom_headers_use_the_conversion_fallback() {
        struct Custom(&'static str);
        impl crate::TryIntoHeader for Custom {
            fn try_into_header(self) -> Result<Header, crate::errors::HeaderError> {
                Header::new("x-custom", self.0)
            }
        }

        let mut encoder = Encoder::new();
        let mut block = encoder.encoding(0.into());
        block.append((":method", "GET")).unwrap();
        block.append(Custom("café")).unwrap();
        block.append(("x-empty", "")).unwrap();
        let encoded = block.encode().unwrap();
        let expected = Encoder::new()
            .encode_all(
                0.into(),
                [(":method", "GET"), ("x-custom", "café"), ("x-empty", "")],
            )
            .unwrap();
        assert_eq!(encoded.header(), expected.header());
    }

    #[test]
    fn reused_buffers_keep_output_owned_across_configuration() {
        let mut encoder = Encoder::new();
        let field = ("x-test", "example");
        let first = encoder.encode_all(0.into(), [field; 2]).unwrap();
        let mut decoder = Decoder::new(4096, 1);
        decoder
            .feed(encoder.configure(4096, 4096, 1).unwrap())
            .unwrap();
        let dynamic = encoder.encode_all(0.into(), [field; 2]).unwrap();
        let empty = encoder
            .encode_all(4.into(), [] as [(&str, &str); 0])
            .unwrap();
        assert_eq!(empty.header(), [0, 0]);
        assert!(empty.stream().is_empty());
        drop(encoder);

        assert!(first.stream().is_empty());
        assert!(!dynamic.stream().is_empty());
        for encoded in [first, dynamic] {
            decoder.feed(encoded.stream()).unwrap();
            let decoded = decoder
                .decode(0.into(), encoded.header())
                .unwrap()
                .take()
                .unwrap();
            assert_eq!(decoded.headers().len(), 2);
            assert_eq!(decoded.headers()[1].value(), field.1);
        }
    }

    #[test]
    fn large_path_round_trips_between_other_fields_and_requests() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(0, 0);
        let path = format!("/{}", "Z".repeat(5200));
        for (id, value) in [(0, "/first"), (4, path.as_str()), (8, "/x")] {
            let headers = [(":method", "GET"), (":path", value), ("x-end", "ok")];
            let encoded = encoder.encode_all(id.into(), headers).unwrap();
            if id == 4 {
                assert!(encoded.header().len() > 4096);
            }
            assert!(encoded.stream().is_empty());
            let decoded = decoder
                .decode(id.into(), encoded.header())
                .unwrap()
                .take()
                .unwrap();
            assert_eq!(decoded.headers().len(), headers.len());
            for (field, expected) in decoded.headers().iter().zip(headers) {
                assert_eq!((field.name(), field.value()), expected);
            }
        }
    }

    #[test]
    fn large_dynamic_insertion_round_trips() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(65536, 1);
        decoder
            .feed(encoder.configure(65536, 65536, 1).unwrap())
            .unwrap();
        let value = "a".repeat(16384);
        let mut block = encoder.encoding(0.into());
        for _ in 0..2 {
            block.append(("x-large", &value)).unwrap();
        }
        let encoded = block.encode().unwrap();
        assert!(encoded.header().len() > 4096);
        assert!(encoded.stream().len() > 4096);
        decoder.feed(encoded.stream()).unwrap();
        let decoded = decoder
            .decode(0.into(), encoded.header())
            .unwrap()
            .take()
            .unwrap();
        assert_eq!(decoded.headers().len(), 2);
        for field in decoded.headers() {
            assert_eq!(field.name(), "x-large");
            assert_eq!(field.value(), value);
        }
        encoder.feed(decoded.stream()).unwrap();
    }

    #[test]
    fn invalid_field_does_not_prevent_reuse() {
        let mut encoder = Encoder::new();
        let too_long = "x".repeat(Header::MAX_LEN_VALUE + 1);
        for invalid in [("x", too_long.as_str()), (too_long.as_str(), "x")] {
            let error = encoder
                .encode_all(0.into(), [(":method", "GET"), invalid])
                .unwrap_err();
            assert_eq!(error.kind(), EncoderErrorKind::InvalidHeader);
            encoder.encode_all(4.into(), [(":path", "/x")]).unwrap();
        }
    }

    #[test]
    fn abandoned_blocks_do_not_change_the_dynamic_table() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096, 1);
        decoder
            .feed(encoder.configure(4096, 4096, 1).unwrap())
            .unwrap();
        let repeated = ("x-test", "example");
        let too_long = "x".repeat(Header::MAX_LEN_VALUE + 1);
        let error = encoder
            .encode_all(0.into(), [repeated, repeated, ("x", &too_long)])
            .unwrap_err();
        assert_eq!(error.kind(), EncoderErrorKind::InvalidHeader);
        {
            let mut block = encoder.encoding(4.into());
            block.append(repeated).unwrap().append(repeated).unwrap();
        }
        let encoded = encoder.encode_all(8.into(), [repeated, repeated]).unwrap();
        assert!(!encoded.stream().is_empty());
        decoder.feed(encoded.stream()).unwrap();
        let decoded = decoder
            .decode(8.into(), encoded.header())
            .unwrap()
            .take()
            .unwrap();
        assert_eq!(decoded.headers().len(), 2);
        assert_eq!(decoded.headers()[1].value(), repeated.1);
        encoder.feed(decoded.stream()).unwrap();
    }

    #[test]
    fn abort_after_dynamic_insertion_preserves_peer_instructions() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096, 2);
        decoder
            .feed(encoder.configure(4096, 4096, 2).unwrap())
            .unwrap();

        // Simulate a native failure after an insertion. The C library cannot
        // cancel this block, and the next block may reference that insertion.
        let field = ("x-test", "example");
        let mut inner = encoder.inner.as_mut();
        inner.as_mut().start_header_block(0.into()).unwrap();
        let mut bytes = *b"x-testexamplex-testexample";
        inner
            .as_mut()
            .encode_fields(&[(6, 7); 2], &mut bytes)
            .unwrap();
        assert!(!inner.enc_buffer.data().is_empty());
        inner.abort_header_block();

        let encoded = encoder.encode_all(4.into(), [field]).unwrap();
        assert!(!encoded.stream().is_empty());
        decoder.feed(encoded.stream()).unwrap();
        let decoded = decoder
            .decode(4.into(), encoded.header())
            .unwrap()
            .take()
            .unwrap();
        assert_eq!(decoded.headers().len(), 1);
        assert_eq!(decoded.headers()[0].value(), field.1);
        encoder.feed(decoded.stream()).unwrap();
    }

    #[test]
    fn maximum_name_and_value_lengths_are_inclusive() {
        let name = "z".repeat(Header::MAX_LEN_NAME);
        let value = "Z".repeat(Header::MAX_LEN_VALUE);
        let encoded = Encoder::new()
            .encode_all(0.into(), [(name, value)])
            .unwrap();
        assert!(encoded.header().len() > u16::MAX as usize);
    }

    #[test]
    fn test_encoder_determinism_static() {
        let mut encoder = Encoder::new();

        let results = (0..1024)
            .map(|_| {
                encoder
                    .encode_all(StreamId::new(0), utilities::HEADERS_LIST_1)
                    .unwrap()
            })
            .collect::<Vec<_>>();

        assert!(results.iter().all(|b| b.header() == results[0].header()));
        assert!(results.iter().all(|b| b.stream().is_empty()));
    }

    mod utilities {
        pub(super) const HEADERS_LIST_1: [(&str, &str); 2] =
            [(":status", "404"), (":method", "connect")];
    }
}
