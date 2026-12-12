//! Length-delimited JSON framing over any byte stream.
//!
//! A frame is a four-byte big-endian body length followed by that many UTF-8 JSON
//! bytes. The limit is enforced before allocation, so a hostile or corrupted peer
//! cannot make the daemon reserve an unbounded buffer.

use std::io::{Read, Write};

use fw_core::error::{ErrorCode, FwError};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Largest accepted frame body.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Length prefix size in bytes.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// Encode one value into a length-delimited frame.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, FwError> {
    let body = serde_json::to_vec(value)
        .map_err(|_| FwError::new(ErrorCode::InternalError, "message encoding failed"))?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "message exceeds the frame size limit",
        )
        .with_detail("bytes", body.len().to_string()));
    }
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decode one frame from a buffer, returning the value and bytes consumed.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), FwError> {
    if bytes.len() < LENGTH_PREFIX_BYTES {
        return Err(FwError::new(
            ErrorCode::InvalidArgument,
            "frame is shorter than its length prefix",
        ));
    }
    let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
    prefix.copy_from_slice(&bytes[..LENGTH_PREFIX_BYTES]);
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 {
        return Err(FwError::new(
            ErrorCode::InvalidArgument,
            "frame declares an empty body",
        ));
    }
    if length > MAX_MESSAGE_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "frame declares a body beyond the size limit",
        )
        .with_detail("declared", length.to_string()));
    }
    let end = LENGTH_PREFIX_BYTES + length;
    if bytes.len() < end {
        return Err(FwError::new(
            ErrorCode::InvalidArgument,
            "frame body is truncated",
        ));
    }
    let value = serde_json::from_slice(&bytes[LENGTH_PREFIX_BYTES..end])
        .map_err(|_| FwError::new(ErrorCode::InvalidArgument, "frame body is not valid JSON"))?;
    Ok((value, end))
}

/// Read one frame from a stream. A clean end of stream returns `Ok(None)`.
pub fn read_frame<T: DeserializeOwned, R: Read>(reader: &mut R) -> Result<Option<T>, FwError> {
    let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
    if !read_exact_or_eof(reader, &mut prefix)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 {
        return Err(FwError::new(
            ErrorCode::InvalidArgument,
            "frame declares an empty body",
        ));
    }
    if length > MAX_MESSAGE_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "frame declares a body beyond the size limit",
        )
        .with_detail("declared", length.to_string()));
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|_| FwError::new(ErrorCode::InvalidArgument, "frame body is truncated"))?;
    let value = serde_json::from_slice(&body)
        .map_err(|_| FwError::new(ErrorCode::InvalidArgument, "frame body is not valid JSON"))?;
    Ok(Some(value))
}

/// Write one frame to a stream.
pub fn write_frame<T: Serialize, W: Write>(writer: &mut W, value: &T) -> Result<(), FwError> {
    let frame = encode_frame(value)?;
    writer
        .write_all(&frame)
        .map_err(|_| FwError::new(ErrorCode::InternalError, "failed to write a complete frame"))?;
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<bool, FwError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(FwError::new(
                    ErrorCode::InvalidArgument,
                    "frame length prefix is truncated",
                ))
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                return Err(FwError::new(
                    ErrorCode::InternalError,
                    "failed to read from the peer stream",
                ))
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_round_trip() {
        let value = serde_json::json!({"method": "system.status"});
        let frame = encode_frame(&value).expect("encode");
        let (decoded, consumed): (serde_json::Value, usize) = decode_frame(&frame).expect("decode");
        assert_eq!(decoded, value);
        assert_eq!(consumed, frame.len());
    }

    #[test]
    fn two_concatenated_frames_decode_in_order() {
        let first = encode_frame(&serde_json::json!({"n": 1})).expect("first");
        let second = encode_frame(&serde_json::json!({"n": 2})).expect("second");
        let mut buffer = first.clone();
        buffer.extend_from_slice(&second);
        let (a, used_a): (serde_json::Value, usize) = decode_frame(&buffer).expect("a");
        let (b, used_b): (serde_json::Value, usize) = decode_frame(&buffer[used_a..]).expect("b");
        assert_eq!(a["n"], 1);
        assert_eq!(b["n"], 2);
        assert_eq!(used_a + used_b, buffer.len());
    }

    #[test]
    fn short_prefix_is_rejected() {
        assert!(decode_frame::<serde_json::Value>(&[0, 0]).is_err());
    }

    #[test]
    fn zero_length_is_rejected() {
        assert!(decode_frame::<serde_json::Value>(&[0, 0, 0, 0]).is_err());
    }

    #[test]
    fn oversized_declaration_is_rejected_without_allocating() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&((MAX_MESSAGE_BYTES + 1) as u32).to_be_bytes());
        let error = decode_frame::<serde_json::Value>(&frame).expect_err("too large");
        assert_eq!(error.code(), ErrorCode::MessageTooLarge);
    }

    #[test]
    fn truncated_body_is_rejected() {
        let frame = encode_frame(&serde_json::json!({"a": "long value"})).expect("frame");
        let error =
            decode_frame::<serde_json::Value>(&frame[..frame.len() - 2]).expect_err("short");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn malformed_json_is_rejected() {
        let body = b"not json";
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(body);
        assert!(decode_frame::<serde_json::Value>(&frame).is_err());
    }

    #[test]
    fn stream_round_trip_and_clean_eof() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &serde_json::json!({"n": 7})).expect("write");
        let mut cursor = Cursor::new(buffer);
        let value: Option<serde_json::Value> = read_frame(&mut cursor).expect("read");
        assert_eq!(value.expect("some")["n"], 7);
        let end: Option<serde_json::Value> = read_frame(&mut cursor).expect("eof");
        assert!(end.is_none());
    }

    #[test]
    fn stream_truncated_prefix_is_rejected() {
        let mut cursor = Cursor::new(vec![0u8, 0u8]);
        let result: Result<Option<serde_json::Value>, FwError> = read_frame(&mut cursor);
        assert!(result.is_err());
    }
}
