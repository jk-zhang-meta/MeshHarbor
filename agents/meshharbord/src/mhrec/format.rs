// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe independent-frame binary format (`MHRec`) and pure-Rust Castagnoli CRC32C.
//!
//! Frame layout (little-endian):
//! `[magic "MHRC" (4B) | format_rev (u16) | frame_seq (u64) | payload_len (u32) |`
//! ` ts_start_ms (u64) | ts_end_ms (u64) | raw_offset_start (u64) | raw_offset_end (u64) |`
//! ` frame_kind (u8) | zstd_independent_frame (payload_len B) | crc32c (u32)]`
//!
//! `crc32c` covers the entire 51-byte header + compressed payload.

use std::io::{self, Read};

use thiserror::Error;

/// 4-byte ASCII magic identifying every framed `MHRec` record.
pub const MHREC_MAGIC: [u8; 4] = *b"MHRC";

/// Current binary framing revision.
pub const MHREC_FORMAT_REV: u16 = 1;

/// Fixed binary frame header size in bytes (4+2+8+4+8+8+8+8+1).
pub const MHREC_HEADER_LEN: usize = 51;

/// Trailing CRC32C checksum length in bytes.
pub const MHREC_TRAILER_LEN: usize = 4;

/// Total framing overhead per frame (header + CRC32C trailer).
pub const MHREC_FRAME_OVERHEAD: usize = MHREC_HEADER_LEN + MHREC_TRAILER_LEN;

/// Hard maximum compressed payload bytes per independent zstd frame (`256 KiB`).
pub const MAX_COMPRESSED_FRAME_BYTES: usize = 256 * 1024;

/// Hard maximum decompressed payload bytes per independent zstd frame (`2 MiB`).
pub const MAX_DECOMPRESSED_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Reserved publication headroom (`2 × 256 KiB + 64 KiB = 576 KiB`) ensuring replacement
/// frames and temp manifests are always written & fsynced BEFORE unlinking superseded tail frames.
pub const RESERVED_PUBLICATION_HEADROOM_BYTES: u64 = 576 * 1024;

/// Default per-session recording cap (`32 MiB` inclusive of keyframes, index, manifest, headroom).
pub const DEFAULT_SESSION_RECORDING_CAP_BYTES: u64 = 32 * 1024 * 1024;

/// Default immutable head segment cap (`4 MiB`).
pub const DEFAULT_HEAD_SEGMENT_CAP_BYTES: u64 = 4 * 1024 * 1024;

/// Castagnoli CRC32C polynomial in reflected (LSB-first) representation.
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Incremental Castagnoli CRC32C computation.
pub fn crc32c_update(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Compute Castagnoli CRC32C checksum over `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Typed kind discriminant for each independent `MHRec` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    Output = 1,
    Keyframe = 2,
    Resize = 3,
    CommandMarker = 4,
    CompactionGap = 5,
    KeyframeOmitted = 6,
}

impl FrameKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Output),
            2 => Some(Self::Keyframe),
            3 => Some(Self::Resize),
            4 => Some(Self::CommandMarker),
            5 => Some(Self::CompactionGap),
            6 => Some(Self::KeyframeOmitted),
            _ => None,
        }
    }
}

/// Decoded fixed header of one `MHRec` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub format_rev: u16,
    pub frame_seq: u64,
    pub payload_len: u32,
    pub ts_start_ms: u64,
    pub ts_end_ms: u64,
    pub raw_offset_start: u64,
    pub raw_offset_end: u64,
    pub frame_kind: FrameKind,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; MHREC_HEADER_LEN] {
        let mut buf = [0u8; MHREC_HEADER_LEN];
        buf[0..4].copy_from_slice(&MHREC_MAGIC);
        buf[4..6].copy_from_slice(&self.format_rev.to_le_bytes());
        buf[6..14].copy_from_slice(&self.frame_seq.to_le_bytes());
        buf[14..18].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[18..26].copy_from_slice(&self.ts_start_ms.to_le_bytes());
        buf[26..34].copy_from_slice(&self.ts_end_ms.to_le_bytes());
        buf[34..42].copy_from_slice(&self.raw_offset_start.to_le_bytes());
        buf[42..50].copy_from_slice(&self.raw_offset_end.to_le_bytes());
        buf[50] = self.frame_kind as u8;
        buf
    }

    pub fn decode(buf: &[u8; MHREC_HEADER_LEN]) -> Result<Self, MhRecFormatError> {
        if buf[0..4] != MHREC_MAGIC {
            return Err(MhRecFormatError::BadMagic);
        }
        let format_rev = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if format_rev != MHREC_FORMAT_REV {
            return Err(MhRecFormatError::UnsupportedRevision(format_rev));
        }
        let frame_seq = u64::from_le_bytes(buf[6..14].try_into().unwrap());
        let payload_len = u32::from_le_bytes(buf[14..18].try_into().unwrap());
        if (payload_len as usize) > MAX_COMPRESSED_FRAME_BYTES {
            return Err(MhRecFormatError::CompressedFrameTooLarge {
                bytes: payload_len as usize,
                limit: MAX_COMPRESSED_FRAME_BYTES,
            });
        }
        let ts_start_ms = u64::from_le_bytes(buf[18..26].try_into().unwrap());
        let ts_end_ms = u64::from_le_bytes(buf[26..34].try_into().unwrap());
        let raw_offset_start = u64::from_le_bytes(buf[34..42].try_into().unwrap());
        let raw_offset_end = u64::from_le_bytes(buf[42..50].try_into().unwrap());
        let frame_kind =
            FrameKind::from_u8(buf[50]).ok_or(MhRecFormatError::UnknownFrameKind(buf[50]))?;

        Ok(Self {
            format_rev,
            frame_seq,
            payload_len,
            ts_start_ms,
            ts_end_ms,
            raw_offset_start,
            raw_offset_end,
            frame_kind,
        })
    }

    pub fn total_wire_len(&self) -> usize {
        MHREC_FRAME_OVERHEAD + self.payload_len as usize
    }
}

/// Verified raw frame read from an `MHRec` segment (payload remains compressed until requested).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedFrame {
    pub header: FrameHeader,
    pub compressed_payload: Vec<u8>,
    pub crc32c: u32,
}

impl SealedFrame {
    /// Compress `raw_payload` into an independent zstd frame and seal with CRC32C over header+payload.
    pub fn seal(
        frame_seq: u64,
        ts_start_ms: u64,
        ts_end_ms: u64,
        raw_offset_start: u64,
        raw_offset_end: u64,
        frame_kind: FrameKind,
        raw_payload: &[u8],
        zstd_level: i32,
    ) -> Result<Self, MhRecFormatError> {
        if raw_payload.len() > MAX_DECOMPRESSED_FRAME_BYTES {
            return Err(MhRecFormatError::DecompressedFrameTooLarge {
                bytes: raw_payload.len(),
                limit: MAX_DECOMPRESSED_FRAME_BYTES,
            });
        }
        let compressed_payload =
            zstd::bulk::compress(raw_payload, zstd_level).map_err(MhRecFormatError::Io)?;
        if compressed_payload.len() > MAX_COMPRESSED_FRAME_BYTES {
            return Err(MhRecFormatError::CompressedFrameTooLarge {
                bytes: compressed_payload.len(),
                limit: MAX_COMPRESSED_FRAME_BYTES,
            });
        }
        let header = FrameHeader {
            format_rev: MHREC_FORMAT_REV,
            frame_seq,
            payload_len: compressed_payload.len() as u32,
            ts_start_ms,
            ts_end_ms,
            raw_offset_start,
            raw_offset_end,
            frame_kind,
        };
        let header_bytes = header.encode();
        let c = crc32c_update(0, &header_bytes);
        let checksum = crc32c_update(c, &compressed_payload);
        Ok(Self {
            header,
            compressed_payload,
            crc32c: checksum,
        })
    }

    /// Encode header + compressed payload + trailing CRC32C into exact wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header.total_wire_len());
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.compressed_payload);
        out.extend_from_slice(&self.crc32c.to_le_bytes());
        out
    }

    /// Safely decompress this independent zstd frame, strictly bounded by `MAX_DECOMPRESSED_FRAME_BYTES`.
    pub fn decompress(&self) -> Result<Vec<u8>, MhRecFormatError> {
        let decoder = zstd::stream::read::Decoder::new(self.compressed_payload.as_slice())
            .map_err(MhRecFormatError::Io)?;
        let mut limited = decoder.take((MAX_DECOMPRESSED_FRAME_BYTES + 1) as u64);
        let mut out = Vec::new();
        limited.read_to_end(&mut out).map_err(MhRecFormatError::Io)?;
        if out.len() > MAX_DECOMPRESSED_FRAME_BYTES {
            return Err(MhRecFormatError::DecompressedFrameTooLarge {
                bytes: out.len(),
                limit: MAX_DECOMPRESSED_FRAME_BYTES,
            });
        }
        Ok(out)
    }

    /// Decode and CRC32C-verify one frame from the front of `slice`, returning `(frame, bytes_consumed)`.
    pub fn decode_from_slice(slice: &[u8]) -> Result<(Self, usize), MhRecFormatError> {
        if slice.len() < MHREC_FRAME_OVERHEAD {
            return Err(MhRecFormatError::TruncatedFrame);
        }
        let header_arr: &[u8; MHREC_HEADER_LEN] = slice[..MHREC_HEADER_LEN].try_into().unwrap();
        let header = FrameHeader::decode(header_arr)?;
        let total = header.total_wire_len();
        if slice.len() < total {
            return Err(MhRecFormatError::TruncatedFrame);
        }
        let payload_start = MHREC_HEADER_LEN;
        let payload_end = payload_start + header.payload_len as usize;
        let compressed_payload = &slice[payload_start..payload_end];
        let expected_crc =
            u32::from_le_bytes(slice[payload_end..total].try_into().unwrap());
        let actual_crc = crc32c(&slice[..payload_end]);
        if actual_crc != expected_crc {
            return Err(MhRecFormatError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        Ok((
            Self {
                header,
                compressed_payload: compressed_payload.to_vec(),
                crc32c: expected_crc,
            },
            total,
        ))
    }
}

#[derive(Debug, Error)]
pub enum MhRecFormatError {
    #[error("bad MHRec magic header")]
    BadMagic,
    #[error("unsupported MHRec format revision {0}")]
    UnsupportedRevision(u16),
    #[error("unknown MHRec frame kind {0}")]
    UnknownFrameKind(u8),
    #[error("truncated MHRec frame")]
    TruncatedFrame,
    #[error("CRC32C mismatch (expected 0x{expected:08x}, actual 0x{actual:08x})")]
    CrcMismatch { expected: u32, actual: u32 },
    #[error("compressed frame size {bytes} exceeds limit {limit}")]
    CompressedFrameTooLarge { bytes: usize, limit: usize },
    #[error("decompressed frame size {bytes} exceeds limit {limit}")]
    DecompressedFrameTooLarge { bytes: usize, limit: usize },
    #[error("MHRec I/O or compression error: {0}")]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_standard_castagnoli_test_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);
    }

    #[test]
    fn frame_roundtrip_and_crc_covers_header_and_payload() {
        let raw = b"hello meshharbor terminal recording output!\r\n";
        let frame = SealedFrame::seal(7, 1000, 1050, 0, raw.len() as u64, FrameKind::Output, raw, 3)
            .expect("seal");
        let wire = frame.to_wire_bytes();
        assert_eq!(&wire[0..4], b"MHRC");

        let (decoded, consumed) = SealedFrame::decode_from_slice(&wire).expect("decode");
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, frame);
        assert_eq!(decoded.decompress().expect("decompress"), raw);

        // Flip 1 bit in header (frame_seq byte) -> CRC32C MUST detect it!
        let mut bad_header = wire.clone();
        bad_header[8] ^= 0x01;
        assert!(matches!(
            SealedFrame::decode_from_slice(&bad_header),
            Err(MhRecFormatError::CrcMismatch { .. })
        ));

        // Flip 1 bit in compressed payload -> CRC32C MUST detect it!
        let mut bad_payload = wire.clone();
        bad_payload[MHREC_HEADER_LEN] ^= 0x80;
        assert!(matches!(
            SealedFrame::decode_from_slice(&bad_payload),
            Err(MhRecFormatError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn oversized_uncompressed_and_compressed_frames_are_rejected() {
        let too_big_raw = vec![0u8; MAX_DECOMPRESSED_FRAME_BYTES + 1];
        assert!(matches!(
            SealedFrame::seal(1, 0, 1, 0, 1, FrameKind::Output, &too_big_raw, 1),
            Err(MhRecFormatError::DecompressedFrameTooLarge { .. })
        ));

        // Incompressible pseudorandom > 256 KiB payload cannot fit MAX_COMPRESSED_FRAME_BYTES.
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        let mut random_bytes = vec![0u8; 320 * 1024];
        for b in &mut random_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        assert!(matches!(
            SealedFrame::seal(2, 0, 1, 0, random_bytes.len() as u64, FrameKind::Keyframe, &random_bytes, 1),
            Err(MhRecFormatError::CompressedFrameTooLarge { .. })
        ));
    }
}
