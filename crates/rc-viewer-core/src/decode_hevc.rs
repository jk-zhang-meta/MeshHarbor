// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Clean-room ITU-T H.265 / HEVC Annex-B parser, HVCC converter, VPS/SPS/PPS
//! parameter-set tracker, Annex-B parameter injection, and SPS VUI / bit-depth parser.

use crate::decode::{
    BitstreamColorMeta, ColorRange, ColorSpace, DecodeError, RbspBitReader, SpsColorParseResult,
    nal_to_rbsp, split_annexb_nals_strict,
};

// ITU-T H.265 Table 7-1 NAL unit type codes.
pub const HEVC_NAL_TRAIL_N: u8 = 0;
pub const HEVC_NAL_TRAIL_R: u8 = 1;
pub const HEVC_NAL_BLA_W_LP: u8 = 16;
pub const HEVC_NAL_IDR_W_RADL: u8 = 19;
pub const HEVC_NAL_IDR_N_LP: u8 = 20;
pub const HEVC_NAL_CRA_NUT: u8 = 21;
pub const HEVC_NAL_VPS: u8 = 32;
pub const HEVC_NAL_SPS: u8 = 33;
pub const HEVC_NAL_PPS: u8 = 34;
pub const HEVC_NAL_AUD: u8 = 35;
pub const HEVC_NAL_EOS: u8 = 36;
pub const HEVC_NAL_EOB: u8 = 37;
pub const HEVC_NAL_FD: u8 = 38;
pub const HEVC_NAL_SEI_PREFIX: u8 = 39;
pub const HEVC_NAL_SEI_SUFFIX: u8 = 40;

/// Extract the 6-bit HEVC `nal_unit_type` from a valid 2-byte HEVC NAL header.
/// Returns `None` if the NAL is shorter than 2 bytes, has `forbidden_zero_bit != 0`,
/// or has illegal `nuh_temporal_id_plus1 == 0`.
#[inline]
pub fn hevc_nal_type(nal: &[u8]) -> Option<u8> {
    if nal.len() < 2 {
        return None;
    }
    if (nal[0] & 0x80) != 0 {
        return None;
    }
    if (nal[1] & 0x07) == 0 {
        return None;
    }
    Some((nal[0] >> 1) & 0x3F)
}

/// True iff `nal_type` is an HEVC IRAP (BLA / IDR / CRA) random-access picture.
#[inline]
pub const fn hevc_is_irap(nal_type: u8) -> bool {
    nal_type >= HEVC_NAL_BLA_W_LP && nal_type <= HEVC_NAL_CRA_NUT
}

/// Parsed HEVC Annex-B access unit with extracted VPS/SPS/PPS and 4-byte big-endian
/// length-prefixed HVCC sample payload (ISO/IEC 14496-15).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HevcAnnexBParse {
    pub vps: Vec<Vec<u8>>,
    pub sps: Vec<Vec<u8>>,
    pub pps: Vec<Vec<u8>>,
    /// 4-byte big-endian length-prefixed VCL / SEI NALUs (excluding VPS/SPS/PPS/AUD/FD).
    pub hvcc_sample: Vec<u8>,
    pub has_idr_or_cra: bool,
    pub has_vcl: bool,
}

/// Parse an HEVC Annex-B access unit into extracted VPS/SPS/PPS NALUs and a 4-byte
/// big-endian length-prefixed HVCC sample buffer.
pub fn parse_hevc_annexb_to_hvcc(annexb: &[u8]) -> Result<HevcAnnexBParse, DecodeError> {
    let nals = split_annexb_nals_strict(annexb);
    let mut parsed = HevcAnnexBParse::default();
    if nals.is_empty() {
        return Ok(parsed);
    }

    parsed.hvcc_sample.reserve(annexb.len());
    for nal in nals {
        let Some(nal_type) = hevc_nal_type(nal) else {
            continue;
        };
        match nal_type {
            HEVC_NAL_VPS
                if nal.len() >= 4
                    && !parsed.vps.iter().any(|existing| existing.as_slice() == nal) =>
            {
                parsed.vps.push(nal.to_vec());
            }
            HEVC_NAL_SPS
                if nal.len() >= 4
                    && !parsed.sps.iter().any(|existing| existing.as_slice() == nal) =>
            {
                parsed.sps.push(nal.to_vec());
            }
            HEVC_NAL_PPS
                if nal.len() >= 3
                    && !parsed.pps.iter().any(|existing| existing.as_slice() == nal) =>
            {
                parsed.pps.push(nal.to_vec());
            }
            HEVC_NAL_AUD | HEVC_NAL_EOS | HEVC_NAL_EOB | HEVC_NAL_FD => {}
            0..=31 => {
                let nal_len = u32::try_from(nal.len()).map_err(|_| {
                    DecodeError::RecoverableStreamError("HEVC NAL exceeds 4 GiB HVCC limit".into())
                })?;
                if hevc_is_irap(nal_type) {
                    parsed.has_idr_or_cra = true;
                }
                parsed.has_vcl = true;
                parsed.hvcc_sample.extend_from_slice(&nal_len.to_be_bytes());
                parsed.hvcc_sample.extend_from_slice(nal);
            }
            HEVC_NAL_SEI_PREFIX | HEVC_NAL_SEI_SUFFIX => {
                let nal_len = u32::try_from(nal.len()).map_err(|_| {
                    DecodeError::RecoverableStreamError("HEVC SEI exceeds 4 GiB HVCC limit".into())
                })?;
                parsed.hvcc_sample.extend_from_slice(&nal_len.to_be_bytes());
                parsed.hvcc_sample.extend_from_slice(nal);
            }
            _ => {}
        }
    }

    Ok(parsed)
}

/// Outcome of feeding newly parsed HEVC parameter sets into [`HevcParamSetTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HevcParamSetUpdate {
    pub changed: bool,
    pub ready: bool,
}

/// Tracks active HEVC VPS/SPS/PPS parameter sets and detects mid-stream parameter
/// changes requiring hardware decoder reconfiguration (VideoToolbox / Media Foundation).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HevcParamSetTracker {
    vps: Vec<Vec<u8>>,
    sps: Vec<Vec<u8>>,
    pps: Vec<Vec<u8>>,
}

impl HevcParamSetTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn vps_list(&self) -> &[Vec<u8>] {
        &self.vps
    }

    pub fn sps_list(&self) -> &[Vec<u8>] {
        &self.sps
    }

    pub fn pps_list(&self) -> &[Vec<u8>] {
        &self.pps
    }

    pub fn is_ready(&self) -> bool {
        !self.vps.is_empty() && !self.sps.is_empty() && !self.pps.is_empty()
    }

    pub fn clear(&mut self) {
        self.vps.clear();
        self.sps.clear();
        self.pps.clear();
    }

    pub fn update(&mut self, parsed: &HevcAnnexBParse) -> HevcParamSetUpdate {
        let mut changed = false;
        if !parsed.vps.is_empty() && parsed.vps != self.vps {
            self.vps = parsed.vps.clone();
            changed = true;
        }
        if !parsed.sps.is_empty() && parsed.sps != self.sps {
            self.sps = parsed.sps.clone();
            changed = true;
        }
        if !parsed.pps.is_empty() && parsed.pps != self.pps {
            self.pps = parsed.pps.clone();
            changed = true;
        }
        HevcParamSetUpdate {
            changed,
            ready: self.is_ready(),
        }
    }

    /// Prepend cached Annex-B VPS/SPS/PPS in front of an HEVC IRAP access unit whenever
    /// any of the three parameter sets is missing from `packet` (required by Windows
    /// Media Foundation HEVC hardware MFTs on random-access / recovery frames).
    pub fn ensure_annexb_param_sets(&self, packet: &[u8], parsed: &HevcAnnexBParse) -> Vec<u8> {
        if !self.is_ready() || !parsed.has_idr_or_cra {
            return packet.to_vec();
        }
        let need_vps = parsed.vps.is_empty();
        let need_sps = parsed.sps.is_empty();
        let need_pps = parsed.pps.is_empty();
        if !need_vps && !need_sps && !need_pps {
            return packet.to_vec();
        }

        // Assemble in ITU-T H.265 §7.4.2.4.4 AU order:
        //   1. Any existing Access Unit Delimiter (AUD = 35) MUST remain first.
        //   2. Parameter sets strictly in dependency order: VPS -> SPS -> PPS
        //      (preferring sets present in the incoming AU, filling missing ones from cache).
        //   3. All remaining NAL units (SEI/VCL/etc.) in original order.
        const HEVC_NAL_AUD: u8 = 35;
        let vps_src: &[Vec<u8>] = if need_vps { &self.vps } else { &parsed.vps };
        let sps_src: &[Vec<u8>] = if need_sps { &self.sps } else { &parsed.sps };
        let pps_src: &[Vec<u8>] = if need_pps { &self.pps } else { &parsed.pps };
        let incoming_nals = split_annexb_nals_strict(packet);

        let mut out = Vec::with_capacity(
            packet.len()
                + vps_src.iter().map(|n| 4 + n.len()).sum::<usize>()
                + sps_src.iter().map(|n| 4 + n.len()).sum::<usize>()
                + pps_src.iter().map(|n| 4 + n.len()).sum::<usize>(),
        );
        for nal in &incoming_nals {
            if hevc_nal_type(nal) == Some(HEVC_NAL_AUD) {
                out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                out.extend_from_slice(nal);
            }
        }
        for nal in vps_src.iter().chain(sps_src.iter()).chain(pps_src.iter()) {
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(nal);
        }
        for nal in incoming_nals {
            if matches!(
                hevc_nal_type(nal),
                Some(HEVC_NAL_AUD | HEVC_NAL_VPS | HEVC_NAL_SPS | HEVC_NAL_PPS)
            ) {
                continue;
            }
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(nal);
        }
        out
    }
}

/// Decoded HEVC SPS metadata (bit depth + optional VUI color metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HevcSpsMeta {
    pub width: u32,
    pub height: u32,
    pub bit_depth_luma: u8,
    pub chroma_format_idc: u8,
    pub vui_color: Option<BitstreamColorMeta>,
}

/// Inspect any HEVC SPS NAL units present in `annexb` and return VUI color metadata,
/// distinguishing absent SPS from SPS without VUI color metadata.
pub fn inspect_hevc_sps_vui_color(annexb: &[u8]) -> SpsColorParseResult {
    let mut saw_sps = false;
    let mut last_color = None;
    for nal in split_annexb_nals_strict(annexb) {
        if hevc_nal_type(nal) != Some(HEVC_NAL_SPS) || nal.len() < 4 {
            continue;
        }
        saw_sps = true;
        last_color = parse_hevc_sps_meta(&nal[2..]).and_then(|m| m.vui_color);
    }
    if !saw_sps {
        SpsColorParseResult::NoSpsPresent
    } else if let Some(meta) = last_color {
        SpsColorParseResult::SpsWithColor(meta)
    } else {
        SpsColorParseResult::SpsWithoutColor
    }
}

/// Extract the latest HEVC SPS metadata (`width`, `height`, `bit_depth_luma`, `vui_color`)
/// from an Annex-B packet, if an SPS NAL is present and syntactically valid.
pub fn inspect_hevc_sps_meta(annexb: &[u8]) -> Option<HevcSpsMeta> {
    let mut last = None;
    for nal in split_annexb_nals_strict(annexb) {
        if hevc_nal_type(nal) != Some(HEVC_NAL_SPS) || nal.len() < 4 {
            continue;
        }
        if let Some(meta) = parse_hevc_sps_meta(&nal[2..]) {
            last = Some(meta);
        }
    }
    last
}

fn skip_hevc_profile_tier_level(br: &mut RbspBitReader<'_>, max_sub_layers_minus1: usize) -> Option<()> {
    // general_profile_space(2) + tier(1) + profile_idc(5) + compatibility_flags(32)
    // + constraint_indicator_flags(48) + general_level_idc(8) = 96 bits.
    let _ = br.read_bits(32)?;
    let _ = br.read_bits(32)?;
    let _ = br.read_bits(32)?;

    if max_sub_layers_minus1 > 6 {
        return None;
    }
    let mut sub_profile_present = [false; 7];
    let mut sub_level_present = [false; 7];
    for i in 0..max_sub_layers_minus1 {
        sub_profile_present[i] = br.read_bit()? == 1;
        sub_level_present[i] = br.read_bit()? == 1;
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            let _reserved = br.read_bits(2)?;
        }
    }
    for i in 0..max_sub_layers_minus1 {
        if sub_profile_present[i] {
            let _ = br.read_bits(32)?;
            let _ = br.read_bits(32)?;
            let _ = br.read_bits(24)?;
        }
        if sub_level_present[i] {
            let _ = br.read_bits(8)?;
        }
    }
    Some(())
}

fn skip_hevc_scaling_list_data(br: &mut RbspBitReader<'_>) -> Option<()> {
    for size_id in 0..4usize {
        let matrix_step = if size_id == 3 { 3 } else { 1 };
        let mut matrix_id = 0usize;
        while matrix_id < 6 {
            let pred_mode_flag = br.read_bit()?;
            if pred_mode_flag == 0 {
                let _delta = br.read_ue()?;
            } else {
                let coef_num = 64usize.min(1usize << (4 + (size_id << 1)));
                if size_id > 1 {
                    let _dc_minus8 = br.read_se()?;
                }
                for _ in 0..coef_num {
                    let _delta_coef = br.read_se()?;
                }
            }
            matrix_id += matrix_step;
        }
    }
    Some(())
}

fn skip_hevc_short_term_rps(
    br: &mut RbspBitReader<'_>,
    st_rps_idx: usize,
    num_short_term_ref_pic_sets: usize,
    num_delta_pocs: &mut [usize],
) -> Option<()> {
    let inter_pred = if st_rps_idx != 0 { br.read_bit()? == 1 } else { false };
    if inter_pred {
        let delta_idx_minus1 = if st_rps_idx == num_short_term_ref_pic_sets {
            br.read_ue()? as usize
        } else {
            0
        };
        let ref_idx = st_rps_idx.checked_sub(delta_idx_minus1 + 1)?;
        let _delta_rps_sign = br.read_bit()?;
        let _abs_delta_rps_minus1 = br.read_ue()?;
        let ref_count = *num_delta_pocs.get(ref_idx)?;
        let mut count = 0usize;
        for _ in 0..=ref_count {
            let used = br.read_bit()? == 1;
            let use_delta = if !used { br.read_bit()? == 1 } else { true };
            if used || use_delta {
                count += 1;
            }
        }
        if st_rps_idx < num_delta_pocs.len() {
            num_delta_pocs[st_rps_idx] = count;
        }
    } else {
        let num_neg = br.read_ue()? as usize;
        let num_pos = br.read_ue()? as usize;
        if num_neg > 16 || num_pos > 16 {
            return None;
        }
        for _ in 0..num_neg {
            let _ = br.read_ue()?;
            let _ = br.read_bit()?;
        }
        for _ in 0..num_pos {
            let _ = br.read_ue()?;
            let _ = br.read_bit()?;
        }
        if st_rps_idx < num_delta_pocs.len() {
            num_delta_pocs[st_rps_idx] = num_neg + num_pos;
        }
    }
    Some(())
}

/// Parse an ITU-T H.265 `seq_parameter_set_rbsp()` payload (bytes AFTER the 2-byte NAL header).
pub fn parse_hevc_sps_meta(sps_payload: &[u8]) -> Option<HevcSpsMeta> {
    let rbsp = nal_to_rbsp(sps_payload);
    let mut br = RbspBitReader::new(&rbsp);

    let _vps_id = br.read_bits(4)?;
    let max_sub_layers_minus1 = br.read_bits(3)? as usize;
    let _temporal_id_nesting = br.read_bit()?;
    skip_hevc_profile_tier_level(&mut br, max_sub_layers_minus1)?;

    let _sps_id = br.read_ue()?;
    let chroma_format_idc = br.read_ue()?;
    if chroma_format_idc > 3 {
        return None;
    }
    if chroma_format_idc == 3 {
        let _separate_colour_plane = br.read_bit()?;
    }
    let pic_w = br.read_ue()?;
    let pic_h = br.read_ue()?;

    let mut crop_l = 0u32;
    let mut crop_r = 0u32;
    let mut crop_t = 0u32;
    let mut crop_b = 0u32;
    if br.read_bit()? == 1 {
        crop_l = br.read_ue()?;
        crop_r = br.read_ue()?;
        crop_t = br.read_ue()?;
        crop_b = br.read_ue()?;
    }
    let (sub_w, sub_h) = match chroma_format_idc {
        1 => (2u32, 2u32),
        2 => (2u32, 1u32),
        _ => (1u32, 1u32),
    };
    let width = pic_w.saturating_sub((crop_l.saturating_add(crop_r)).saturating_mul(sub_w));
    let height = pic_h.saturating_sub((crop_t.saturating_add(crop_b)).saturating_mul(sub_h));

    let bit_depth_luma_minus8 = br.read_ue()?;
    let _bit_depth_chroma_minus8 = br.read_ue()?;
    let bit_depth_luma = u8::try_from(bit_depth_luma_minus8.saturating_add(8)).ok()?;

    let log2_max_poc_lsb_minus4 = br.read_ue()?;
    if log2_max_poc_lsb_minus4 > 12 {
        return None;
    }

    let sub_layer_ordering = br.read_bit()? == 1;
    let start_layer = if sub_layer_ordering {
        0
    } else {
        max_sub_layers_minus1
    };
    for _ in start_layer..=max_sub_layers_minus1 {
        let _ = br.read_ue()?; // sps_max_dec_pic_buffering_minus1
        let _ = br.read_ue()?; // sps_max_num_reorder_pics
        let _ = br.read_ue()?; // sps_max_latency_increase_plus1
    }

    let _ = br.read_ue()?; // log2_min_luma_coding_block_size_minus3
    let _ = br.read_ue()?; // log2_diff_max_min_luma_coding_block_size
    let _ = br.read_ue()?; // log2_min_luma_transform_block_size_minus2
    let _ = br.read_ue()?; // log2_diff_max_min_luma_transform_block_size
    let _ = br.read_ue()?; // max_transform_hierarchy_depth_inter
    let _ = br.read_ue()?; // max_transform_hierarchy_depth_intra

    if br.read_bit()? == 1 && br.read_bit()? == 1 {
        skip_hevc_scaling_list_data(&mut br)?;
    }

    let _amp = br.read_bit()?;
    let _sao = br.read_bit()?;
    if br.read_bit()? == 1 {
        // pcm_enabled_flag
        let _ = br.read_bits(4)?; // pcm_sample_bit_depth_luma_minus1
        let _ = br.read_bits(4)?; // pcm_sample_bit_depth_chroma_minus1
        let _ = br.read_ue()?; // log2_min_pcm_luma_coding_block_size_minus3
        let _ = br.read_ue()?; // log2_diff_max_min_pcm_luma_coding_block_size
        let _ = br.read_bit()?; // pcm_loop_filter_disabled_flag
    }

    let num_st_rps = br.read_ue()? as usize;
    if num_st_rps > 64 {
        return None;
    }
    let mut num_delta_pocs = vec![0usize; num_st_rps];
    for idx in 0..num_st_rps {
        skip_hevc_short_term_rps(&mut br, idx, num_st_rps, &mut num_delta_pocs)?;
    }

    if br.read_bit()? == 1 {
        // long_term_ref_pics_present_flag
        let num_lt = br.read_ue()? as usize;
        if num_lt > 32 {
            return None;
        }
        let poc_bits = (log2_max_poc_lsb_minus4 + 4) as usize;
        for _ in 0..num_lt {
            let _ = br.read_bits(poc_bits)?;
            let _ = br.read_bit()?;
        }
    }

    let _temporal_mvp = br.read_bit()?;
    let _strong_intra_smoothing = br.read_bit()?;

    let vui_color = if br.read_bit()? == 1 {
        parse_hevc_vui_color(&mut br)
    } else {
        None
    };

    Some(HevcSpsMeta {
        width,
        height,
        bit_depth_luma,
        chroma_format_idc: chroma_format_idc as u8,
        vui_color,
    })
}

fn parse_hevc_vui_color(br: &mut RbspBitReader<'_>) -> Option<BitstreamColorMeta> {
    if br.read_bit()? == 1 {
        let aspect_ratio_idc = br.read_bits(8)?;
        if aspect_ratio_idc == 255 {
            let _ = br.read_bits(16)?;
            let _ = br.read_bits(16)?;
        }
    }
    if br.read_bit()? == 1 {
        let _ = br.read_bit()?;
    }
    if br.read_bit()? == 0 {
        return None;
    }
    let _video_format = br.read_bits(3)?;
    let full_range = br.read_bit()? == 1;
    let color_range = if full_range {
        ColorRange::Full
    } else {
        ColorRange::Limited
    };
    let color_space = if br.read_bit()? == 1 {
        let _colour_primaries = br.read_bits(8)?;
        let _transfer_chars = br.read_bits(8)?;
        let matrix_coeffs = br.read_bits(8)?;
        match matrix_coeffs {
            1 => ColorSpace::Bt709,
            5 | 6 => ColorSpace::Bt601,
            9 | 10 => ColorSpace::Bt2020,
            _ => ColorSpace::Unspecified,
        }
    } else {
        ColorSpace::Unspecified
    };
    Some(BitstreamColorMeta {
        color_space,
        color_range,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u8,
        bits_used: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits_used: 0,
            }
        }

        fn write_bit(&mut self, b: u32) {
            self.cur = (self.cur << 1) | ((b & 1) as u8);
            self.bits_used += 1;
            if self.bits_used == 8 {
                self.bytes.push(self.cur);
                self.cur = 0;
                self.bits_used = 0;
            }
        }

        fn write_bits(&mut self, val: u32, n: usize) {
            for shift in (0..n).rev() {
                self.write_bit((val >> shift) & 1);
            }
        }

        fn write_ue(&mut self, val: u32) {
            let code_num = val + 1;
            let bits = 32 - code_num.leading_zeros() as usize;
            let zeros = bits - 1;
            for _ in 0..zeros {
                self.write_bit(0);
            }
            self.write_bits(code_num, bits);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits_used > 0 {
                self.cur <<= 8 - self.bits_used;
                self.bytes.push(self.cur);
            }
            self.bytes
        }
    }

    /// Synthesize a valid HEVC SPS RBSP (with 2-byte NAL header `0x42 0x01`) for testing.
    fn make_hevc_sps_nal(
        width: u32,
        height: u32,
        bit_depth_minus8: u32,
        vui: Option<(bool, u32)>,
    ) -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.write_bits(0, 4); // vps_id
        bw.write_bits(0, 3); // max_sub_layers_minus1
        bw.write_bit(1); // temporal_id_nesting_flag
        // profile_tier_level (96 bits)
        bw.write_bits(0x01_60_00_00, 32);
        bw.write_bits(0x00_00_00_00, 32);
        bw.write_bits(0x00_00_00_78, 32);
        bw.write_ue(0); // sps_id
        bw.write_ue(1); // chroma_format_idc = 4:2:0
        bw.write_ue(width);
        bw.write_ue(height);
        bw.write_bit(0); // conformance_window_flag
        bw.write_ue(bit_depth_minus8);
        bw.write_ue(bit_depth_minus8);
        bw.write_ue(4); // log2_max_pic_order_cnt_lsb_minus4
        bw.write_bit(0); // sub_layer_ordering_info_present_flag
        bw.write_ue(1);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(0); // coding/transform block params
        bw.write_ue(3);
        bw.write_ue(0);
        bw.write_ue(3);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_bit(0); // scaling_list_enabled_flag
        bw.write_bit(0); // amp
        bw.write_bit(1); // sao
        bw.write_bit(0); // pcm
        bw.write_ue(0); // num_short_term_ref_pic_sets
        bw.write_bit(0); // long_term_ref_pics
        bw.write_bit(0); // temporal_mvp
        bw.write_bit(0); // strong_intra_smoothing
        if let Some((full_range, matrix_coeffs)) = vui {
            bw.write_bit(1); // vui_parameters_present_flag
            bw.write_bit(0); // aspect_ratio
            bw.write_bit(0); // overscan
            bw.write_bit(1); // video_signal_type_present_flag
            bw.write_bits(5, 3); // video_format
            bw.write_bit(u32::from(full_range));
            bw.write_bit(1); // colour_description_present_flag
            bw.write_bits(1, 8); // primaries
            bw.write_bits(1, 8); // transfer
            bw.write_bits(matrix_coeffs, 8);
        } else {
            bw.write_bit(0);
        }
        let rbsp = bw.finish();
        // Insert emulation prevention bytes if needed.
        let mut nal = vec![(HEVC_NAL_SPS << 1), 0x01];
        let mut zeros = 0u8;
        for b in rbsp {
            if zeros == 2 && b <= 0x03 {
                nal.push(0x03);
                zeros = 0;
            }
            nal.push(b);
            zeros = if b == 0 { zeros.saturating_add(1) } else { 0 };
        }
        nal
    }

    #[test]
    fn hevc_annexb_parser_extracts_vps_sps_pps_hvcc_and_detects_idr_and_cra() {
        let vps = vec![HEVC_NAL_VPS << 1, 0x01, 0xAA, 0xBB];
        let sps = make_hevc_sps_nal(1920, 1080, 2, Some((true, 9))); // 10-bit BT.2020 Full!
        let pps = vec![HEVC_NAL_PPS << 1, 0x01, 0xCC, 0xDD];
        let idr = vec![HEVC_NAL_IDR_W_RADL << 1, 0x01, 0x11, 0x22, 0x33];

        let mut annexb = Vec::new();
        for n in [&vps, &sps, &pps, &idr] {
            annexb.extend_from_slice(&[0, 0, 0, 1]);
            annexb.extend_from_slice(n);
        }

        let parsed = parse_hevc_annexb_to_hvcc(&annexb).unwrap();
        assert_eq!(parsed.vps, vec![vps.clone()]);
        assert_eq!(parsed.sps, vec![sps.clone()]);
        assert_eq!(parsed.pps, vec![pps.clone()]);
        assert!(parsed.has_idr_or_cra);
        assert!(parsed.has_vcl);
        assert_eq!(parsed.hvcc_sample.len(), 4 + idr.len());
        assert_eq!(
            u32::from_be_bytes(parsed.hvcc_sample[0..4].try_into().unwrap()) as usize,
            idr.len()
        );

        let meta = inspect_hevc_sps_meta(&annexb).expect("valid HEVC SPS");
        assert_eq!((meta.width, meta.height), (1920, 1080));
        assert_eq!(meta.bit_depth_luma, 10);
        assert_eq!(
            meta.vui_color,
            Some(BitstreamColorMeta {
                color_space: ColorSpace::Bt2020,
                color_range: ColorRange::Full,
            })
        );

        // Tracker injects cached VPS/SPS/PPS before a subsequent CRA missing parameter sets.
        let mut tracker = HevcParamSetTracker::new();
        let upd = tracker.update(&parsed);
        assert!(upd.changed && upd.ready);

        let mut cra_only = vec![0, 0, 0, 1, HEVC_NAL_CRA_NUT << 1, 0x01, 0x99];
        let cra_parsed = parse_hevc_annexb_to_hvcc(&cra_only).unwrap();
        assert!(cra_parsed.has_idr_or_cra);
        let injected = tracker.ensure_annexb_param_sets(&cra_only, &cra_parsed);
        let re_parsed = parse_hevc_annexb_to_hvcc(&injected).unwrap();
        assert_eq!(re_parsed.vps, vec![vps.clone()]);
        assert_eq!(re_parsed.sps, vec![sps.clone()]);
        assert_eq!(re_parsed.pps, vec![pps.clone()]);
        assert!(re_parsed.has_idr_or_cra);

        // Regression test: an IRAP AU carrying AUD + VPS + SPS (missing PPS) MUST emit
        // canonical AUD -> VPS -> SPS -> PPS -> IRAP order (AUD first, NEVER PPS before SPS!).
        let aud = vec![35u8 << 1, 0x01, 0x10];
        let mut partial_au = Vec::new();
        for nal in [&aud, &vps, &sps] {
            partial_au.extend_from_slice(&[0, 0, 0, 1]);
            partial_au.extend_from_slice(nal);
        }
        partial_au.extend_from_slice(&cra_only);
        let partial_parsed = parse_hevc_annexb_to_hvcc(&partial_au).unwrap();
        let fixed_partial = tracker.ensure_annexb_param_sets(&partial_au, &partial_parsed);
        let ordered_types: Vec<u8> = split_annexb_nals_strict(&fixed_partial)
            .into_iter()
            .filter_map(hevc_nal_type)
            .collect();
        assert_eq!(
            ordered_types,
            vec![35, HEVC_NAL_VPS, HEVC_NAL_SPS, HEVC_NAL_PPS, HEVC_NAL_CRA_NUT],
            "partial parameter-set injection must strictly preserve AUD -> VPS -> SPS -> PPS -> VCL order"
        );

        // Non-IRAP P-slice (TRAIL_R) does NOT get parameter sets injected.
        cra_only[4] = HEVC_NAL_TRAIL_R << 1;
        let trail_parsed = parse_hevc_annexb_to_hvcc(&cra_only).unwrap();
        assert!(!trail_parsed.has_idr_or_cra);
        assert_eq!(
            tracker.ensure_annexb_param_sets(&cra_only, &trail_parsed),
            cra_only
        );
    }
}
