// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Meeting-mode screen annotation (`rc:annotate`) validation and wire serialization.
//!
//! Sent by a view-only mobile viewer over the reliable `"control"` DataChannel so
//! a presenter can highlight regions on a PC screen (laser pointer, freehand stroke,
//! circle, or clear) without requesting or holding `Permissions::INPUT`.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::types::AnnotateCommand;

/// Maximum normalized coordinate points allowed per `rc:annotate` frame.
pub const MAX_ANNOTATE_POINTS: usize = 64;
/// Minimum auto-fade TTL in milliseconds.
pub const MIN_ANNOTATE_TTL_MS: u32 = 500;
/// Maximum auto-fade TTL in milliseconds.
pub const MAX_ANNOTATE_TTL_MS: u32 = 8000;
/// Allowed `kind` values on the wire.
pub const VALID_ANNOTATE_KINDS: [&str; 4] = ["laser", "stroke", "circle", "clear"];

/// Exact wire payload serialized onto the `"control"` DataChannel:
/// `{"t":"rc:annotate","kind":...,"color":...,"points":...,"ttl_ms":...}`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnnotateWireMsg {
    pub t: String,
    pub kind: String,
    pub color: String,
    pub points: Vec<[f32; 2]>,
    pub ttl_ms: u32,
}

/// Returns true iff `color` is an exact `#RRGGBB` ASCII hex color string.
pub fn is_valid_hex_color(color: &str) -> bool {
    let bytes = color.as_bytes();
    bytes.len() == 7
        && bytes[0] == b'#'
        && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

/// Validate and normalize an [`AnnotateCommand`] into its canonical wire message.
///
/// Rules:
/// - `kind` (trimmed, lowercased) must be one of `"laser" | "stroke" | "circle" | "clear"`.
/// - `color` (trimmed) must be a valid `#RRGGBB` hex color.
/// - Every point coordinate must be finite (`!NaN`, `!Inf`); coordinates are clamped to `0.0..=1.0`.
/// - At most [`MAX_ANNOTATE_POINTS`] (64) points are retained; non-`clear` kinds require >= 1 point;
///   `"clear"` always emits an empty `points` array.
/// - `ttl_ms` is clamped to `500..=8000`.
pub fn validate_annotate(cmd: &AnnotateCommand) -> Result<AnnotateWireMsg> {
    let kind = cmd.kind.trim().to_ascii_lowercase();
    if !VALID_ANNOTATE_KINDS.contains(&kind.as_str()) {
        return Err(anyhow::anyhow!(
            "invalid annotate kind {:?}: expected one of laser|stroke|circle|clear",
            cmd.kind
        )
        .into());
    }

    let color = cmd.color.trim();
    if !is_valid_hex_color(color) {
        return Err(anyhow::anyhow!(
            "invalid annotate color {:?}: expected #RRGGBB hex",
            cmd.color
        )
        .into());
    }

    // Validate finiteness across all provided points before clamping/capping.
    for (idx, pt) in cmd.points.iter().enumerate() {
        if !pt[0].is_finite() || !pt[1].is_finite() {
            return Err(anyhow::anyhow!(
                "annotate point[{idx}] contains non-finite coordinate: [{}, {}]",
                pt[0],
                pt[1]
            )
            .into());
        }
    }

    let points = if kind == "clear" {
        Vec::new()
    } else {
        if cmd.points.is_empty() {
            return Err(anyhow::anyhow!(
                "annotate kind {:?} requires at least one coordinate point",
                kind
            )
            .into());
        }
        cmd.points
            .iter()
            .take(MAX_ANNOTATE_POINTS)
            .map(|&[x, y]| [x.clamp(0.0, 1.0), y.clamp(0.0, 1.0)])
            .collect()
    };

    let ttl_ms = cmd.ttl_ms.clamp(MIN_ANNOTATE_TTL_MS, MAX_ANNOTATE_TTL_MS);

    Ok(AnnotateWireMsg {
        t: "rc:annotate".to_string(),
        kind,
        color: color.to_string(),
        points,
        ttl_ms,
    })
}

/// Validate and serialize an [`AnnotateCommand`] to the exact `"rc:annotate"` JSON string.
pub fn validate_and_serialize_annotate(cmd: &AnnotateCommand) -> Result<String> {
    let wire = validate_annotate(cmd)?;
    serde_json::to_string(&wire)
        .map_err(anyhow::Error::from)
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_laser_and_clamping_produces_exact_wire_json() {
        let cmd = AnnotateCommand {
            kind: "LASER".to_string(),
            color: "#FF3B30".to_string(),
            points: vec![[-0.25, 1.75]],
            ttl_ms: 100, // below min 500 -> clamped to 500
        };
        let json = validate_and_serialize_annotate(&cmd).expect("valid command");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["t"], "rc:annotate");
        assert_eq!(parsed["kind"], "laser");
        assert_eq!(parsed["color"], "#FF3B30");
        assert_eq!(parsed["points"], serde_json::json!([[0.0, 1.0]]));
        assert_eq!(parsed["ttl_ms"], 500);
    }

    #[test]
    fn ttl_clamps_upper_bound_and_points_cap_at_64() {
        let pts: Vec<[f32; 2]> = (0..100).map(|i| [i as f32 / 100.0, 0.5]).collect();
        let cmd = AnnotateCommand {
            kind: "stroke".to_string(),
            color: "#00aaff".to_string(),
            points: pts,
            ttl_ms: 99_999,
        };
        let wire = validate_annotate(&cmd).expect("stroke valid");
        assert_eq!(wire.t, "rc:annotate");
        assert_eq!(wire.kind, "stroke");
        assert_eq!(wire.color, "#00aaff");
        assert_eq!(wire.points.len(), MAX_ANNOTATE_POINTS);
        assert_eq!(wire.ttl_ms, MAX_ANNOTATE_TTL_MS);
    }

    #[test]
    fn clear_emits_empty_points_and_preserves_wire_contract() {
        let cmd = AnnotateCommand {
            kind: "clear".to_string(),
            color: "#FFFFFF".to_string(),
            points: vec![[0.5, 0.5]],
            ttl_ms: 4000,
        };
        let wire = validate_annotate(&cmd).expect("clear valid");
        assert_eq!(wire.kind, "clear");
        assert!(wire.points.is_empty());
        assert_eq!(wire.ttl_ms, 4000);
    }

    #[test]
    fn rejects_invalid_kind_color_non_finite_and_empty_points() {
        // Invalid kind
        assert!(
            validate_annotate(&AnnotateCommand {
                kind: "arrow".into(),
                color: "#FF3B30".into(),
                points: vec![[0.5, 0.5]],
                ttl_ms: 4000,
            })
            .is_err()
        );

        // Invalid colors
        for bad_color in ["red", "#FFF", "FF3B30", "#GGGGGG", "#1234567", ""] {
            assert!(
                validate_annotate(&AnnotateCommand {
                    kind: "circle".into(),
                    color: bad_color.into(),
                    points: vec![[0.5, 0.5]],
                    ttl_ms: 4000,
                })
                .is_err(),
                "expected color {bad_color:?} to fail"
            );
        }

        // Non-finite coords (NaN / Inf)
        for bad_pt in [[f32::NAN, 0.5], [0.5, f32::INFINITY], [f32::NEG_INFINITY, 0.2]] {
            assert!(
                validate_annotate(&AnnotateCommand {
                    kind: "laser".into(),
                    color: "#FF3B30".into(),
                    points: vec![bad_pt],
                    ttl_ms: 4000,
                })
                .is_err(),
                "expected non-finite point {bad_pt:?} to fail"
            );
        }

        // Empty points on non-clear kind
        assert!(
            validate_annotate(&AnnotateCommand {
                kind: "circle".into(),
                color: "#FF3B30".into(),
                points: vec![],
                ttl_ms: 4000,
            })
            .is_err()
        );
    }
}
