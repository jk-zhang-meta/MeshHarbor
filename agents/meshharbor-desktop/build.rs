// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
// Tauri build script. Generates Tauri-runtime bindings + bundles
// front-end assets per `tauri.conf.json`. Required entry point — the
// macros in main.rs depend on the artifacts this produces.
//
// Also emits placeholder icon files (`icons/icon.ico`, `icons/icon.png`,
// `icons/tray.png`) at build time if absent. Tauri's Windows-resource
// generation insists on a valid `icon.ico` and the bundler wants the
// PNG; rather than commit binary blobs to the repo, generate minimal
// 1×1 placeholders here. The release-agent.yml CI pipeline overrides
// these with the real branded icons before invoking `cargo tauri build`
// for the production MSI/.pkg artifacts.

use std::fs;
use std::path::Path;

// Minimal 1×1 ARGB ICO. Header + directory entry + BITMAPINFOHEADER +
// 4 bytes BGRA pixel + 4 bytes AND mask. Tauri's tauri-winres only
// needs the file to parse as a valid ICO; visual content irrelevant
// for dev builds.
const PLACEHOLDER_ICO: &[u8] = &[
    // ICO header: reserved=0, type=1 (icon), count=1
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    // Directory entry: 1×1, 0 colours, reserved=0, planes=1, bpp=32,
    // size=40+8 = 48 bytes, offset=22 (after the directory)
    0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x30, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00,
    // BITMAPINFOHEADER (40 bytes): size=40, w=1, h=2 (1 image + 1
    // AND-mask), planes=1, bpp=32, compression=0, sizeimage=0,
    // x/y pixels per metre=0, clrUsed=0, clrImportant=0
    0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // XOR image: 1 pixel BGRA = solid blue, alpha 0xFF
    0xD2, 0x76, 0x19, 0xFF, // AND mask: 4 bytes (1 row, padded to 32-bit alignment) = 0
    0x00, 0x00, 0x00, 0x00,
];

// Minimal 1×1 transparent PNG (67 bytes). Standard test fixture
// — same as what the W3C "transparent.png" reference image uses.
const PLACEHOLDER_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x62, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn write_if_missing(path: &Path, bytes: &[u8]) {
    if !path.exists()
        && let Some(parent) = path.parent()
    {
        let _ = fs::create_dir_all(parent);
    }
    if !path.exists() {
        let _ = fs::write(path, bytes);
    }
}

fn main() {
    write_if_missing(Path::new("icons/icon.ico"), PLACEHOLDER_ICO);
    write_if_missing(Path::new("icons/icon.png"), PLACEHOLDER_PNG);
    write_if_missing(Path::new("icons/tray.png"), PLACEHOLDER_PNG);
    let dist_dir = Path::new("../../desktop-ui/dist");
    let dist_index = dist_dir.join("index.html");
    let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
    let allow_placeholder = std::env::var("MESHHARBOR_ALLOW_PLACEHOLDER_DIST").as_deref() == Ok("1");
    if is_release && !allow_placeholder {
        let html = fs::read_to_string(&dist_index).unwrap_or_else(|e| {
            panic!(
                "Release build of meshharbor-desktop requires built frontend at {}: {e}. \
                 Run `bun run build` inside desktop-ui/ first.",
                dist_index.display()
            )
        });
        if !html.contains("<script") || !html.contains("assets/") {
            panic!(
                "Refusing to bundle placeholder/empty {} in release build! \
                 Run `bun run build` inside desktop-ui/ before `cargo build --release -p meshharbor-desktop`.",
                dist_index.display()
            );
        }
        if html.contains("<style") {
            panic!(
                "Refusing to bundle {} containing an inline <style> tag (violates Tauri 2 CSP invariant)!",
                dist_index.display()
            );
        }
        for required in [
            "prepaint.css",
            "panel-consent.html",
            "panel-consent.js",
            "panel-viewing.html",
            "panel-viewing.js",
            "i18n.js",
            "styles.css",
        ] {
            let p = dist_dir.join(required);
            if !p.exists() {
                panic!(
                    "Release build of meshharbor-desktop missing required asset {}: run `bun run build` inside desktop-ui/ first.",
                    p.display()
                );
            }
        }
    } else {
        // Ensure `../../desktop-ui/dist` exists for standalone debug `cargo check` / `cargo test`.
        write_if_missing(
            &dist_index,
            b"<!doctype html><html><head><meta charset=\"utf-8\"><title>MeshHarbor</title></head><body><div id=\"root\"></div></body></html>",
        );
    }
    // FR-85 — the tray's two icons are embedded by `tauri::include_image!`
    // (tray.rs), which cargo cannot see as inputs: without these a
    // regenerated icon ships its old pixels on an incremental build.
    // (tauri-build emits its own `rerun-if-changed` lines, so these only add
    // to the list.)
    println!("cargo:rerun-if-changed=icons/tray.png");
    println!("cargo:rerun-if-changed=icons/tray-recording.png");
    println!("cargo:rerun-if-changed=../../desktop-ui/dist/index.html");
    println!("cargo:rerun-if-changed=../../desktop-ui/dist/panel-consent.html");
    println!("cargo:rerun-if-changed=../../desktop-ui/dist/panel-viewing.html");
    tauri_build::build()
}
