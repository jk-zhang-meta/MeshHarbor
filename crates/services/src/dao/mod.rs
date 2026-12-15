// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
pub mod agent;
pub mod agent_crash;
pub mod agent_log;
pub mod base;
pub mod config_audit;
pub mod consent_request;
pub mod enroll_token_issued;
pub mod enrollment_key;
pub mod exec_audit;
pub mod exec_pending;
pub mod external_rc_audit;
pub mod invite;
pub mod keep_busy_event;
pub mod key_rotation_audit;
pub mod notification;
pub mod overlay_block;
pub mod overlay_network;
pub mod overlay_node;
pub mod overlay_policy;
pub mod overlay_service;
pub mod peer_relay_audit;
pub mod privacy_activity;
pub mod push_subscription;
pub mod rc_resume_scope;
pub mod recording_activity;
pub mod remote_audit;
pub mod remote_session;
pub mod role;
pub mod session_feedback;
pub mod setup_diagnostics;
pub mod ssh_activity;
pub mod ssh_audit;
pub mod ssh_pending;
pub mod stats;
pub mod tenant;
pub mod touch_preset;
pub mod transfer_activity;
pub mod tunnel_audit;
pub mod tunnel_client;
pub mod tunnel_policy;
pub mod used_token;

pub mod activation_code;
pub mod user;

pub use base::BaseDao;

pub mod device_share;
pub mod native_ssh_authorization;

pub mod email_change;

pub mod native_session;
pub mod vpn;
