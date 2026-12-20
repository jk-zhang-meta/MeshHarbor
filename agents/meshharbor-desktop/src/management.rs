// SPDX-License-Identifier: MPL-2.0
//! Platform management is an explicit decision in the local main window. The
//! daemon owns every enrollment and its credentials. A first-time applicant
//! keeps the short-lived proof here, never in the webview or on disk.

use super::{
    IDENTITY_LIFECYCLE_LOCK, active_auth_operation, build_account_state_snapshot, bump_auth_epoch,
    bump_auth_revision, cmd_default_device_name, current_auth_epoch, emit_auth_changed, gui_err,
    is_daemon_standby, is_reload_pending,
};
use crate::{error_map, window_mgr};
use meshharbor_localapi as localapi;
use meshharbor_node_core::{device_invite, device_login, http_client, management, personal_system};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{Manager, WebviewWindow};
use tokio::sync::Mutex;
use tokio::time::timeout;

const API: &str = "/api/native/managed-devices";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REQUEST_SECONDS: u64 = 600;

fn denied() -> String {
    gui_err(error_map::CODE_NOT_ALLOWED, "management", false, None)
}

fn unavailable() -> String {
    gui_err(
        error_map::CODE_SERVICE_UNAVAILABLE,
        "management",
        true,
        None,
    )
}

fn server_error() -> String {
    gui_err(error_map::CODE_SERVER_UNREACHABLE, "management", true, None)
}

fn service_error(error: std::io::Error) -> String {
    if admin_required(&error) {
        gui_err(error_map::CODE_ADMIN_REQUIRED, "management", false, None)
    } else if super::is_unknown_variant_error(&error) {
        gui_err(
            error_map::CODE_INCOMPATIBLE_SERVICE,
            "management",
            false,
            None,
        )
    } else {
        unavailable()
    }
}

fn restart_pending() -> String {
    gui_err(
        error_map::CODE_SERVICE_BUSY,
        "management_restart",
        true,
        None,
    )
}

fn require_main(window: &WebviewWindow, visible: bool) -> Result<(), String> {
    if window.label() != window_mgr::MAIN_LABEL
        || (visible
            && (window_mgr::is_main_window_hidden()
                || !window.is_visible().unwrap_or(false)
                || window.is_minimized().unwrap_or(true)))
    {
        return Err(denied());
    }
    Ok(())
}

fn trusted_server(server: &str) -> Result<String, String> {
    management::server_base(server).map_err(|_| denied())
}

// Only the LocalAPI permission boundary may launch an administrator prompt.
// A server refusal, failed request or unknown verb never selects elevation.
fn admin_required(error: &std::io::Error) -> bool {
    let message = super::format_localapi_error(error);
    message == "Administrator rights are required to enable device management"
        || message.starts_with("this is the person-at-the-device socket of a system install:")
}

fn needs_elevation(verified_system: bool, error: &std::io::Error) -> bool {
    verified_system && admin_required(error)
}

async fn connect() -> Result<(localapi::Client, bool), String> {
    timeout(
        Duration::from_secs(4),
        localapi::Client::connect_management(),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())
}

type DaemonInstance = Option<(u32, Option<u64>)>;

struct Standby {
    client: localapi::Client,
    verified_system: bool,
    instance: DaemonInstance,
    server: String,
}

async fn standby() -> Result<Standby, String> {
    if active_auth_operation().is_some() || is_reload_pending() {
        return Err(denied());
    }
    let (mut client, verified_system) = connect().await?;
    let node = timeout(Duration::from_secs(5), client.status())
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
    if !is_daemon_standby(&node) || node.pid.is_none() {
        return Err(denied());
    }
    let server = status(&mut client).await?.standby_server()?;
    Ok(Standby {
        client,
        verified_system,
        instance: node.pid.map(|pid| (pid, node.started_at_ms)),
        server,
    })
}

// Keep daemon/HTTP payloads and raw errors out of the command return types.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Account,
    Invite,
    Managed,
}

#[derive(Deserialize, Serialize)]
struct Enrollment {
    agent_id: String,
    tenant_id: String,
    server_url: String,
    device_name: String,
    operator: String,
    kind: Kind,
    active: bool,
    can_enable: bool,
    can_withdraw: bool,
    cleanup_pending: bool,
    revision: String,
}

impl Enrollment {
    fn may_change(&self, enabled: bool) -> bool {
        let withdraw = self.active || self.can_withdraw || self.cleanup_pending;
        if enabled {
            self.can_enable && !withdraw
        } else {
            withdraw
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct Status {
    enrollments: Vec<Enrollment>,
    #[serde(default)]
    unavailable_count: u32,
    // These are native-only directives, never copied to the main webview.
    #[serde(default, skip_serializing)]
    server_url: Option<String>,
    #[serde(default, skip_serializing)]
    device_removed: bool,
    #[serde(default, skip_serializing)]
    invite_id: Option<String>,
    #[serde(default, skip_serializing)]
    restart_needed: bool,
    #[serde(default, skip_serializing)]
    restart_triggered: bool,
}

fn printable(value: &str, max: usize) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= max
        && !value.chars().any(|ch| {
            ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

impl Status {
    fn parse(value: Value) -> Result<Self, String> {
        let mut status: Self = serde_json::from_value(value).map_err(|_| unavailable())?;
        let total = status.enrollments.len();
        status.enrollments.retain(|row| {
            !row.operator.trim().is_empty() || row.may_change(true) || row.may_change(false)
        });
        status.unavailable_count = status.unavailable_count.saturating_add(
            u32::try_from(total - status.enrollments.len()).map_err(|_| unavailable())?,
        );
        let mut seen = std::collections::HashSet::new();
        for row in &status.enrollments {
            let server = trusted_server(&row.server_url)?;
            if !seen.insert((&row.agent_id, &row.tenant_id, server))
                || !printable(&row.agent_id, 128)
                || !printable(&row.tenant_id, 128)
                || !printable(&row.device_name, device_invite::MAX_DEVICE_NAME_CHARS)
                || !printable(&row.operator, 512)
                || !management::valid_revision(&row.revision)
            {
                return Err(unavailable());
            }
        }
        Ok(status)
    }

    fn standby_server(&self) -> Result<String, String> {
        if !self.enrollments.is_empty() || self.unavailable_count != 0 {
            return Err(denied());
        }
        trusted_server(self.server_url.as_deref().ok_or_else(unavailable)?)
    }

    fn target(
        &self,
        agent: &str,
        tenant: &str,
        server: &str,
        revision: &str,
        enabled: bool,
    ) -> Result<usize, String> {
        let index = self
            .enrollments
            .iter()
            .position(|row| {
                row.agent_id == agent && row.tenant_id == tenant && row.server_url == server
            })
            .ok_or_else(denied)?;
        let row = &self.enrollments[index];
        if row.revision != revision || !row.may_change(enabled) {
            return Err(denied());
        }
        Ok(index)
    }

    // The daemon returns a receipt for precisely the changed enrollment.
    // Preserve the other independently verified identities in the snapshot.
    fn apply_receipt(
        &mut self,
        index: usize,
        enabled: bool,
        mut receipt: Self,
    ) -> Result<(), String> {
        let selected = &self.enrollments[index];
        if receipt.enrollments.len() != 1 || receipt.unavailable_count != 0 {
            return Err(unavailable());
        }
        let item = receipt.enrollments.remove(0);
        if selected.agent_id != item.agent_id
            || selected.server_url != item.server_url
            || selected.tenant_id != item.tenant_id
            || (enabled && selected.operator != item.operator)
            || item.active != enabled
            || item.cleanup_pending
            || (!enabled && item.can_withdraw)
        {
            return Err(unavailable());
        }
        if receipt.device_removed {
            if enabled || !matches!(selected.kind, Kind::Managed) {
                return Err(unavailable());
            }
            self.enrollments.remove(index);
        } else {
            self.enrollments[index] = item;
        }
        Ok(())
    }
}

async fn status(client: &mut localapi::Client) -> Result<Status, String> {
    let value = timeout(RPC_TIMEOUT, client.management_status())
        .await
        .map_err(|_| unavailable())?
        .map_err(service_error)?;
    let snapshot = Status::parse(value)?;
    if snapshot.enrollments.is_empty() && snapshot.unavailable_count == 0 {
        snapshot.standby_server()?;
    }
    Ok(snapshot)
}

#[tauri::command]
pub async fn cmd_management_status(window: WebviewWindow) -> Result<Status, String> {
    require_main(&window, false)?;
    let (mut client, _) = connect().await?;
    let snapshot = status(&mut client).await?;
    if snapshot.enrollments.is_empty() && is_reload_pending() {
        return Err(restart_pending());
    }
    Ok(snapshot)
}

async fn elevated(request: personal_system::ElevatedInviteOpRequest) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        personal_system::invoke_elevated_management_op(&request).map_err(|message| {
            let code = if super::is_elevation_cancelled_error(&message) {
                error_map::CODE_CANCELLED
            } else {
                error_map::CODE_ADMIN_REQUIRED
            };
            gui_err(code, "management", false, None)
        })
    })
    .await
    .map_err(|_| unavailable())?
}

#[tauri::command]
pub async fn cmd_set_management(
    window: WebviewWindow,
    agent_id: String,
    tenant_id: String,
    server_url: String,
    revision: String,
    enabled: bool,
) -> Result<Status, String> {
    require_main(&window, true)?;
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let (mut client, verified_system) = connect().await?;
    let mut current = status(&mut client).await?;
    let index = current.target(&agent_id, &tenant_id, &server_url, &revision, enabled)?;
    let row = &current.enrollments[index];
    let managed_exit = !enabled && matches!(row.kind, Kind::Managed);
    let previous = if managed_exit {
        let node = timeout(Duration::from_secs(5), client.status())
            .await
            .map_err(|_| unavailable())?
            .map_err(service_error)?;
        Some((node.pid.ok_or_else(unavailable)?, node.started_at_ms))
    } else {
        None
    };
    require_main(&window, true)?;
    let result = timeout(
        RPC_TIMEOUT,
        client.set_management(
            &row.agent_id,
            &row.tenant_id,
            &row.server_url,
            &row.revision,
            enabled,
        ),
    )
    .await
    .map_err(|_| unavailable())?;
    drop(client);
    let updated = match result {
        Ok(value) => value,
        Err(e) if enabled && needs_elevation(verified_system, &e) => {
            require_main(&window, true)?;
            elevated(personal_system::ElevatedInviteOpRequest::SetManagement {
                agent_id,
                tenant_id,
                server_url,
                revision,
                enabled,
            })
            .await?
        }
        Err(e) => return Err(service_error(e)),
    };
    let mut receipt = Status::parse(updated)?;
    let removed = receipt.device_removed;
    let restart_needed = receipt.restart_needed;
    let restart = restart_needed || receipt.restart_triggered;
    let invite = receipt.invite_id.take();
    current.apply_receipt(index, enabled, receipt)?;
    if managed_exit {
        let invite = invite
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(unavailable)?;
        let old = previous.filter(|_| restart);
        let expectation = super::PendingReloadExpectation {
            old_pid: old.map(|(pid, _)| pid),
            old_started_at_ms: old.and_then(|(_, started)| started),
            absent_invite_id: Some(invite),
            expect_standby: removed
                && current.enrollments.is_empty()
                && current.unavailable_count == 0,
            ..Default::default()
        };
        let settled = if restart_needed {
            Err(restart_pending())
        } else {
            settled_withdrawal(verified_system, &expectation).await
        };
        if settled.is_err() {
            super::set_reload_pending(expectation);
        }
        refresh_identity(&window).await;
        return settled;
    }
    Ok(current)
}

// An installed supervisor owns the relaunch. Never start another daemon
// from the desktop's PATH or substitute the ordinary LocalAPI connector.
async fn settled_withdrawal(
    verified_system: bool,
    expectation: &super::PendingReloadExpectation,
) -> Result<Status, String> {
    let mut client = timeout(Duration::from_secs(20), async {
        loop {
            if let Ok((mut client, system)) = connect().await
                && system == verified_system
                && let Ok(node) = client.status().await
                && node.pid.is_some()
            {
                let invites = client.invitations_list().await.ok();
                if super::daemon_satisfies_reload_expectation(&node, invites.as_ref(), expectation)
                {
                    break client;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| restart_pending())?;
    status(&mut client).await
}

async fn refresh_identity(window: &WebviewWindow) {
    bump_auth_epoch();
    bump_auth_revision();
    crate::tray::wake_account_watch();
    let snapshot = build_account_state_snapshot().await;
    emit_auth_changed(window.app_handle(), &snapshot);
}

fn http() -> Result<reqwest::Client, String> {
    http_client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| server_error())
}

async fn send<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, String> {
    let mut response = request.send().await.map_err(|_| server_error())?;
    if !response.status().is_success() {
        return Err(if response.status().is_client_error() {
            denied()
        } else {
            server_error()
        });
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| server_error())? {
        if bytes.len() + chunk.len() > 16 * 1024 {
            return Err(server_error());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| server_error())
}

#[derive(Deserialize)]
struct OfferResponse {
    operator: String,
    revision: String,
}

#[derive(Serialize)]
pub struct Offer {
    server_url: String,
    operator: String,
    revision: String,
    device_name: String,
}

#[derive(Deserialize)]
struct Started {
    request_id: String,
    expires_at: String,
    expires_in: u64,
    proof: String,
}

impl Started {
    fn lifetime(&self) -> Result<Duration, String> {
        if !valid_request_id(&self.request_id)
            || !management::valid_code(&self.proof)
            || !(20..=35).contains(&self.expires_at.len())
            || self.expires_at.as_bytes().get(10) != Some(&b'T')
            || !self
                .expires_at
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'T' | b'Z' | b'-' | b'+' | b':' | b'.'))
            || !(1..=MAX_REQUEST_SECONDS).contains(&self.expires_in)
        {
            return Err(server_error());
        }
        Ok(Duration::from_secs(self.expires_in))
    }
}

#[derive(Serialize)]
pub struct Ticket {
    request_id: String,
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Decision {
    Waiting,
    Approved { activation_code: String },
    Expired,
    Rejected,
    Cancelled,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    Waiting,
    Enrolled,
    Expired,
    Rejected,
    Cancelled,
}

#[derive(Serialize)]
pub struct Outcome {
    state: State,
}

struct Presented {
    server: String,
    operator: String,
    verified_system: bool,
    revision: String,
    device_name: String,
    epoch: u64,
    instance: u64,
}

impl Presented {
    fn accepts(&self, standby: &Standby) -> bool {
        self.server == standby.server && self.verified_system == standby.verified_system
    }

    fn is_current_session(&self) -> bool {
        self.epoch == current_auth_epoch() && self.instance == window_mgr::current_instance_id()
    }

    fn check(&self) -> Result<(), String> {
        if !self.is_current_session() {
            return Err(denied());
        }
        Ok(())
    }
}

struct Applicant {
    origin: Presented,
    proof: String,
    deadline: Instant,
}

// After persistence, only a live status read may complete the operation.
// A retry must never spend another activation or report a cancellation.
struct Registration {
    agent: String,
    server: String,
    operator: String,
    verified_system: bool,
    previous: DaemonInstance,
}

impl Registration {
    fn matches(&self, status: &Status) -> bool {
        status.enrollments.iter().any(|row| {
            row.agent_id == self.agent
                && row.operator == self.operator
                && row.active
                && !row.cleanup_pending
                && matches!(row.kind, Kind::Managed)
                && trusted_server(&row.server_url).is_ok_and(|server| server == self.server)
        })
    }

    async fn verify(&self) -> Result<(), String> {
        // A restarting service may still answer on the old connection.
        // Reconnect until a new process has loaded the enrollment. Read both
        // records on that very connection, with no config-file fallback.
        let mut client = timeout(Duration::from_secs(20), async {
            loop {
                if let Ok((mut client, verified_system)) = connect().await
                    && verified_system == self.verified_system
                    && let Ok(node) = client.status().await
                    && node.pid.is_some()
                    && !is_daemon_standby(&node)
                    && super::daemon_instance_changed(&node, self.previous)
                {
                    break client;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        })
        .await
        .map_err(|_| restart_pending())?;
        if !self.matches(&status(&mut client).await?) {
            return Err(unavailable());
        }
        Ok(())
    }
}

enum Phase {
    Pending {
        applicant: Arc<Applicant>,
        cancelling: bool,
    },
    Committed(Registration),
    Finished(State),
}

struct Request {
    id: String,
    phase: Phase,
}

impl Request {
    fn begin(&mut self, cancel: bool) -> Result<Option<Arc<Applicant>>, String> {
        let Phase::Pending {
            applicant,
            cancelling,
        } = &mut self.phase
        else {
            return Ok(None);
        };
        if cancel {
            // Failed withdrawal is retryable and can never turn into activation.
            *cancelling = true;
        } else {
            if *cancelling {
                return Err(denied());
            }
            applicant.origin.check()?;
        }
        Ok(Some(Arc::clone(applicant)))
    }

    fn accepts(&self, candidate: &Arc<Applicant>, cancel: bool) -> bool {
        matches!(&self.phase, Phase::Pending { applicant, cancelling }
            if *cancelling == cancel && Arc::ptr_eq(applicant, candidate))
    }

    fn finish(&mut self, state: State) -> Outcome {
        self.phase = Phase::Finished(state);
        Outcome { state }
    }

    async fn outcome(&mut self) -> Result<Outcome, String> {
        match &self.phase {
            Phase::Committed(target) => {
                target.verify().await?;
                Ok(self.finish(State::Enrolled))
            }
            Phase::Finished(state) => Ok(Outcome { state: *state }),
            Phase::Pending { .. } => Err(denied()),
        }
    }

    fn expire(&mut self) {
        if let Phase::Pending { applicant, .. } = &self.phase
            && Instant::now() >= applicant.deadline
        {
            self.finish(State::Expired);
        }
    }
}

struct Flow {
    offer: Option<Presented>,
    request: Option<Request>,
}

impl Flow {
    fn ensure_idle(&mut self) -> Result<(), String> {
        if let Some(request) = self.request.as_mut() {
            request.expire();
            if let Phase::Pending { applicant, .. } = &request.phase {
                if applicant.origin.is_current_session() {
                    return Err(denied());
                }
                // A signed-out or destroyed webview cannot resume its old proof.
                self.request = None;
            }
        }
        Ok(())
    }

    fn lookup(&mut self, id: &str) -> Result<&mut Request, String> {
        let request = self
            .request
            .as_mut()
            .filter(|r| r.id == id)
            .ok_or_else(denied)?;
        request.expire();
        Ok(request)
    }
}

static FLOW: Mutex<Flow> = Mutex::const_new(Flow {
    offer: None,
    request: None,
});

#[tauri::command]
pub async fn cmd_management_offer(window: WebviewWindow) -> Result<Offer, String> {
    require_main(&window, true)?;
    let mut flow = FLOW.lock().await;
    flow.ensure_idle()?;
    flow.offer = None;
    let Standby {
        server,
        verified_system,
        ..
    } = standby().await?;
    let device_name = cmd_default_device_name();
    if !printable(&device_name, 64) {
        return Err(denied());
    }
    let epoch = current_auth_epoch();
    let instance = window_mgr::current_instance_id();
    let result: OfferResponse = send(http()?.get(format!("{server}{API}/offer"))).await?;
    if !printable(&result.operator, 512) || !management::valid_code(&result.revision) {
        return Err(server_error());
    }
    let presented = Presented {
        server: server.clone(),
        operator: result.operator.clone(),
        verified_system,
        revision: result.revision.clone(),
        device_name: device_name.clone(),
        epoch,
        instance,
    };
    presented.check()?;
    flow.offer = Some(presented);
    Ok(Offer {
        server_url: server,
        operator: result.operator,
        revision: result.revision,
        device_name,
    })
}

fn valid_request_id(value: &str) -> bool {
    value.len() == 24
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

#[tauri::command]
pub async fn cmd_request_management(
    window: WebviewWindow,
    server_url: String,
    revision: String,
    device_name: String,
) -> Result<Ticket, String> {
    require_main(&window, true)?;
    let _lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
    let mut flow = FLOW.lock().await;
    flow.ensure_idle()?;
    let origin = flow.offer.take().ok_or_else(denied)?;
    if server_url != origin.server
        || revision != origin.revision
        || device_name != origin.device_name
    {
        return Err(denied());
    }
    if !origin.accepts(&standby().await?) {
        return Err(denied());
    }
    origin.check()?;
    require_main(&window, true)?;
    let started = Instant::now();
    let ticket: Started = send(http()?.post(format!("{}{API}", origin.server)).json(
        &serde_json::json!({
            "device_name":origin.device_name, "device_os":device_login::os_name(),
            "revision":origin.revision, "accepted":true,
        }),
    ))
    .await?;
    let deadline = started + ticket.lifetime()?;
    let applicant = Arc::new(Applicant {
        origin,
        proof: ticket.proof,
        deadline,
    });
    flow.request = Some(Request {
        id: ticket.request_id.clone(),
        phase: Phase::Pending {
            applicant,
            cancelling: false,
        },
    });
    // Closing the tray window pauses polling. Discard the credential on
    // expiry even if no further command arrives. The timer holds no proof.
    tokio::spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        if let Some(request) = FLOW.lock().await.request.as_mut() {
            request.expire();
        }
    });
    Ok(Ticket {
        request_id: ticket.request_id,
        expires_at: ticket.expires_at,
    })
}

async fn decision(applicant: &Applicant, id: &str, cancel: bool) -> Result<Decision, String> {
    let action = if cancel { "cancel" } else { "poll" };
    send(
        http()?
            .post(format!("{}{API}/{id}/{action}", applicant.origin.server))
            .bearer_auth(&applicant.proof),
    )
    .await
}

#[tauri::command]
pub async fn cmd_poll_management(
    window: WebviewWindow,
    request_id: String,
) -> Result<Outcome, String> {
    require_main(&window, true)?;
    advance(&window, &request_id, false).await
}

#[tauri::command]
pub async fn cmd_cancel_management(
    window: WebviewWindow,
    request_id: String,
) -> Result<Outcome, String> {
    require_main(&window, false)?;
    advance(&window, &request_id, true).await
}

async fn advance(window: &WebviewWindow, id: &str, cancel: bool) -> Result<Outcome, String> {
    let applicant = {
        let mut flow = FLOW.lock().await;
        let request = flow.lookup(id)?;
        let Some(pending) = request.begin(cancel)? else {
            return request.outcome().await;
        };
        pending
    };

    let answer = decision(&applicant, id, cancel).await?;
    // A withdrawal can interrupt a poll up to the atomic daemon handoff. Keep
    // the same lock order as request creation and all other identity commits.
    let commit = if matches!(answer, Decision::Approved { .. }) && !cancel {
        let lifecycle = IDENTITY_LIFECYCLE_LOCK.lock().await;
        Some((lifecycle, standby().await?))
    } else {
        None
    };
    let mut flow = FLOW.lock().await;
    let request = flow.lookup(id)?;
    if !matches!(request.phase, Phase::Pending { .. }) {
        return request.outcome().await;
    }
    if !request.accepts(&applicant, cancel) {
        return Err(denied());
    }
    match answer {
        Decision::Expired => Ok(request.finish(State::Expired)),
        Decision::Rejected => Ok(request.finish(State::Rejected)),
        Decision::Cancelled => Ok(request.finish(State::Cancelled)),
        _ if cancel => Err(server_error()),
        Decision::Waiting => Ok(Outcome {
            state: State::Waiting,
        }),
        Decision::Approved { activation_code } => {
            let (_lifecycle, standby) = commit.ok_or_else(denied)?;
            if !applicant.origin.accepts(&standby) {
                return Err(denied());
            }
            let result = activate(window, standby.client, &applicant, activation_code).await?;
            request.phase = Phase::Committed(Registration {
                agent: result.agent_id,
                server: applicant.origin.server.clone(),
                operator: applicant.origin.operator.clone(),
                verified_system: standby.verified_system,
                previous: if result.restart_needed || result.restart_triggered {
                    standby.instance
                } else {
                    None
                },
            });
            drop(applicant);
            let outcome = if result.restart_needed {
                Err(restart_pending())
            } else {
                request.outcome().await
            };
            if outcome.is_err() && (result.restart_needed || result.restart_triggered) {
                super::set_reload_pending(super::PendingReloadExpectation {
                    old_pid: standby.instance.map(|(pid, _)| pid),
                    old_started_at_ms: standby.instance.and_then(|(_, start)| start),
                    ..Default::default()
                });
            }
            drop(flow);
            refresh_identity(window).await;
            outcome
        }
    }
}

async fn activate(
    window: &WebviewWindow,
    mut client: localapi::Client,
    applicant: &Applicant,
    code: String,
) -> Result<localapi::JoinInviteResult, String> {
    // This capability is deliberately disjoint from a human invitation code.
    if !management::valid_code(&code) {
        return Err(server_error());
    }
    applicant.origin.check()?;
    require_main(window, true)?;
    if Instant::now() >= applicant.deadline {
        return Err(denied());
    }
    let result = timeout(
        RPC_TIMEOUT,
        client.join_managed(
            &code,
            &applicant.origin.device_name,
            &applicant.origin.server,
        ),
    )
    .await
    .map_err(|_| unavailable())?;
    drop(client);
    let joined = match result {
        Ok(joined) => joined,
        Err(e) if needs_elevation(applicant.origin.verified_system, &e) => {
            require_main(window, true)?;
            applicant.origin.check()?;
            if Instant::now() >= applicant.deadline {
                return Err(denied());
            }
            let value = elevated(personal_system::ElevatedInviteOpRequest::JoinManaged {
                code,
                device_name: applicant.origin.device_name.clone(),
                server: applicant.origin.server.clone(),
            })
            .await?;
            serde_json::from_value(value).map_err(|_| unavailable())?
        }
        Err(e) => return Err(service_error(e)),
    };
    if joined.attached
        || joined.agent_id.is_empty()
        || joined.invite_id.is_empty()
        || joined.inviter != applicant.origin.operator
    {
        return Err(unavailable());
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERVER: &str = "https://host.example/meshharbor";

    fn row() -> Value {
        json!({
            "agent_id":"a", "tenant_id":"t", "server_url":SERVER,
            "device_name":"laptop", "operator":"Example", "kind":"invite",
            "active":false, "can_enable":true, "can_withdraw":false,
            "cleanup_pending":false, "revision":"r1",
            "extra":"not-for-ui"
        })
    }

    #[test]
    fn status_projects_only_known_fields_and_targets_exactly_one_current_enrollment() {
        let status = Status::parse(json!({"enrollments":[row()], "extra":"not-for-ui"})).unwrap();
        assert!(
            !serde_json::to_string(&status)
                .unwrap()
                .contains("not-for-ui")
        );
        assert!(status.target("a", "t", SERVER, "r1", true).is_ok());
        for (agent, tenant, server, revision) in [
            ("b", "t", SERVER, "r1"),
            ("a", "u", SERVER, "r1"),
            ("a", "t", "https://host.example", "r1"),
            ("a", "t", SERVER, "r2"),
        ] {
            assert!(
                status
                    .target(agent, tenant, server, revision, true)
                    .is_err()
            );
        }
        assert!(Status::parse(json!({"enrollments":[row(),row()]})).is_err());
        let mut invited = row();
        invited["can_enable"] = json!(false);
        let disabled = Status::parse(json!({"enrollments":[invited]})).unwrap();
        assert!(disabled.target("a", "t", SERVER, "r1", true).is_err());
        invited["active"] = json!(true);
        let active = Status::parse(json!({"enrollments":[invited]})).unwrap();
        assert!(active.target("a", "t", SERVER, "r1", false).is_ok());
        assert!(
            Status::parse(json!({"enrollments":[]}))
                .unwrap()
                .enrollments
                .is_empty()
        );
        assert!(Status::parse(json!({})).is_err());
    }

    #[test]
    fn absent_operator_makes_an_ineligible_identity_unavailable_not_standby() {
        let mut item = row();
        item["operator"] = json!("");
        assert!(Status::parse(json!({"enrollments":[item]})).is_err());
        item["can_enable"] = json!(false);
        let snapshot = Status::parse(json!({
            "enrollments":[item], "server_url":SERVER, "unavailable_count":1
        }))
        .unwrap();
        assert!(snapshot.enrollments.is_empty());
        assert_eq!(snapshot.unavailable_count, 2);
        assert!(snapshot.standby_server().is_err());
        item["can_withdraw"] = json!(true);
        assert!(Status::parse(json!({"enrollments":[item]})).is_err());
    }

    #[test]
    fn a_dormant_grant_or_unfinished_cleanup_can_only_be_withdrawn() {
        for pending in [false, true] {
            let mut item = row();
            item["can_withdraw"] = json!(true);
            item["cleanup_pending"] = json!(pending);
            let mut snapshot = Status::parse(json!({"enrollments":[item]})).unwrap();
            assert!(snapshot.target("a", "t", SERVER, "r1", true).is_err());
            let index = snapshot.target("a", "t", SERVER, "r1", false).unwrap();
            let stale = Status::parse(json!({"enrollments":[item]})).unwrap();
            assert!(snapshot.apply_receipt(index, false, stale).is_err());
            let cleared = Status::parse(json!({"enrollments":[row()]})).unwrap();
            snapshot.apply_receipt(index, false, cleared).unwrap();
            assert!(snapshot.target("a", "t", SERVER, "r1", false).is_err());
            assert!(snapshot.target("a", "t", SERVER, "r1", true).is_ok());
        }
    }

    #[test]
    fn single_receipt_preserves_other_enrollments_and_cannot_remove_an_account() {
        let mut sibling = row();
        sibling["agent_id"] = json!("b");
        let mut current =
            Status::parse(json!({"enrollments":[row(),sibling], "unavailable_count":1})).unwrap();
        let receipt = |id: &str, active: bool, removed: bool| {
            let mut item = row();
            item["agent_id"] = json!(id);
            item["active"] = json!(active);
            Status::parse(json!({"enrollments":[item], "device_removed":removed})).unwrap()
        };
        assert!(
            current
                .apply_receipt(0, true, receipt("b", true, false))
                .is_err()
        );
        assert!(
            current
                .apply_receipt(0, true, receipt("a", false, false))
                .is_err()
        );
        current
            .apply_receipt(0, true, receipt("a", true, false))
            .unwrap();
        assert!(current.enrollments[0].active && !current.enrollments[1].active);
        assert_eq!(current.unavailable_count, 1);
        current.enrollments[0].kind = Kind::Account;
        assert!(
            current
                .apply_receipt(0, false, receipt("a", false, true))
                .is_err()
        );
        current.enrollments[0].kind = Kind::Managed;
        current
            .apply_receipt(0, false, receipt("a", false, true))
            .unwrap();
        assert_eq!(current.enrollments.len(), 1);
        assert_eq!(current.enrollments[0].agent_id, "b");
    }

    #[tokio::test]
    async fn only_authoritative_standby_offers_a_destination_and_native_directives_stay_private() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        async fn read(value: Value) -> Result<Status, String> {
            let (desktop, service) = tokio::io::duplex(4096);
            let mut client = localapi::Client::from_stream(desktop);
            let daemon = async {
                let mut service = BufReader::new(service);
                let mut request = String::new();
                service.read_line(&mut request).await.unwrap();
                assert!(matches!(
                    serde_json::from_str(&request),
                    Ok(localapi::Request::ManagementStatus)
                ));
                let mut reply =
                    serde_json::to_vec(&localapi::Response::ManagementStatus(value)).unwrap();
                reply.push(b'\n');
                service.write_all(&reply).await.unwrap();
            };
            let (result, ()) = tokio::join!(status(&mut client), daemon);
            result
        }
        assert!(read(json!({"enrollments":[]})).await.is_err());
        let skipped = read(json!({"enrollments":[], "unavailable_count":1}))
            .await
            .unwrap();
        assert!(skipped.standby_server().is_err());
        let standby = read(
            json!({"enrollments":[], "server_url":SERVER, "invite_id":"private",
            "restart_needed":true}),
        )
        .await
        .unwrap();
        assert_eq!(standby.standby_server().unwrap(), SERVER);
        assert_eq!(
            serde_json::to_value(standby).unwrap(),
            json!({"enrollments":[], "unavailable_count":0})
        );
    }

    #[test]
    fn only_an_explicit_local_admin_boundary_can_request_elevation() {
        let check = |text: &str| {
            let error = std::io::Error::other(format!("localapi error: {text}"));
            assert!(!needs_elevation(false, &error));
            needs_elevation(true, &error)
        };
        assert!(check(
            "Administrator rights are required to enable device management"
        ));
        assert!(check(
            "this is the person-at-the-device socket of a system install: denied"
        ));
        assert!(!check("server refused approval: administrator privileges"));
        assert!(!check("unknown variant"));
        assert!(!check("receive-only policy forbids management"));
    }

    #[test]
    fn application_lifetime_and_identifiers_are_bounded_and_not_invite_codes() {
        let mut started = Started {
            request_id: "ab".repeat(12),
            proof: "cd".repeat(32),
            expires_at: "2026-12-20T08:00:00Z".into(),
            expires_in: 600,
        };
        assert_eq!(started.lifetime().unwrap(), Duration::from_secs(600));
        for ttl in [0, 601, u64::MAX] {
            started.expires_in = ttl;
            assert!(started.lifetime().is_err());
        }
        started.expires_in = 600;
        started.request_id = "../".repeat(8);
        assert!(started.lifetime().is_err());
        assert!(management::valid_code(&"0f".repeat(32)));
        for invalid in ["12345678", "1234-5678", &"AF".repeat(32), &"z".repeat(64)] {
            assert!(!management::valid_code(invalid));
        }
    }

    #[test]
    fn only_the_live_active_management_registration_confirms_a_commit() {
        let expected = Registration {
            agent: "a".into(),
            server: SERVER.into(),
            operator: "Example".into(),
            verified_system: true,
            previous: None,
        };
        let matches =
            |item: &Value| expected.matches(&Status::parse(json!({"enrollments":[item]})).unwrap());
        let mut item = row();
        item["kind"] = json!("managed");
        item["active"] = json!(true);
        assert!(matches(&item));
        for (key, wrong) in [
            ("active", json!(false)),
            ("agent_id", json!("b")),
            ("operator", json!("Other")),
            ("server_url", json!("https://host.example/other")),
            ("kind", json!("invite")),
            ("kind", json!("account")),
        ] {
            let mut changed = item.clone();
            changed[key] = wrong;
            assert!(!matches(&changed));
        }
    }

    #[test]
    fn destination_and_identifier_cannot_retarget_poll_or_hide_the_operator() {
        assert_eq!(trusted_server(&format!("{SERVER}/")).unwrap(), SERVER);
        assert!(trusted_server("http://127.0.0.1:6900/test").is_ok());
        for target in [
            "http://host.example",
            "https://user@host.example",
            "https://host.example/?query",
            "https://host.example/#fragment",
        ] {
            assert!(trusted_server(target).is_err());
        }
        for invalid in ["", "..", "a/b", "a?b", "a#b", "%2f", "a\nb"] {
            assert!(!valid_request_id(invalid));
        }
        assert!(!printable("operator\u{202e}emaN", 256));
        assert!(serde_json::from_value::<Decision>(json!({"state":"approved"})).is_err());
        assert!(serde_json::from_value::<Decision>(json!({"state":"enrolled"})).is_err());
        assert_eq!(
            serde_json::to_value(Outcome {
                state: State::Enrolled
            })
            .unwrap(),
            json!({"state":"enrolled"})
        );
    }

    fn request(deadline: Instant) -> Request {
        Request {
            id: "test-request".into(),
            phase: Phase::Pending {
                applicant: Arc::new(Applicant {
                    origin: Presented {
                        server: SERVER.into(),
                        operator: "Example".into(),
                        verified_system: false,
                        revision: "r1".into(),
                        device_name: "laptop".into(),
                        epoch: 0,
                        instance: 0,
                    },
                    proof: "test-only".into(),
                    deadline,
                }),
                cancelling: false,
            },
        }
    }

    #[test]
    fn local_withdrawal_wins_over_delayed_approval_even_after_network_failure() {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut current = request(deadline);
        let Phase::Pending { applicant, .. } = &current.phase else {
            panic!()
        };
        let poll = Arc::clone(applicant);
        assert!(current.accepts(&poll, false));
        let cancel = current.begin(true).unwrap().unwrap();
        assert!(!current.accepts(&poll, false));
        assert!(current.begin(false).is_err());
        assert!(current.accepts(&cancel, true));
        assert!(current.begin(true).unwrap().is_some());
        current.finish(State::Cancelled);
        assert!(matches!(current.phase, Phase::Finished(State::Cancelled)));
        assert!(current.begin(false).unwrap().is_none());
        assert!(!request(deadline).accepts(&poll, false));

        let mut expired = request(Instant::now());
        expired.expire();
        assert!(matches!(expired.phase, Phase::Finished(State::Expired)));
        let mut committed = request(deadline);
        committed.finish(State::Enrolled);
        assert!(
            committed.begin(true).unwrap().is_none()
                && matches!(committed.phase, Phase::Finished(State::Enrolled))
        );
    }

    #[tokio::test]
    async fn poll_keeps_proof_out_of_url_and_refuses_to_follow_redirects() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}/prefix", socket.local_addr().unwrap());
        let Phase::Pending { mut applicant, .. } =
            request(Instant::now() + Duration::from_secs(60)).phase
        else {
            panic!()
        };
        Arc::get_mut(&mut applicant).unwrap().origin.server = server.clone();
        let responder = async {
            let (stream, _) = socket.accept().await.unwrap();
            let mut conn = BufReader::new(stream);
            let mut line = String::new();
            conn.read_line(&mut line).await.unwrap();
            assert_eq!(
                line,
                "POST /prefix/api/native/managed-devices/id/poll HTTP/1.1\r\n"
            );
            let mut auth = false;
            loop {
                line.clear();
                conn.read_line(&mut line).await.unwrap();
                if line.is_empty() || line == "\r\n" {
                    break;
                }
                auth |= line.eq_ignore_ascii_case("authorization: Bearer test-only\r\n");
            }
            assert!(auth);
            conn.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {server}/other\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
        };
        let (result, _) = timeout(Duration::from_secs(4), async {
            tokio::join!(decision(&applicant, "id", false), responder)
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(e) if !e.contains("test-only")));
    }
}
