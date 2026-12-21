// SPDX-License-Identifier: AGPL-3.0-only
//! Additive sharing PDP. NEVER substitutes a share for org membership or relay eligibility.
//! Callers retain device consent, service enablement, org kill switches and OS permissions.
use crate::{ApiError, Core};
use chrono::{DateTime, Utc};
use meshharbor_db::{
    models::{
        AccountApprovalState, DeviceShareGrant, DeviceShareOperation, DeviceSharePermissions, User,
    },
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    Agent, AgentStatus, DeviceAccessFeatures, OsKind, SshMode,
};
use meshharbor_services::dao::{agent::AgentDao, base::PgDaoHelpers, device_share::DeviceShareDao};
use serde::Deserialize;

const DEVICE_INVITES_COLLECTION: &str = "device_invites";
const STATE_ENROLLED: &str = "enrolled";
const STATE_ENDED: &str = "ended";
const HOST_FAMILY_BOUND: usize = 100;

const INVITE_SLIM_COLS: &str = "tenant_id, inviter_user_id, allow_role_ids, features, \
    revocation_pending, activation_pending, removal_pending, state, access_until, agent_id, hosts";

#[derive(Debug, Clone, Deserialize)]
struct InviteHostLink {
    #[serde(default)]
    tenant_id: Option<ObjectId>,
    agent_id: ObjectId,
}

#[derive(Debug, Clone, Deserialize)]
struct InviteRowSlim {
    tenant_id: ObjectId,
    inviter_user_id: ObjectId,
    #[serde(default)]
    allow_role_ids: Vec<ObjectId>,
    #[serde(default)]
    features: Option<DeviceAccessFeatures>,
    #[serde(default)]
    revocation_pending: bool,
    #[serde(default)]
    activation_pending: bool,
    #[serde(default)]
    removal_pending: bool,
    state: String,
    access_until: DateTime<Utc>,
    #[serde(default)]
    agent_id: Option<ObjectId>,
    #[serde(default)]
    hosts: Vec<InviteHostLink>,
}

fn row_to_invite_slim(row: &PgRow, err_msg: &str) -> Result<InviteRowSlim, ApiError> {
    let err = || ApiError::ServiceUnavailable(err_msg.into());
    let features_val: Option<serde_json::Value> = row.try_get("features").map_err(|_| err())?;
    let features: Option<DeviceAccessFeatures> =
        PgDaoHelpers::from_opt_jsonb(features_val).map_err(|_| err())?;
    let hosts_val: serde_json::Value = row.try_get("hosts").map_err(|_| err())?;
    let hosts: Vec<InviteHostLink> = PgDaoHelpers::from_jsonb(hosts_val).map_err(|_| err())?;
    Ok(InviteRowSlim {
        tenant_id: row.try_get("tenant_id").map_err(|_| err())?,
        inviter_user_id: row.try_get("inviter_user_id").map_err(|_| err())?,
        allow_role_ids: row.try_get("allow_role_ids").map_err(|_| err())?,
        features,
        revocation_pending: row.try_get("revocation_pending").map_err(|_| err())?,
        activation_pending: row.try_get("activation_pending").map_err(|_| err())?,
        removal_pending: row.try_get("removal_pending").map_err(|_| err())?,
        state: row.try_get("state").map_err(|_| err())?,
        access_until: row.try_get("access_until").map_err(|_| err())?,
        agent_id: row.try_get("agent_id").map_err(|_| err())?,
        hosts,
    })
}

/// Live invitation capability and expiry ceiling for an invited device shared by
/// its owner. Never combines a feature from a short-lived invitation with a
/// longer deadline from another invitation that does not grant that feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteShareCeiling {
    pub access_until: DateTime<Utc>,
    pub features: DeviceAccessFeatures,
    ssh_until: Option<DateTime<Utc>>,
    desktop_view_until: Option<DateTime<Utc>>,
    desktop_control_until: Option<DateTime<Utc>>,
    files_until: Option<DateTime<Utc>>,
    network_until: Option<DateTime<Utc>>,
}

impl InviteShareCeiling {
    pub fn from_operation_deadlines(
        access_until: DateTime<Utc>,
        features: DeviceAccessFeatures,
        ssh_until: Option<DateTime<Utc>>,
        desktop_view_until: Option<DateTime<Utc>>,
        desktop_control_until: Option<DateTime<Utc>>,
        files_until: Option<DateTime<Utc>>,
        network_until: Option<DateTime<Utc>>,
    ) -> Self {
        Self {
            access_until,
            features,
            ssh_until,
            desktop_view_until,
            desktop_control_until,
            files_until,
            network_until,
        }
    }

    pub fn deadline_for(&self, operation: DeviceShareOperation) -> Option<DateTime<Utc>> {
        match operation {
            DeviceShareOperation::Ssh => self.ssh_until,
            DeviceShareOperation::DesktopView => self.desktop_view_until,
            DeviceShareOperation::DesktopControl => self
                .desktop_view_until
                .zip(self.desktop_control_until)
                .map(|(view, ctrl)| view.min(ctrl)),
            DeviceShareOperation::FilesRead | DeviceShareOperation::FilesWrite => self.files_until,
            DeviceShareOperation::TcpConnect(port) if port != 0 => self.network_until,
            DeviceShareOperation::TcpConnect(_) => None,
        }
    }

    pub fn allows_operation(&self, operation: DeviceShareOperation, now: DateTime<Utc>) -> bool {
        self.deadline_for(operation)
            .is_some_and(|until| until > now)
    }

    /// Latest live deadline among the operations this grant actually carries
    /// that are also permitted by this invitation ceiling; `None` if no
    /// capability on the grant remains permitted.
    pub fn deadline_for_grant(&self, grant: &DeviceShareGrant) -> Option<DateTime<Utc>> {
        let mut best: Option<DateTime<Utc>> = None;
        let mut consider = |op: DeviceShareOperation| {
            if let Some(until) = self.deadline_for(op) {
                best = Some(match best {
                    Some(cur) => cur.max(until),
                    None => until,
                });
            }
        };
        if grant.permissions.ssh {
            consider(DeviceShareOperation::Ssh);
        }
        if grant.permissions.desktop_view {
            consider(DeviceShareOperation::DesktopView);
        }
        if grant.permissions.desktop_view && grant.permissions.desktop_control {
            consider(DeviceShareOperation::DesktopControl);
        }
        if grant.permissions.files_read {
            consider(DeviceShareOperation::FilesRead);
        }
        if grant.permissions.files_read && grant.permissions.files_write {
            consider(DeviceShareOperation::FilesWrite);
        }
        if let Some(&port) = grant.tcp_ports.iter().find(|&&p| p != 0) {
            consider(DeviceShareOperation::TcpConnect(port));
        }
        best
    }

    /// Verify every requested share capability stays within this invitation
    /// ceiling, and clamp `expires_at` to the tightest invitation deadline
    /// covering the requested capabilities (never borrowing a longer deadline
    /// from another invitation lacking a requested capability).
    pub fn verify_and_clamp_share(
        &self,
        permissions: &DeviceSharePermissions,
        tcp_ports: &[u16],
        expires_at: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, ApiError> {
        let mut min_until: Option<DateTime<Utc>> = None;
        let mut require = |op: DeviceShareOperation| -> Result<(), ApiError> {
            let Some(until) = self.deadline_for(op) else {
                return Err(ApiError::Forbidden(
                    "Share permissions exceed the device invitation's allowed capabilities".into(),
                ));
            };
            min_until = Some(match min_until {
                Some(cur) => cur.min(until),
                None => until,
            });
            Ok(())
        };
        if permissions.ssh {
            require(DeviceShareOperation::Ssh)?;
        }
        if permissions.desktop_view {
            require(DeviceShareOperation::DesktopView)?;
        }
        if permissions.desktop_control {
            require(DeviceShareOperation::DesktopControl)?;
        }
        if permissions.files_read {
            require(DeviceShareOperation::FilesRead)?;
        }
        if permissions.files_write {
            require(DeviceShareOperation::FilesWrite)?;
        }
        if !tcp_ports.is_empty() {
            if tcp_ports.contains(&0) {
                return Err(ApiError::BadRequest(
                    "At most 32 nonzero TCP ports are allowed".into(),
                ));
            }
            require(DeviceShareOperation::TcpConnect(tcp_ports[0]))?;
        }
        let Some(ceiling_until) = min_until else {
            return Err(ApiError::Forbidden(
                "Share permissions exceed the device invitation's allowed capabilities".into(),
            ));
        };
        Ok(expires_at.min(ceiling_until))
    }
}

fn bump_deadline(slot: &mut Option<DateTime<Utc>>, until: DateTime<Utc>) {
    *slot = Some(match *slot {
        Some(cur) => cur.max(until),
        None => until,
    });
}

fn compute_invite_ceiling(
    rows: &[InviteRowSlim],
    owner_user_id: ObjectId,
    owner_roles: &[ObjectId],
    now: DateTime<Utc>,
) -> Result<Option<InviteShareCeiling>, ApiError> {
    if rows.is_empty() {
        return Ok(None);
    }
    if rows
        .iter()
        .any(|r| r.revocation_pending || r.activation_pending || r.removal_pending)
    {
        return Err(ApiError::Forbidden(
            "Device invitation is pending change or revocation".into(),
        ));
    }
    let live: Vec<&InviteRowSlim> = rows
        .iter()
        .filter(|r| r.state == STATE_ENROLLED && r.access_until > now)
        .collect();
    if live.is_empty() {
        return Err(ApiError::Forbidden(
            "Device invitation has expired or ended".into(),
        ));
    }
    // NEVER bypass for platform_admin: an external share recipient of an
    // invited device is strictly bounded by the live invitations authorizing
    // the device owner.
    let authorizing: Vec<&InviteRowSlim> = live
        .into_iter()
        .filter(|r| {
            r.inviter_user_id == owner_user_id
                || owner_roles
                    .iter()
                    .any(|role| r.allow_role_ids.contains(role))
        })
        .collect();
    if authorizing.is_empty() {
        return Err(ApiError::Forbidden(
            "Device owner is not authorized by an active device invitation".into(),
        ));
    }
    let mut features = DeviceAccessFeatures::none();
    let mut ssh_until: Option<DateTime<Utc>> = None;
    let mut desktop_view_until: Option<DateTime<Utc>> = None;
    let mut desktop_control_until: Option<DateTime<Utc>> = None;
    let mut files_until: Option<DateTime<Utc>> = None;
    let mut network_until: Option<DateTime<Utc>> = None;
    let mut shareable_max_until: Option<DateTime<Utc>> = None;
    let mut any_max_until = authorizing[0].access_until;

    for r in authorizing {
        any_max_until = any_max_until.max(r.access_until);
        let f = r.features.unwrap_or_else(DeviceAccessFeatures::all);
        let row_view = f.desktop_view;
        let row_control = f.desktop_view && f.desktop_control;
        let row_clipboard = f.desktop_view && f.clipboard;
        features.desktop_view |= row_view;
        features.desktop_control |= row_control;
        features.clipboard |= row_clipboard;
        features.files |= f.files;
        features.ssh |= f.ssh;
        features.exec |= f.exec;
        features.network |= f.network;

        if f.ssh {
            bump_deadline(&mut ssh_until, r.access_until);
        }
        if row_view {
            bump_deadline(&mut desktop_view_until, r.access_until);
        }
        if row_control {
            bump_deadline(&mut desktop_control_until, r.access_until);
        }
        if f.files {
            bump_deadline(&mut files_until, r.access_until);
        }
        if f.network {
            bump_deadline(&mut network_until, r.access_until);
        }
        if f.ssh || row_view || row_control || f.files || f.network {
            bump_deadline(&mut shareable_max_until, r.access_until);
        }
    }

    Ok(Some(InviteShareCeiling {
        access_until: shareable_max_until.unwrap_or(any_max_until),
        features,
        ssh_until,
        desktop_view_until,
        desktop_control_until,
        files_until,
        network_until,
    }))
}

async fn host_family_pending(
    core: &Core,
    agent_id: ObjectId,
    tenant_id: ObjectId,
) -> Result<bool, ApiError> {
    let err_msg = "Could not verify device invitation state";
    let host_agent_probe = serde_json::json!([{ "agent_id": agent_id }]);
    let sql = format!(
        "SELECT {INVITE_SLIM_COLS} \
         FROM {DEVICE_INVITES_COLLECTION} \
         WHERE (agent_id, tenant_id) IN (SELECT * FROM unnest($1::text[], $2::text[])) \
            OR EXISTS ( \
                SELECT 1 \
                FROM jsonb_array_elements(hosts) AS h \
                JOIN unnest($1::text[], $2::text[]) AS p(aid, tid) \
                  ON h->>'agent_id' = p.aid AND h->>'tenant_id' = p.tid \
            ) \
            OR hosts @> $3::jsonb \
         ORDER BY id ASC \
         LIMIT $4"
    );
    let mut identities = vec![(agent_id, tenant_id)];
    loop {
        let id_list: Vec<ObjectId> = identities.iter().map(|(id, _)| *id).collect();
        let tid_list: Vec<ObjectId> = identities.iter().map(|(_, tid)| *tid).collect();
        let raw_rows = sqlx::query(&sql)
            .bind(&id_list)
            .bind(&tid_list)
            .bind(&host_agent_probe)
            .bind((HOST_FAMILY_BOUND + 1) as i64)
            .fetch_all(core.db.pool())
            .await
            .map_err(|_| ApiError::ServiceUnavailable(err_msg.into()))?;
        let rows: Vec<InviteRowSlim> = raw_rows
            .iter()
            .map(|r| row_to_invite_slim(r, err_msg))
            .collect::<Result<Vec<_>, _>>()?;
        if rows.len() > HOST_FAMILY_BOUND {
            return Err(ApiError::ServiceUnavailable(
                "Host proof component exceeds verification bound".into(),
            ));
        }
        let before = identities.len();
        for row in &rows {
            if row.revocation_pending || row.activation_pending || row.removal_pending {
                return Ok(true);
            }
            if let Some(id) = row.agent_id
                && !identities.contains(&(id, row.tenant_id))
            {
                identities.push((id, row.tenant_id));
            }
            for host in &row.hosts {
                if let Some(tid) = host.tenant_id
                    && !identities.contains(&(host.agent_id, tid))
                {
                    identities.push((host.agent_id, tid));
                }
            }
        }
        if identities.len() > HOST_FAMILY_BOUND {
            return Err(ApiError::ServiceUnavailable(
                "Host proof component exceeds verification bound".into(),
            ));
        }
        if identities.len() == before {
            return Ok(false);
        }
    }
}

/// Resolve the live invitation ceiling for `agent_id` when shared by
/// `owner_user_id`. Returns `Ok(None)` for ordinary/personal-access devices
/// owned by `owner_user_id`; fails closed on pending changes/revocations,
/// expired/ended invitations, unauthorized owners, mismatched personal-access
/// owners, or storage failures. NEVER bypasses for platform admins.
pub async fn invite_ceiling_for_owner(
    core: &Core,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    now: DateTime<Utc>,
) -> Result<Option<InviteShareCeiling>, ApiError> {
    if host_family_pending(core, agent_id, tenant_id).await? {
        return Err(ApiError::Forbidden(
            "Device invitation is pending change or revocation".into(),
        ));
    }
    let err_msg = "Could not verify device invitation ceiling";
    let sql = format!(
        "SELECT {INVITE_SLIM_COLS} \
         FROM {DEVICE_INVITES_COLLECTION} \
         WHERE agent_id = $1 \
           AND ( \
               state <> $2 \
               OR removal_pending = TRUE \
               OR revocation_pending = TRUE \
               OR activation_pending = TRUE \
           ) \
         ORDER BY created_at ASC \
         LIMIT $3"
    );
    let raw_rows = sqlx::query(&sql)
        .bind(agent_id)
        .bind(STATE_ENDED)
        .bind((HOST_FAMILY_BOUND + 1) as i64)
        .fetch_all(core.db.pool())
        .await
        .map_err(|_| ApiError::ServiceUnavailable(err_msg.into()))?;
    let rows: Vec<InviteRowSlim> = raw_rows
        .iter()
        .map(|r| row_to_invite_slim(r, err_msg))
        .collect::<Result<Vec<_>, _>>()?;
    if rows.len() > HOST_FAMILY_BOUND {
        return Err(ApiError::ServiceUnavailable(
            "Device invitation set exceeds verification bound".into(),
        ));
    }
    if rows.is_empty() {
        let raw = sqlx::query(
            "SELECT personal_access_owner_id, owner_user_id FROM agents WHERE id = $1",
        )
        .bind(agent_id)
        .fetch_optional(core.db.pool())
        .await
        .map_err(|_| {
            ApiError::ServiceUnavailable("Could not verify device access profile".into())
        })?;
        if let Some(raw) = raw {
            let personal_owner: Option<ObjectId> = raw
                .try_get("personal_access_owner_id")
                .map_err(|_| {
                    ApiError::ServiceUnavailable("Could not verify device access profile".into())
                })?;
            if let Some(personal_owner) = personal_owner {
                let agent_owner: Option<ObjectId> = raw.try_get("owner_user_id").ok();
                if personal_owner != owner_user_id || agent_owner != Some(owner_user_id) {
                    return Err(ApiError::Forbidden(
                        "Personal-access device may only be shared by its owner".into(),
                    ));
                }
            }
        }
        return Ok(None);
    }
    if rows.iter().any(|r| r.tenant_id != tenant_id) {
        return Err(ApiError::Forbidden(
            "Device invitation organization mismatch".into(),
        ));
    }
    let owner_roles = core
        .tenants
        .member_role_ids(tenant_id, owner_user_id)
        .await
        .map_err(|_| ApiError::ServiceUnavailable("Could not verify invitation roles".into()))?;
    compute_invite_ceiling(&rows, owner_user_id, &owner_roles, now)
}

pub fn require_enabled(core: &Core) -> Result<(), ApiError> {
    if !core.settings.auth.account_approval.enabled {
        return Err(ApiError::ServiceUnavailable(
            "Device sharing requires central account approval".into(),
        ));
    }
    crate::admission::owner_id(&core.settings.auth.account_approval)?;
    Ok(())
}
pub fn require_recipient(user: &User) -> Result<(), ApiError> {
    if user.deleted_at.is_some()
        || !user.is_verified
        || user.account_approval.state != AccountApprovalState::Approved
    {
        return Err(ApiError::Forbidden(
            "Device sharing requires an explicitly approved, verified recipient".into(),
        ));
    }
    Ok(())
}
/// Lookup bounds the WHOLE operation, so unavailable storage fails closed promptly.
pub async fn authorize(
    core: &Core,
    recipient: ObjectId,
    device: ObjectId,
    operation: DeviceShareOperation,
) -> Result<SharedDeviceAccess, ApiError> {
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        authorize_inner(core, recipient, device, None, Some(operation)),
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Device share authorization timed out".into()))?
}
/// Grant-ID variant prevents a check of one grant from borrowing another grant's rights.
pub async fn authorize_grant(
    core: &Core,
    recipient: ObjectId,
    grant_id: ObjectId,
    operation: DeviceShareOperation,
) -> Result<SharedDeviceAccess, ApiError> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let grant = DeviceShareDao::new(&core.db).find_by_id(grant_id).await?;
        if grant.recipient_user_id != recipient {
            // Match the missing-row DAO response without revealing grant existence.
            return Err(ApiError::NotFound("Resource not found".into()));
        }
        authorize_inner(
            core,
            recipient,
            grant.device_id,
            Some(grant_id),
            Some(operation),
        )
        .await
    })
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Device share authorization timed out".into()))?
}
/// Enforce the full device-share policy (enabled, approved/verified recipient,
/// live non-quarantined device, active unarchived org, admitted verified owner
/// still a member, live matching grant) without restricting to one operation.
/// Used by read-only shared metadata & GPU fleet views so revoked/orphaned/
/// quarantined/archived shares lose visibility immediately.
pub async fn authorize_metadata_view(
    core: &Core,
    recipient: ObjectId,
    device: ObjectId,
    grant_id: Option<ObjectId>,
) -> Result<SharedDeviceAccess, ApiError> {
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        authorize_inner(core, recipient, device, grant_id, None),
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Device share authorization timed out".into()))?
}
/// A named share may supply only the SSH user identity. The device-wide
/// access list and every other gate remain independent of that grant.
pub fn permits_ssh_recipient(agent: &Agent, recipient: ObjectId) -> bool {
    let (gates, _) = agent.ssh_policy.clone().split();
    let access = &agent.access_policy;
    agent.deleted_at.is_none()
        && matches!(agent.status, AgentStatus::Online | AgentStatus::Offline)
        && matches!(agent.os, OsKind::Linux | OsKind::Macos)
        && gates.mode == SshMode::On
        && gates.allowed_role_ids.is_empty()
        && ((access.allowed_user_ids.is_empty() && access.allowed_role_ids.is_empty())
            || access.allowed_user_ids.contains(&recipient))
}

pub struct SharedDeviceAccess {
    pub grant: DeviceShareGrant,
    pub agent: Agent,
    pub effective_expires_at: DateTime<Utc>,
    pub invite_ceiling: Option<InviteShareCeiling>,
}

impl SharedDeviceAccess {
    /// Tightest live deadline across every operation requested by a composite
    /// session (e.g. `VIEW | INPUT | FILES`), bounded by both the grant's
    /// `expires_at` and any per-operation invitation ceiling.
    pub fn effective_expires_at_for_operations(
        &self,
        ops: impl IntoIterator<Item = DeviceShareOperation>,
    ) -> Option<DateTime<Utc>> {
        let mut limit = self.effective_expires_at;
        if let Some(ceiling) = &self.invite_ceiling {
            for op in ops {
                let op_until = ceiling.deadline_for(op)?;
                limit = limit.min(op_until);
            }
        }
        Some(limit)
    }
}

async fn authorize_inner(
    core: &Core,
    recipient: ObjectId,
    device: ObjectId,
    grant_id: Option<ObjectId>,
    operation: Option<DeviceShareOperation>,
) -> Result<SharedDeviceAccess, ApiError> {
    require_enabled(core)?;
    let user = core.users.find_by_id(recipient).await?;
    require_recipient(&user)?;
    let agent = AgentDao::new(&core.db).find_by_id(device).await?;
    if agent.deleted_at.is_some() || agent.status == AgentStatus::Quarantined {
        return Err(ApiError::Forbidden("Shared device unavailable".into()));
    }
    let tenant = core.tenants.find_by_id(agent.tenant_id).await?;
    // This native shared-SSH path has no MFA challenge/proof. Reject required
    // MFA rather than treating an ordinary access JWT as second-factor proof.
    // Reached by metadata, WS upgrade and live lease PDP, including legacy files.
    if operation == Some(DeviceShareOperation::Ssh)
        && (user.is_mfa_enabled || tenant.settings.mfa_required)
    {
        return Err(ApiError::Forbidden(
            "Native shared SSH cannot satisfy required MFA".into(),
        ));
    }
    if tenant.deleted_at.is_some() || tenant.is_archived {
        return Err(ApiError::Forbidden(
            "Shared device organization unavailable".into(),
        ));
    }
    if !core
        .tenants
        .is_member(agent.tenant_id, agent.owner_user_id)
        .await?
    {
        return Err(ApiError::Forbidden(
            "Device owner no longer belongs to its organization".into(),
        ));
    }
    let owner = core.users.find_by_id(agent.owner_user_id).await?;
    crate::admission::require_user(core, &owner, None)?;
    if !owner.is_verified {
        return Err(ApiError::Forbidden("Device owner unavailable".into()));
    }
    let now = now_ms_truncated();
    for grant in DeviceShareDao::new(&core.db)
        .active_for(recipient, device, now)
        .await?
    {
        if grant_id.is_none_or(|id| grant.id == Some(id))
            && grant.owner_user_id == agent.owner_user_id
            && grant.tenant_id == agent.tenant_id
            && grant.live_at(now)
            && operation.is_none_or(|op| grant.allows(op))
        {
            let invite_ceiling =
                invite_ceiling_for_owner(core, device, agent.tenant_id, grant.owner_user_id, now)
                    .await?;
            if grant.trusted_share
                && (agent.owner_user_id != tenant.owner_id
                    || agent.is_guest
                    || agent.ephemeral
                    || invite_ceiling.is_some()
                    || crate::grants::management_pins(core, agent.tenant_id)?
                        .is_some_and(|(_, devs)| devs.contains(&device)))
            {
                continue;
            }
            if grant.ssh_recipient_authorized {
                // Never offer this authority to a device-only operation or
                // to a different grant, even for the same two accounts.
                if !grant.valid_ssh_recipient_scope()
                    || (operation.is_some() && grant_id.is_none())
                    || invite_ceiling.is_some()
                    || agent.owner_user_id != tenant.owner_id
                    || (!grant.trusted_share
                        && (!agent.external_contained || agent.external_exposure_epoch == 0))
                    || !tenant.settings.remote_ssh_enabled
                    || !permits_ssh_recipient(&agent, recipient)
                {
                    continue;
                }
            } else if operation == Some(DeviceShareOperation::Ssh)
                && !agent
                    .ssh_policy
                    .clone()
                    .split()
                    .0
                    .allows_caller(&recipient, &[])
            {
                continue;
            }
            let effective_expires_at = match (&invite_ceiling, operation) {
                (Some(ceiling), Some(op)) => {
                    let Some(op_until) = ceiling.deadline_for(op).filter(|&until| until > now)
                    else {
                        return Err(ApiError::Forbidden(
                            "Device invitation does not permit this operation".into(),
                        ));
                    };
                    grant.expires_at.min(op_until)
                }
                (Some(ceiling), None) => {
                    let Some(grant_until) = ceiling
                        .deadline_for_grant(&grant)
                        .filter(|&until| until > now)
                    else {
                        continue;
                    };
                    grant.expires_at.min(grant_until)
                }
                (None, _) => grant.expires_at,
            };
            return Ok(SharedDeviceAccess {
                grant,
                agent,
                effective_expires_at,
                invite_ceiling,
            });
        }
    }
    Err(ApiError::Forbidden(
        "No active device share permits this operation".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::from_millis;

    fn invite_row(
        tenant_id: ObjectId,
        agent_id: ObjectId,
        inviter_user_id: ObjectId,
        allow_role_ids: Vec<ObjectId>,
        features: Option<DeviceAccessFeatures>,
        access_until_ms: i64,
    ) -> InviteRowSlim {
        InviteRowSlim {
            tenant_id,
            inviter_user_id,
            allow_role_ids,
            features,
            revocation_pending: false,
            activation_pending: false,
            removal_pending: false,
            state: STATE_ENROLLED.into(),
            access_until: from_millis(access_until_ms),
            agent_id: Some(agent_id),
            hosts: Vec::new(),
        }
    }

    #[test]
    fn invited_ceiling_bounds_capabilities_and_clamps_expiry_including_permanent() {
        let tenant = ObjectId::new();
        let agent = ObjectId::new();
        let owner = ObjectId::new();
        let now = from_millis(1_000_000);
        let until_ms = 2_000_000;
        let row = invite_row(
            tenant,
            agent,
            owner,
            vec![],
            Some(DeviceAccessFeatures {
                ssh: true,
                desktop_view: true,
                desktop_control: false,
                files: false,
                network: false,
                clipboard: false,
                exec: false,
            }),
            until_ms,
        );
        let ceiling = compute_invite_ceiling(&[row], owner, &[], now)
            .unwrap()
            .expect("invited device produces a ceiling");
        assert_eq!(ceiling.access_until, from_millis(until_ms));
        assert!(ceiling.allows_operation(DeviceShareOperation::Ssh, now));
        assert!(ceiling.allows_operation(DeviceShareOperation::DesktopView, now));
        assert!(!ceiling.allows_operation(DeviceShareOperation::DesktopControl, now));
        assert!(!ceiling.allows_operation(DeviceShareOperation::FilesRead, now));
        assert!(!ceiling.allows_operation(DeviceShareOperation::FilesWrite, now));
        assert!(!ceiling.allows_operation(DeviceShareOperation::TcpConnect(22), now));

        // Permitted share (`ssh` + `desktop_view`) with a longer requested expiry
        // is clamped to `invite.access_until`.
        let allowed = DeviceSharePermissions {
            ssh: true,
            desktop_view: true,
            ..Default::default()
        };
        let clamped = ceiling
            .verify_and_clamp_share(&allowed, &[], from_millis(until_ms + 999_999))
            .unwrap();
        assert_eq!(clamped, from_millis(until_ms));

        // Permanent share cleanly clamps to `invite.access_until`.
        let clamped_perm = ceiling
            .verify_and_clamp_share(
                &allowed,
                &[],
                from_millis(DeviceShareGrant::PERMANENT_EXPIRES_AT_MS),
            )
            .unwrap();
        assert_eq!(clamped_perm, from_millis(until_ms));

        // Shorter requested expiry is preserved verbatim.
        let shorter = from_millis(until_ms - 500);
        assert_eq!(
            ceiling
                .verify_and_clamp_share(&allowed, &[], shorter)
                .unwrap(),
            shorter
        );

        // Requesting disallowed capabilities is refused.
        let with_control = DeviceSharePermissions {
            desktop_view: true,
            desktop_control: true,
            ..Default::default()
        };
        assert!(
            ceiling
                .verify_and_clamp_share(&with_control, &[], shorter)
                .is_err()
        );
        let with_files_read = DeviceSharePermissions {
            files_read: true,
            ..Default::default()
        };
        assert!(
            ceiling
                .verify_and_clamp_share(&with_files_read, &[], shorter)
                .is_err()
        );
        let with_files_write = DeviceSharePermissions {
            files_read: true,
            files_write: true,
            ..Default::default()
        };
        assert!(
            ceiling
                .verify_and_clamp_share(&with_files_write, &[], shorter)
                .is_err()
        );
        assert!(
            ceiling
                .verify_and_clamp_share(&allowed, &[8080], shorter)
                .is_err()
        );
    }

    #[test]
    fn multi_row_ceiling_never_combines_short_feature_with_longer_row_deadline() {
        let tenant = ObjectId::new();
        let agent = ObjectId::new();
        let owner = ObjectId::new();
        let role = ObjectId::new();
        let other_inviter = ObjectId::new();
        let now = from_millis(1_000_000);
        let short_ms = 1_500_000;
        let long_ms = 5_000_000;

        let row_ssh = invite_row(
            tenant,
            agent,
            owner,
            vec![],
            Some(DeviceAccessFeatures {
                ssh: true,
                ..DeviceAccessFeatures::none()
            }),
            short_ms,
        );
        let row_view = invite_row(
            tenant,
            agent,
            other_inviter,
            vec![role],
            Some(DeviceAccessFeatures {
                desktop_view: true,
                ..DeviceAccessFeatures::none()
            }),
            long_ms,
        );
        // Unrelated inviter row with full access must never leak into owner's ceiling.
        let row_stranger = invite_row(
            tenant,
            agent,
            other_inviter,
            vec![],
            None,
            long_ms + 1_000_000,
        );

        let ceiling =
            compute_invite_ceiling(&[row_ssh, row_view, row_stranger], owner, &[role], now)
                .unwrap()
                .unwrap();
        assert_eq!(
            ceiling.deadline_for(DeviceShareOperation::Ssh),
            Some(from_millis(short_ms))
        );
        assert_eq!(
            ceiling.deadline_for(DeviceShareOperation::DesktopView),
            Some(from_millis(long_ms))
        );
        assert_eq!(
            ceiling.deadline_for(DeviceShareOperation::DesktopControl),
            None
        );
        assert_eq!(ceiling.deadline_for(DeviceShareOperation::FilesRead), None);

        // Sharing SSH alone must clamp to `short_ms`, NEVER `long_ms`.
        let ssh_only = DeviceSharePermissions {
            ssh: true,
            ..Default::default()
        };
        assert_eq!(
            ceiling
                .verify_and_clamp_share(&ssh_only, &[], from_millis(long_ms))
                .unwrap(),
            from_millis(short_ms)
        );

        // Sharing DesktopView alone can live until `long_ms`.
        let view_only = DeviceSharePermissions {
            desktop_view: true,
            ..Default::default()
        };
        assert_eq!(
            ceiling
                .verify_and_clamp_share(&view_only, &[], from_millis(long_ms + 1))
                .unwrap(),
            from_millis(long_ms)
        );

        // Sharing both SSH and DesktopView clamps to the tighter deadline `short_ms`.
        let both = DeviceSharePermissions {
            ssh: true,
            desktop_view: true,
            ..Default::default()
        };
        assert_eq!(
            ceiling
                .verify_and_clamp_share(&both, &[], from_millis(long_ms))
                .unwrap(),
            from_millis(short_ms)
        );
    }

    #[test]
    fn expired_pending_or_unauthorized_invitation_fails_closed() {
        let tenant = ObjectId::new();
        let agent = ObjectId::new();
        let owner = ObjectId::new();
        let other = ObjectId::new();
        let now = from_millis(2_000_000);

        // Empty slice = ordinary device (no ceiling).
        assert_eq!(compute_invite_ceiling(&[], owner, &[], now).unwrap(), None);

        // Expired invitation fails closed.
        let expired = invite_row(tenant, agent, owner, vec![], None, 2_000_000);
        assert!(compute_invite_ceiling(&[expired], owner, &[], now).is_err());

        // Any pending change/revocation/removal fails closed even alongside a live row.
        for mutate in [
            |r: &mut InviteRowSlim| r.revocation_pending = true,
            |r: &mut InviteRowSlim| r.activation_pending = true,
            |r: &mut InviteRowSlim| r.removal_pending = true,
        ] {
            let live = invite_row(tenant, agent, owner, vec![], None, 3_000_000);
            let mut pending = invite_row(tenant, agent, owner, vec![], None, 3_000_000);
            mutate(&mut pending);
            assert!(compute_invite_ceiling(&[live, pending], owner, &[], now).is_err());
        }

        // Non-authorizing owner (no matching inviter_user_id or allow_role_ids)
        // fails closed (no platform_admin bypass exists here).
        let live_other = invite_row(tenant, agent, other, vec![], None, 3_000_000);
        assert!(compute_invite_ceiling(&[live_other], owner, &[], now).is_err());

        // Narrowed invitation (all features false) still produces a ceiling whose
        // deadlines are all `None` and rejects every share operation.
        let narrowed = invite_row(
            tenant,
            agent,
            owner,
            vec![],
            Some(DeviceAccessFeatures::none()),
            3_000_000,
        );
        let ceiling = compute_invite_ceiling(&[narrowed], owner, &[], now)
            .unwrap()
            .unwrap();
        assert!(!ceiling.allows_operation(DeviceShareOperation::Ssh, now));
        assert!(!ceiling.allows_operation(DeviceShareOperation::DesktopView, now));
        assert!(
            ceiling
                .verify_and_clamp_share(
                    &DeviceSharePermissions {
                        ssh: true,
                        ..Default::default()
                    },
                    &[],
                    from_millis(2_500_000),
                )
                .is_err()
        );
    }

    #[test]
    fn grant_deadline_fails_when_invite_narrowed_away_from_grant() {
        let tenant = ObjectId::new();
        let agent = ObjectId::new();
        let owner = ObjectId::new();
        let now = from_millis(1_000_000);
        let until = from_millis(2_000_000);
        let row = invite_row(
            tenant,
            agent,
            owner,
            vec![],
            Some(DeviceAccessFeatures {
                desktop_view: true,
                ..DeviceAccessFeatures::none()
            }),
            until.timestamp_millis(),
        );
        let ceiling = compute_invite_ceiling(&[row], owner, &[], now)
            .unwrap()
            .unwrap();
        let mut grant = DeviceShareGrant {
            id: Some(ObjectId::new()),
            device_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            owner_user_id: owner,
            recipient_user_id: ObjectId::new(),
            permissions: DeviceSharePermissions {
                ssh: true,
                ..Default::default()
            },
            tcp_ports: vec![],
            created_at: now,
            expires_at: until,
            revoked_at: None,
            revision: 0,
            ssh_account: Some("alice".into()),
            ssh_recipient_authorized: false,
            trusted_share: false,
        };
        assert_eq!(ceiling.deadline_for_grant(&grant), None);
        grant.permissions.desktop_view = true;
        assert_eq!(ceiling.deadline_for_grant(&grant), Some(until));
    }
}
