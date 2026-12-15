// SPDX-License-Identifier: AGPL-3.0-only
//! Private server-side facts for business-policy issuance. These records are
//! deliberately NOT fields of public Agent/TunnelClient documents or wire DTOs.
//! A captured origin, role approval and GeoIP lookup are observations, not a
//! signed grant. Runtime consumers must additionally verify the current live
//! authenticated connection, revocation/generation and complete actual path.

use chrono::{DateTime, Utc};
use meshharbor_db::sqlx::{self, Row, postgres::PgRow};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use meshharbor_remote_control::models::{Agent, AgentStatus, TunnelClient};
use meshharbor_services::dao::{
    agent::AgentDao,
    base::{DaoError, PgDaoHelpers},
    tunnel_client::TunnelClientDao,
};
use serde::{Deserialize, Serialize};

use crate::{
    ApiError, Core,
    client_ip::ConnectionOrigin,
    extractors::auth::AuthUser,
    user_analytics::{GeoIpDatasetIdentity, GeoIpSecurityLookup},
};

pub const ROLE_APPROVALS_COLLECTION: &str = "business_device_roles";
pub const OBSERVATIONS_COLLECTION: &str = "business_connection_observations";
pub const OBSERVATION_TTL_MILLIS: i64 = 60_000;
/// DB-IP Country Lite is released monthly. A database older than this is not
/// security evidence: zones fail closed until the image is rebuilt.
pub const MAX_GEOIP_DATASET_AGE_SECS: u64 = 120 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Agent,
    TunnelClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceUseRole {
    Unknown,
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusinessZone {
    Mainland,
    NonMainland,
}

/// Storage identity only. Deserializing it does not authenticate a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub kind: DeviceKind,
    pub tenant_id: ObjectId,
    pub device_id: ObjectId,
    pub machine_id: String,
    pub token_generation: u32,
}

/// Constructed from the current registered row after the socket owner validates
/// its credential/current admission. Private fields prevent direct wire derive.
/// Central-owner approval routes may also wrap a freshly loaded target row;
/// that establishes a target identity, never proof that it is connected.
#[derive(Debug, Clone)]
pub struct AuthenticatedDevice {
    identity: DeviceIdentity,
}

impl AuthenticatedDevice {
    pub fn from_agent(agent: &Agent) -> Result<Self, ApiError> {
        if agent.deleted_at.is_some() {
            return Err(ApiError::Conflict(
                "Device identity no longer current".into(),
            ));
        }
        Self::new(
            DeviceKind::Agent,
            agent.tenant_id,
            agent.id,
            &agent.machine_id,
            agent.token_gen,
        )
    }

    pub fn from_tunnel_client(client: &TunnelClient) -> Result<Self, ApiError> {
        if client.deleted_at.is_some() {
            return Err(ApiError::Conflict(
                "Device identity no longer current".into(),
            ));
        }
        Self::new(
            DeviceKind::TunnelClient,
            client.tenant_id,
            client.id,
            &client.machine_id,
            client.token_gen,
        )
    }

    /// Construct from already-verified live (`deleted_at == null`) projected
    /// DAO fields without decoding full `Agent` / `TunnelClient` documents.
    pub fn from_live_parts(
        kind: DeviceKind,
        tenant_id: ObjectId,
        device_id: ObjectId,
        machine_id: &str,
        token_generation: u32,
    ) -> Result<Self, ApiError> {
        Self::new(kind, tenant_id, Some(device_id), machine_id, token_generation)
    }

    fn new(
        kind: DeviceKind,
        tenant_id: ObjectId,
        device_id: Option<ObjectId>,
        machine_id: &str,
        token_generation: u32,
    ) -> Result<Self, ApiError> {
        let device_id =
            device_id.ok_or_else(|| ApiError::Conflict("Device identity missing".into()))?;
        if machine_id.is_empty()
            || machine_id.len() > 256
            || machine_id.chars().any(char::is_control)
        {
            return Err(ApiError::Conflict("Device machine identity invalid".into()));
        }
        Ok(Self {
            identity: DeviceIdentity {
                kind,
                tenant_id,
                device_id,
                machine_id: machine_id.into(),
                token_generation,
            },
        })
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    fn key(&self) -> String {
        format!(
            "{}:{}:{}",
            match self.identity.kind {
                DeviceKind::Agent => "agent",
                DeviceKind::TunnelClient => "tunnel_client",
            },
            self.identity.tenant_id,
            self.identity.device_id
        )
    }
}

/// Private central-owner record, never inferred from tags, OS, NodeRef::Agent
/// or a node's relay setting. Unknown is an explicit revocation/default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleApproval {
    #[serde(rename = "_id", alias = "id")]
    pub id: String,
    pub identity: DeviceIdentity,
    pub role: DeviceUseRole,
    pub approved_by: ObjectId,
    pub approved_at: DateTime<Utc>,
    pub revision: i64,
    pub reason: String,
    pub revoked: bool,
}

impl RoleApproval {
    fn current_for(
        &self,
        device: &AuthenticatedDevice,
        owner: Option<ObjectId>,
        now: DateTime<Utc>,
    ) -> bool {
        self.id == device.key()
            && self.identity == device.identity
            && owner == Some(self.approved_by)
            && self.approved_at <= now
            && self.revision > 0
            && !self.revoked
            && self.role != DeviceUseRole::Unknown
    }
}

/// Raw private persisted observation. No secrets, credential, XFF string, raw
/// headers or client-provided country/role are stored. No Serialize conversion
/// from this record into authority-bearing BusinessReachability inputs exists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionObservation {
    #[serde(rename = "_id", alias = "id")]
    pub id: String,
    pub identity: DeviceIdentity,
    pub connection_id: String,
    pub captured_at: DateTime<Utc>,
    pub recorded_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub transport_peer_ip: Option<String>,
    pub client_ip: Option<String>,
    pub origin_source: String,
    pub country_code: Option<String>,
    pub zone: Option<BusinessZone>,
    pub dataset: Option<GeoIpDatasetIdentity>,
    pub role_at_capture: DeviceUseRole,
    pub role_revision_at_capture: Option<i64>,
}

impl ConnectionObservation {
    pub fn is_current_for(
        &self,
        device: &AuthenticatedDevice,
        connection_id: &str,
        now: DateTime<Utc>,
    ) -> bool {
        let client = self
            .client_ip
            .as_deref()
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
        let peer = self
            .transport_peer_ip
            .as_deref()
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
        let coherent_source = match self.origin_source.as_str() {
            "socket_peer" => client.is_some() && client == peer,
            "trusted_proxy_chain" => client.is_some() && peer.is_some(),
            // FR-128 — the address an entry attested (the transport peer is the entry or our
            // proxy, never the device).
            "management_entry" => client.is_some() && peer.is_some(),
            _ => false,
        };
        self.identity == device.identity
            && self.connection_id == connection_id
            && self.id == observation_key(device, connection_id)
            && self.closed_at.is_none()
            && self.captured_at <= now
            && self.recorded_at >= self.captured_at
            && self.recorded_at <= now
            && self.expires_at > now
            && self.expires_at.timestamp_millis()
                <= self
                    .captured_at
                    .timestamp_millis()
                    .saturating_add(OBSERVATION_TTL_MILLIS)
            && coherent_source
    }
}

/// The zone each live connection was observed in when it opened, keyed like
/// its observation row and held by THIS process. The row itself is deleted
/// 60 s after capture (TTL index on `expires_at`), while what it observed
/// stays true for the connection's life: a transport connection cannot change
/// its source address. Written only after the row is persisted, and dropped
/// when that connection's observation is closed.
#[derive(Clone, Default)]
pub struct LiveZones {
    map: std::sync::Arc<dashmap::DashMap<String, (DeviceIdentity, BusinessZone)>>,
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl LiveZones {
    fn get(&self, key: &str, device: &AuthenticatedDevice) -> Option<BusinessZone> {
        self.map
            .get(key)
            .filter(|e| e.0 == device.identity)
            .map(|e| e.1)
    }

    fn insert(&self, key: String, value: (DeviceIdentity, BusinessZone)) {
        self.map.insert(key, value);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    fn remove(&self, key: &str) {
        if self.map.remove(key).is_some() {
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Private operator surface only; never return this through ordinary/shared
/// device JSON. "Current" describes a bounded source observation, not access.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceAuthorityView {
    pub identity: DeviceIdentity,
    pub role_approval: Option<RoleApproval>,
    pub effective_role: DeviceUseRole,
    pub last_observation: Option<ConnectionObservation>,
    /// Newest still-open observation that is current right now, if any.
    pub current_observation: Option<ConnectionObservation>,
    pub observation_is_current: bool,
}

const ROLE_APPROVAL_COLS: &str =
    "id, identity, role, approved_by, approved_at, revision, reason, revoked";

const OBSERVATION_COLS: &str = "id, identity, connection_id, captured_at, recorded_at, expires_at, \
    closed_at, transport_peer_ip, client_ip, origin_source, country_code, zone, dataset, \
    role_at_capture, role_revision_at_capture";

fn storage_error(_: sqlx::Error) -> ApiError {
    // Do not include private source addresses/documents in user-visible errors.
    ApiError::ServiceUnavailable("Business authority storage unavailable".into())
}

fn dao_storage_error(_: DaoError) -> ApiError {
    ApiError::ServiceUnavailable("Business authority storage unavailable".into())
}

fn device_kind_str(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Agent => "agent",
        DeviceKind::TunnelClient => "tunnel_client",
    }
}

fn role_to_str(role: DeviceUseRole) -> &'static str {
    match role {
        DeviceUseRole::Unknown => "unknown",
        DeviceUseRole::Client => "client",
        DeviceUseRole::Server => "server",
    }
}

fn str_to_role(raw: &str) -> Result<DeviceUseRole, ApiError> {
    match raw {
        "unknown" => Ok(DeviceUseRole::Unknown),
        "client" => Ok(DeviceUseRole::Client),
        "server" => Ok(DeviceUseRole::Server),
        _ => Err(ApiError::ServiceUnavailable(
            "Business authority storage unavailable".into(),
        )),
    }
}

fn zone_to_str(zone: BusinessZone) -> &'static str {
    match zone {
        BusinessZone::Mainland => "mainland",
        BusinessZone::NonMainland => "non_mainland",
    }
}

fn str_to_zone(raw: &str) -> Result<BusinessZone, ApiError> {
    match raw {
        "mainland" => Ok(BusinessZone::Mainland),
        "non_mainland" => Ok(BusinessZone::NonMainland),
        _ => Err(ApiError::ServiceUnavailable(
            "Business authority storage unavailable".into(),
        )),
    }
}

fn row_to_role_approval(row: &PgRow) -> Result<RoleApproval, ApiError> {
    let identity_val: serde_json::Value = row.try_get("identity").map_err(storage_error)?;
    let identity: DeviceIdentity =
        PgDaoHelpers::from_jsonb(identity_val).map_err(dao_storage_error)?;
    let raw_role: String = row.try_get("role").map_err(storage_error)?;
    let role = str_to_role(&raw_role)?;
    Ok(RoleApproval {
        id: row.try_get("id").map_err(storage_error)?,
        identity,
        role,
        approved_by: row.try_get("approved_by").map_err(storage_error)?,
        approved_at: row.try_get("approved_at").map_err(storage_error)?,
        revision: row.try_get("revision").map_err(storage_error)?,
        reason: row.try_get("reason").map_err(storage_error)?,
        revoked: row.try_get("revoked").map_err(storage_error)?,
    })
}

fn row_to_observation(row: &PgRow) -> Result<ConnectionObservation, ApiError> {
    let identity_val: serde_json::Value = row.try_get("identity").map_err(storage_error)?;
    let identity: DeviceIdentity =
        PgDaoHelpers::from_jsonb(identity_val).map_err(dao_storage_error)?;
    let raw_zone: Option<String> = row.try_get("zone").map_err(storage_error)?;
    let zone = raw_zone.as_deref().map(str_to_zone).transpose()?;
    let dataset_val: Option<serde_json::Value> = row.try_get("dataset").map_err(storage_error)?;
    let dataset: Option<GeoIpDatasetIdentity> =
        PgDaoHelpers::from_opt_jsonb(dataset_val).map_err(dao_storage_error)?;
    let raw_role: String = row.try_get("role_at_capture").map_err(storage_error)?;
    let role_at_capture = str_to_role(&raw_role)?;
    Ok(ConnectionObservation {
        id: row.try_get("id").map_err(storage_error)?,
        identity,
        connection_id: row.try_get("connection_id").map_err(storage_error)?,
        captured_at: row.try_get("captured_at").map_err(storage_error)?,
        recorded_at: row.try_get("recorded_at").map_err(storage_error)?,
        expires_at: row.try_get("expires_at").map_err(storage_error)?,
        closed_at: row.try_get("closed_at").map_err(storage_error)?,
        transport_peer_ip: row.try_get("transport_peer_ip").map_err(storage_error)?,
        client_ip: row.try_get("client_ip").map_err(storage_error)?,
        origin_source: row.try_get("origin_source").map_err(storage_error)?,
        country_code: row.try_get("country_code").map_err(storage_error)?,
        zone,
        dataset,
        role_at_capture,
        role_revision_at_capture: row
            .try_get("role_revision_at_capture")
            .map_err(storage_error)?,
    })
}

fn current_owner(core: &Core) -> Result<Option<ObjectId>, ApiError> {
    crate::admission::owner_id(&core.settings.auth.account_approval)
}

fn require_role_approver(
    policy: &meshharbor_config::AccountApprovalSettings,
    actor: ObjectId,
) -> Result<(), ApiError> {
    if crate::admission::owner_id(policy)? == Some(actor) {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "Central approval owner required".into(),
        ))
    }
}

/// Re-reads the registration immediately before a write. `require_active`
/// additionally demands a non-quarantined device whose owner is still
/// admitted: quarantine and de-admission do not bump the token generation, so
/// identity equality alone would let such a device mint current evidence.
/// Revocation and diagnostics pass `false` so they keep working on those rows.
async fn verify_current_device(
    core: &Core,
    device: &AuthenticatedDevice,
    require_active: bool,
) -> Result<(), ApiError> {
    let actual = match device.identity.kind {
        DeviceKind::Agent => match AgentDao::new(&core.db)
            .find_live_in_tenant(device.identity.tenant_id, device.identity.device_id)
            .await
        {
            Ok(row) => Some((
                AuthenticatedDevice::from_agent(&row)?,
                row.status,
                row.owner_user_id,
            )),
            Err(DaoError::NotFound) => None,
            Err(e) => return Err(dao_storage_error(e)),
        },
        DeviceKind::TunnelClient => match TunnelClientDao::new(&core.db)
            .find_live_in_tenant(device.identity.tenant_id, device.identity.device_id)
            .await
        {
            Ok(row) => Some((
                AuthenticatedDevice::from_tunnel_client(&row)?,
                row.status,
                row.owner_user_id,
            )),
            Err(DaoError::NotFound) => None,
            Err(e) => return Err(dao_storage_error(e)),
        },
    };
    let Some((_, status, owner)) = actual.filter(|(row, _, _)| row.identity == device.identity)
    else {
        return Err(ApiError::Conflict(
            "Device identity changed; reload current registration".into(),
        ));
    };
    if require_active {
        if matches!(status, AgentStatus::Quarantined) {
            return Err(ApiError::Conflict("Device is quarantined".into()));
        }
        crate::admission::authorize_user_id(core, owner, None).await?;
    }
    Ok(())
}

fn effective_role(
    approval: Option<&RoleApproval>,
    device: &AuthenticatedDevice,
    owner: Option<ObjectId>,
    now: DateTime<Utc>,
) -> DeviceUseRole {
    approval
        .filter(|a| a.current_for(device, owner, now))
        .map(|a| a.role)
        .unwrap_or(DeviceUseRole::Unknown)
}

fn observation_key(device: &AuthenticatedDevice, connection_id: &str) -> String {
    format!("{}:{}", device.key(), connection_id)
}

fn valid_connection_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_:.".contains(&v))
}

/// Metadata is a database-defined version, not a content signature. A future,
/// empty or stale build identity cannot support the security classification.
fn dataset_current(geo: &GeoIpSecurityLookup, now_secs: u64) -> bool {
    geo.dataset.as_ref().is_some_and(|d| {
        !d.database_type.is_empty()
            && d.build_epoch > 0
            && d.build_epoch <= now_secs
            && now_secs - d.build_epoch <= MAX_GEOIP_DATASET_AGE_SECS
    })
}

/// GEO-04 — the zone one address geolocates to, under the observation's
/// dataset rule (a stale or future dataset answers nothing). For evidence that
/// CONFLICTS with a connection's zone only: an address a device advertised is
/// its own claim, so it may withdraw a zone but never grant one.
pub fn address_zone(core: &Core, ip: std::net::IpAddr) -> Option<BusinessZone> {
    let geo = core.geoip.security_lookup(ip);
    let now_secs = now_ms_truncated().timestamp_millis().max(0) as u64 / 1000;
    if !dataset_current(&geo, now_secs) {
        return None;
    }
    known_zone(geo.country_code.as_deref())
}

/// Classify a single request's [`ConnectionOrigin`] into a [`BusinessZone`]
/// using the same source-currency and GeoIP dataset rules as a persistent
/// connection observation, without persisting an observation or mutating
/// [`LiveZones`].
pub fn origin_zone(core: &Core, origin: &ConnectionOrigin) -> Option<BusinessZone> {
    let now = now_ms_truncated();
    let captured = origin.captured_at();
    let expiry = captured
        .timestamp_millis()
        .checked_add(OBSERVATION_TTL_MILLIS)
        .filter(|_| captured <= now)
        .map(from_millis)
        .unwrap_or(now);
    if !(captured <= now && now < expiry) {
        return None;
    }
    address_zone(core, origin.client_ip()?)
}

/// T12 — the zone `app.business_zone_pins` pins `device_id` to. An unparseable
/// value pins nothing (and says so): a typo must never become a zone.
pub fn zone_pin(
    pins: &std::collections::BTreeMap<String, String>,
    device_id: &str,
) -> Option<BusinessZone> {
    let value = pins.get(device_id)?;
    match value.trim().to_ascii_lowercase().as_str() {
        "mainland" => Some(BusinessZone::Mainland),
        "non_mainland" | "nonmainland" => Some(BusinessZone::NonMainland),
        other => {
            tracing::warn!(
                device = device_id,
                value = other,
                "business isolation: app.business_zone_pins value is not mainland/non_mainland; ignored"
            );
            None
        }
    }
}

pub fn known_zone(code: Option<&str>) -> Option<BusinessZone> {
    match code {
        Some("CN") => Some(BusinessZone::Mainland),
        Some(v)
            if v.len() == 2
                && v.bytes().all(|b| b.is_ascii_uppercase())
                && !matches!(v, "XX" | "ZZ" | "EU" | "AP") =>
        {
            Some(BusinessZone::NonMainland)
        }
        _ => None,
    }
}

fn observation(
    device: &AuthenticatedDevice,
    origin: &ConnectionOrigin,
    connection_id: &str,
    geo: GeoIpSecurityLookup,
    approval: Option<&RoleApproval>,
    owner: Option<ObjectId>,
    now: DateTime<Utc>,
) -> Result<ConnectionObservation, ApiError> {
    if !valid_connection_id(connection_id) {
        return Err(ApiError::BadRequest(
            "Invalid server connection identity".into(),
        ));
    }
    let captured = origin.captured_at();
    let expiry = captured
        .timestamp_millis()
        .checked_add(OBSERVATION_TTL_MILLIS)
        .filter(|_| captured <= now)
        .map(from_millis)
        .unwrap_or(now);
    let source_current = captured <= now && now < expiry && origin.client_ip().is_some();
    // Metadata is a database-defined version, not a content signature. A future,
    // empty or stale build identity cannot support the security classification.
    let now_secs = now.timestamp_millis().max(0) as u64 / 1000;
    let country_code = if source_current && dataset_current(&geo, now_secs) {
        geo.country_code
    } else {
        None
    };
    let zone = known_zone(country_code.as_deref());
    let role = effective_role(approval, device, owner, now);
    Ok(ConnectionObservation {
        id: observation_key(device, connection_id),
        identity: device.identity.clone(),
        connection_id: connection_id.into(),
        captured_at: captured,
        recorded_at: now,
        expires_at: if source_current { expiry } else { now },
        closed_at: None,
        transport_peer_ip: origin.transport_peer().map(|ip| ip.to_string()),
        client_ip: if source_current {
            origin.client_ip().map(|ip| ip.to_string())
        } else {
            None
        },
        origin_source: origin.source().as_str().into(),
        country_code,
        zone,
        dataset: geo.dataset,
        role_at_capture: role,
        role_revision_at_capture: if role == DeviceUseRole::Unknown {
            None
        } else {
            approval.map(|a| a.revision)
        },
    })
}

/// Persist a one-shot fact after credential/current-admission validation, never
/// from a heartbeat's self-reported fields. A duplicate connection cannot replace
/// or refresh the original source evidence. Errors must not close management WS.
pub async fn record_connection_observation(
    core: &Core,
    device: &AuthenticatedDevice,
    origin: &ConnectionOrigin,
    connection_id: &str,
) -> Result<ConnectionObservation, ApiError> {
    verify_current_device(core, device, true).await?;
    let approval_sql = format!(
        "SELECT {ROLE_APPROVAL_COLS} FROM {ROLE_APPROVALS_COLLECTION} WHERE id = $1"
    );
    let approval = sqlx::query(&approval_sql)
        .bind(device.key())
        .fetch_optional(core.db.pool())
        .await
        .map_err(storage_error)?
        .as_ref()
        .map(row_to_role_approval)
        .transpose()?;
    let geo = origin
        .client_ip()
        .map(|ip| core.geoip.security_lookup(ip))
        .unwrap_or(GeoIpSecurityLookup {
            dataset: None,
            country_code: None,
        });
    let mut row = observation(
        device,
        origin,
        connection_id,
        geo,
        approval.as_ref(),
        current_owner(core)?,
        now_ms_truncated(),
    )?;
    // T12 — the server owner's pin replaces the control connection's GeoIP
    // zone. Insertion below still requires a current observation, and GEO-04
    // (the device's own advertised addresses) still applies on top.
    let device_hex = device.identity.device_id.to_hex();
    if let Some(pinned) = zone_pin(&core.settings.app.business_zone_pins, &device_hex) {
        if row.zone != Some(pinned) {
            tracing::info!(device = %device_hex, observed = ?row.zone, ?pinned,
                "business isolation: zone pinned by app.business_zone_pins");
        }
        row.zone = Some(pinned);
    }
    let identity_json = serde_json::to_value(&row.identity)
        .map_err(|_| ApiError::Internal("Device identity serialization failed".into()))?;
    let dataset_json = row
        .dataset
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| ApiError::Internal("GeoIP dataset serialization failed".into()))?;
    let insert_sql = format!(
        "INSERT INTO {OBSERVATIONS_COLLECTION} (\
            id, tenant_id, device_id, device_kind, connection_id, identity, \
            captured_at, recorded_at, expires_at, closed_at, \
            transport_peer_ip, client_ip, origin_source, country_code, zone, \
            dataset, role_at_capture, role_revision_at_capture\
         ) VALUES (\
            $1, $2, $3, $4, $5, $6, \
            $7, $8, $9, $10, \
            $11, $12, $13, $14, $15, \
            $16, $17, $18\
         )"
    );
    sqlx::query(&insert_sql)
        .bind(&row.id)
        .bind(row.identity.tenant_id)
        .bind(row.identity.device_id)
        .bind(device_kind_str(row.identity.kind))
        .bind(&row.connection_id)
        .bind(identity_json)
        .bind(row.captured_at)
        .bind(row.recorded_at)
        .bind(row.expires_at)
        .bind(row.closed_at)
        .bind(row.transport_peer_ip.as_deref())
        .bind(row.client_ip.as_deref())
        .bind(&row.origin_source)
        .bind(row.country_code.as_deref())
        .bind(row.zone.map(zone_to_str))
        .bind(dataset_json)
        .bind(role_to_str(row.role_at_capture))
        .bind(row.role_revision_at_capture)
        .execute(core.db.pool())
        .await
        .map_err(storage_error)?;
    if let Some(zone) = row
        .zone
        .filter(|_| row.is_current_for(device, connection_id, now_ms_truncated()))
    {
        core.business_zones
            .insert(row.id.clone(), (device.identity.clone(), zone));
    }
    Ok(row)
}

/// The business zone `connection_id` was observed in when it opened, while
/// that connection's observation is open on THIS process. The caller must
/// hold `connection_id` as the device's live connection. `None` (unknown)
/// refuses wherever a zone gates anything.
pub fn connection_zone(
    core: &Core,
    device: &AuthenticatedDevice,
    connection_id: &str,
) -> Option<BusinessZone> {
    core.business_zones
        .get(&observation_key(device, connection_id), device)
}

/// A connection's observation recorder, run beside (not before) the socket's
/// management loop so slow storage can never delay hello/registration.
pub struct ObservationTask(tokio::task::JoinHandle<Option<AuthenticatedDevice>>);

impl ObservationTask {
    pub fn spawn(
        record: impl std::future::Future<Output = Option<AuthenticatedDevice>> + Send + 'static,
    ) -> Self {
        Self(tokio::spawn(record))
    }

    /// Wait briefly for the recorder so its insert cannot land after the close,
    /// then close exactly this connection. A recorder still running after the
    /// bound is aborted; at worst one open row remains until its 60 s expiry.
    pub async fn finish(mut self, core: &Core, connection_id: &str) {
        let wait = std::time::Duration::from_secs(2);
        match tokio::time::timeout(wait, &mut self.0).await {
            Ok(Ok(Some(device))) => {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    close_connection_observation(core, &device, connection_id),
                )
                .await;
            }
            Ok(_) => {}
            Err(_) => self.0.abort(),
        }
    }
}

/// Close exactly this old/new connection identity; never upsert, overwrite a
/// different session, or extend source expiry. Retention sweeper deletes aged
/// rows asynchronously; queries enforce `expires_at > NOW()` strictly.
pub async fn close_connection_observation(
    core: &Core,
    device: &AuthenticatedDevice,
    connection_id: &str,
) -> Result<(), ApiError> {
    if !valid_connection_id(connection_id) {
        return Err(ApiError::BadRequest(
            "Invalid server connection identity".into(),
        ));
    }
    core.business_zones
        .remove(&observation_key(device, connection_id));
    let identity = serde_json::to_value(&device.identity)
        .map_err(|_| ApiError::Internal("Device identity serialization failed".into()))?;
    let now = now_ms_truncated();
    let sql = format!(
        "UPDATE {OBSERVATIONS_COLLECTION} \
         SET closed_at = $4, \
             expires_at = LEAST(expires_at, $4) \
         WHERE id = $1 \
           AND identity = $2::jsonb \
           AND connection_id = $3"
    );
    sqlx::query(&sql)
        .bind(observation_key(device, connection_id))
        .bind(identity)
        .bind(connection_id)
        .bind(now)
        .execute(core.db.pool())
        .await
        .map_err(storage_error)?;
    Ok(())
}

/// Central account-approval owner only, not tenant manager, tag owner or a
/// self-reported agent capability. Both current actor admission and target row
/// identity are rechecked here even when the HTTP route already guarded them.
pub async fn approve_device_role(
    core: &Core,
    auth: &AuthUser,
    device: &AuthenticatedDevice,
    role: DeviceUseRole,
    reason: &str,
) -> Result<RoleApproval, ApiError> {
    require_role_approver(&core.settings.auth.account_approval, auth.user_id)?;
    crate::admission::authorize_user_id(core, auth.user_id, Some(auth.claims.approval_revision))
        .await?;
    // Granting needs an active device; revoking must work on any current row.
    verify_current_device(core, device, role != DeviceUseRole::Unknown).await?;
    let reason = reason.trim();
    if reason.is_empty() || reason.len() > 512 || reason.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "A bounded approval/revocation reason is required".into(),
        ));
    }
    let identity = serde_json::to_value(&device.identity)
        .map_err(|_| ApiError::Internal("Device identity serialization failed".into()))?;
    let now = now_ms_truncated();
    let sql = format!(
        "INSERT INTO {ROLE_APPROVALS_COLLECTION} (\
            id, tenant_id, device_id, device_kind, identity, role, \
            approved_by, approved_at, revision, reason, revoked\
         ) VALUES (\
            $1, $2, $3, $4, $5, $6, \
            $7, $8, 1, $9, $10\
         ) \
         ON CONFLICT (id) DO UPDATE SET \
            tenant_id = EXCLUDED.tenant_id, \
            device_id = EXCLUDED.device_id, \
            device_kind = EXCLUDED.device_kind, \
            identity = EXCLUDED.identity, \
            role = EXCLUDED.role, \
            approved_by = EXCLUDED.approved_by, \
            approved_at = EXCLUDED.approved_at, \
            revision = {ROLE_APPROVALS_COLLECTION}.revision + 1, \
            reason = EXCLUDED.reason, \
            revoked = EXCLUDED.revoked \
         RETURNING {ROLE_APPROVAL_COLS}"
    );
    let row = sqlx::query(&sql)
        .bind(device.key())
        .bind(device.identity.tenant_id)
        .bind(device.identity.device_id)
        .bind(device_kind_str(device.identity.kind))
        .bind(identity)
        .bind(role_to_str(role))
        .bind(auth.user_id)
        .bind(now)
        .bind(reason)
        .bind(role == DeviceUseRole::Unknown)
        .fetch_optional(core.db.pool())
        .await
        .map_err(storage_error)?
        .ok_or_else(|| ApiError::ServiceUnavailable("Role approval was not confirmed".into()))?;
    row_to_role_approval(&row)
}

/// Agents of `tenant_id` whose central-owner Server role is current right now,
/// each re-checked against its live registration (identity and token
/// generation, quarantine, the owner's admission), never the stored row alone.
/// One direction only: serving as a relay never makes a device a Server.
static TEST_FAIL_ROLE_READ_TENANTS: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashSet<ObjectId>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashSet::new()));

/// Test hook to simulate transient storage failure in `current_approved_roles`
/// and `current_server_agents` for a specific `tenant_id`.
pub fn set_test_force_role_read_fail(tenant_id: ObjectId, fail: bool) {
    let mut guard = TEST_FAIL_ROLE_READ_TENANTS
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if fail {
        guard.insert(tenant_id);
    } else {
        guard.remove(&tenant_id);
    }
}

fn check_test_role_read_fail(tenant_id: ObjectId) -> Result<(), ApiError> {
    if TEST_FAIL_ROLE_READ_TENANTS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&tenant_id)
    {
        return Err(ApiError::ServiceUnavailable(
            "Simulated role approval storage failure".into(),
        ));
    }
    Ok(())
}

async fn admitted_owner_set(
    core: &Core,
    owner_ids: &[ObjectId],
) -> Result<Option<std::collections::HashSet<ObjectId>>, ApiError> {
    if !core.settings.auth.account_approval.enabled {
        return Ok(None);
    }
    if owner_ids.is_empty() {
        return Ok(Some(std::collections::HashSet::new()));
    }
    let users = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        core.users.find_by_ids(owner_ids),
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable("Account admission lookup timed out".into()))?
    .map_err(dao_storage_error)?;
    let mut admitted = std::collections::HashSet::with_capacity(users.len());
    for user in users {
        if let Some(uid) = user.id
            && crate::admission::require_user(core, &user, None).is_ok()
        {
            admitted.insert(uid);
        }
    }
    Ok(Some(admitted))
}

pub async fn current_server_agents(
    core: &Core,
    tenant_id: ObjectId,
) -> Result<Vec<Agent>, ApiError> {
    check_test_role_read_fail(tenant_id)?;
    let Some(owner) = current_owner(core)? else {
        return Ok(Vec::new());
    };
    let approvals_sql = format!(
        "SELECT {ROLE_APPROVAL_COLS} \
         FROM {ROLE_APPROVALS_COLLECTION} \
         WHERE device_kind = 'agent' \
           AND tenant_id = $1 \
           AND role = 'server' \
           AND revoked = FALSE \
           AND approved_by = $2"
    );
    let approval_rows = sqlx::query(&approvals_sql)
        .bind(tenant_id)
        .bind(owner)
        .fetch_all(core.db.pool())
        .await
        .map_err(storage_error)?;
    let approvals: Vec<RoleApproval> = approval_rows
        .iter()
        .map(row_to_role_approval)
        .collect::<Result<Vec<_>, _>>()?;
    if approvals.is_empty() {
        return Ok(Vec::new());
    }
    let agent_dao = AgentDao::new(&core.db);
    let mut agent_map: std::collections::HashMap<ObjectId, Agent> = if approvals.len() == 1 {
        let aid = approvals[0].identity.device_id;
        match agent_dao.find_live_in_tenant(tenant_id, aid).await {
            Ok(agent) => agent.id.map(|id| (id, agent)).into_iter().collect(),
            Err(DaoError::NotFound) => std::collections::HashMap::new(),
            Err(e) => return Err(dao_storage_error(e)),
        }
    } else {
        let wanted: std::collections::HashSet<ObjectId> =
            approvals.iter().map(|a| a.identity.device_id).collect();
        let rows = agent_dao
            .list_all_active_for_tenant(tenant_id)
            .await
            .map_err(dao_storage_error)?;
        rows.into_iter()
            .filter_map(|a| {
                let id = a.id?;
                wanted.contains(&id).then_some((id, a))
            })
            .collect()
    };
    let mut owner_ids: Vec<ObjectId> = agent_map.values().map(|a| a.owner_user_id).collect();
    owner_ids.sort_unstable();
    owner_ids.dedup();
    let admitted = admitted_owner_set(core, &owner_ids).await?;
    let now = now_ms_truncated();
    let mut out = Vec::new();
    for approval in approvals {
        let Some(agent) = agent_map.remove(&approval.identity.device_id) else {
            continue;
        };
        let Ok(device) = AuthenticatedDevice::from_agent(&agent) else {
            continue;
        };
        if effective_role(Some(&approval), &device, Some(owner), now) != DeviceUseRole::Server
            || matches!(agent.status, AgentStatus::Quarantined)
            || admitted
                .as_ref()
                .is_some_and(|set| !set.contains(&agent.owner_user_id))
        {
            continue;
        }
        out.push(agent);
    }
    Ok(out)
}

/// Every device (`Agent` or `TunnelClient`) in `tenant_id` whose current
/// effective role is approved (`Client` or `Server`), re-checked against its
/// live registration (`machine_id`, `token_generation`, `deleted_at`, agent
/// quarantine, and the device owner's admission) using batch `= ANY($1)` queries.
pub async fn current_approved_roles(
    core: &Core,
    tenant_id: ObjectId,
) -> Result<std::collections::HashMap<(DeviceKind, ObjectId), DeviceUseRole>, ApiError> {
    check_test_role_read_fail(tenant_id)?;
    let Some(owner) = current_owner(core)? else {
        return Ok(std::collections::HashMap::new());
    };
    let approvals_sql = format!(
        "SELECT {ROLE_APPROVAL_COLS} \
         FROM {ROLE_APPROVALS_COLLECTION} \
         WHERE tenant_id = $1 \
           AND role IN ('client', 'server') \
           AND revoked = FALSE \
           AND approved_by = $2"
    );
    let approval_rows = sqlx::query(&approvals_sql)
        .bind(tenant_id)
        .bind(owner)
        .fetch_all(core.db.pool())
        .await
        .map_err(storage_error)?;
    let approvals: Vec<RoleApproval> = approval_rows
        .iter()
        .map(row_to_role_approval)
        .collect::<Result<Vec<_>, _>>()?;
    if approvals.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let mut agent_ids = Vec::new();
    let mut client_ids = Vec::new();
    for a in &approvals {
        match a.identity.kind {
            DeviceKind::Agent => agent_ids.push(a.identity.device_id),
            DeviceKind::TunnelClient => client_ids.push(a.identity.device_id),
        }
    }

    struct LiveDeviceCheck {
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        machine_id: String,
        quarantined: bool,
        token_gen: u32,
    }

    let agents: std::collections::HashMap<ObjectId, LiveDeviceCheck> = if agent_ids.is_empty() {
        std::collections::HashMap::new()
    } else {
        let rows = sqlx::query(
            "SELECT id, tenant_id, owner_user_id, machine_id, status, token_gen \
             FROM agents \
             WHERE id = ANY($1::text[]) \
               AND tenant_id = $2 \
               AND deleted_at IS NULL",
        )
        .bind(&agent_ids)
        .bind(tenant_id)
        .fetch_all(core.db.pool())
        .await
        .map_err(storage_error)?;
        let mut map = std::collections::HashMap::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(storage_error)?;
            let status: String = row.try_get("status").map_err(storage_error)?;
            let token_gen_i64: i64 = row.try_get("token_gen").map_err(storage_error)?;
            map.insert(
                id,
                LiveDeviceCheck {
                    tenant_id: row.try_get("tenant_id").map_err(storage_error)?,
                    owner_user_id: row.try_get("owner_user_id").map_err(storage_error)?,
                    machine_id: row.try_get("machine_id").map_err(storage_error)?,
                    quarantined: status == "quarantined",
                    token_gen: u32::try_from(token_gen_i64).unwrap_or(u32::MAX),
                },
            );
        }
        map
    };
    let clients: std::collections::HashMap<ObjectId, LiveDeviceCheck> = if client_ids.is_empty() {
        std::collections::HashMap::new()
    } else {
        let rows = sqlx::query(
            "SELECT id, tenant_id, owner_user_id, machine_id, status, token_gen \
             FROM tunnel_clients \
             WHERE id = ANY($1::text[]) \
               AND tenant_id = $2 \
               AND deleted_at IS NULL",
        )
        .bind(&client_ids)
        .bind(tenant_id)
        .fetch_all(core.db.pool())
        .await
        .map_err(storage_error)?;
        let mut map = std::collections::HashMap::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(storage_error)?;
            let status: String = row.try_get("status").map_err(storage_error)?;
            let token_gen_i64: i64 = row.try_get("token_gen").map_err(storage_error)?;
            map.insert(
                id,
                LiveDeviceCheck {
                    tenant_id: row.try_get("tenant_id").map_err(storage_error)?,
                    owner_user_id: row.try_get("owner_user_id").map_err(storage_error)?,
                    machine_id: row.try_get("machine_id").map_err(storage_error)?,
                    quarantined: status == "quarantined",
                    token_gen: u32::try_from(token_gen_i64).unwrap_or(u32::MAX),
                },
            );
        }
        map
    };
    let mut owner_ids: Vec<ObjectId> = agents
        .values()
        .map(|a| a.owner_user_id)
        .chain(clients.values().map(|c| c.owner_user_id))
        .collect();
    owner_ids.sort_unstable();
    owner_ids.dedup();
    let admitted = admitted_owner_set(core, &owner_ids).await?;
    let now = now_ms_truncated();
    let mut out = std::collections::HashMap::with_capacity(approvals.len());
    for approval in approvals {
        let device_id = approval.identity.device_id;
        let (device, owner_user_id) = match approval.identity.kind {
            DeviceKind::Agent => {
                let Some(agent) = agents.get(&device_id) else {
                    continue;
                };
                if agent.quarantined {
                    continue;
                }
                let Ok(device) = AuthenticatedDevice::from_live_parts(
                    DeviceKind::Agent,
                    agent.tenant_id,
                    device_id,
                    &agent.machine_id,
                    agent.token_gen,
                ) else {
                    continue;
                };
                (device, agent.owner_user_id)
            }
            DeviceKind::TunnelClient => {
                let Some(client) = clients.get(&device_id) else {
                    continue;
                };
                if client.quarantined {
                    continue;
                }
                let Ok(device) = AuthenticatedDevice::from_live_parts(
                    DeviceKind::TunnelClient,
                    client.tenant_id,
                    device_id,
                    &client.machine_id,
                    client.token_gen,
                ) else {
                    continue;
                };
                (device, client.owner_user_id)
            }
        };
        let role = effective_role(Some(&approval), &device, Some(owner), now);
        if role != approval.role
            || role == DeviceUseRole::Unknown
            || admitted
                .as_ref()
                .is_some_and(|set| !set.contains(&owner_user_id))
        {
            continue;
        }
        out.insert((approval.identity.kind, device_id), role);
    }
    Ok(out)
}

/// Target-scoped live role evidence for either an `Agent` or a `TunnelClient`.
/// Unlike `trial_server_evidence`'s legacy `Client` short-circuit, this verifies
/// the live device row, token/machine generation, quarantine, and owner
/// admission for both `Client` and `Server` roles so `business_unknown_role = enforce`
/// never admits a stale or revoked device role.
pub async fn trial_device_role_evidence(
    core: &Core,
    tenant_id: ObjectId,
    kind: DeviceKind,
    device_id: ObjectId,
) -> TrialServerEvidence {
    use TrialServerEvidence as E;
    if check_test_role_read_fail(tenant_id).is_err() {
        return E::Unknown;
    }
    let owner = match current_owner(core) {
        Ok(Some(owner)) => owner,
        Ok(None) => return E::ApprovalDisabled,
        Err(_) => return E::Unknown,
    };
    let key = format!("{}:{tenant_id}:{device_id}", device_kind_str(kind));
    let approval_sql = format!(
        "SELECT {ROLE_APPROVAL_COLS} FROM {ROLE_APPROVALS_COLLECTION} WHERE id = $1"
    );
    let approval = match sqlx::query(&approval_sql)
        .bind(&key)
        .fetch_optional(core.db.pool())
        .await
    {
        Ok(Some(row)) => match row_to_role_approval(&row) {
            Ok(a) => a,
            Err(_) => return E::Unknown,
        },
        Ok(None) => return E::MissingApproval,
        Err(_) => return E::Unknown,
    };
    if approval.identity.kind != kind
        || approval.identity.tenant_id != tenant_id
        || approval.identity.device_id != device_id
    {
        return E::Unknown;
    }
    if approval.revoked || approval.role == DeviceUseRole::Unknown || approval.approved_by != owner
    {
        return E::ObservedInactive;
    }
    let (device, owner_user_id) = match kind {
        DeviceKind::Agent => {
            let agent = match AgentDao::new(&core.db)
                .find_live_in_tenant(tenant_id, device_id)
                .await
            {
                Ok(agent) => agent,
                Err(DaoError::NotFound) => return E::ObservedInactive,
                Err(_) => return E::Unknown,
            };
            if matches!(agent.status, AgentStatus::Quarantined) {
                return E::ObservedInactive;
            }
            let Ok(device) = AuthenticatedDevice::from_agent(&agent) else {
                return E::ObservedInactive;
            };
            (device, agent.owner_user_id)
        }
        DeviceKind::TunnelClient => {
            let client = match TunnelClientDao::new(&core.db)
                .find_live_in_tenant(tenant_id, device_id)
                .await
            {
                Ok(client) => client,
                Err(DaoError::NotFound) => return E::ObservedInactive,
                Err(_) => return E::Unknown,
            };
            if matches!(client.status, AgentStatus::Quarantined) {
                return E::ObservedInactive;
            }
            let Ok(device) = AuthenticatedDevice::from_tunnel_client(&client) else {
                return E::ObservedInactive;
            };
            (device, client.owner_user_id)
        }
    };
    let role = effective_role(Some(&approval), &device, Some(owner), now_ms_truncated());
    if role != approval.role || role == DeviceUseRole::Unknown {
        return E::ObservedInactive;
    }
    match crate::admission::authorize_user_id(core, owner_user_id, None).await {
        Ok(()) => match role {
            DeviceUseRole::Server => E::ObservedServer,
            DeviceUseRole::Client => E::ObservedClient,
            DeviceUseRole::Unknown => E::ObservedInactive,
        },
        Err(ApiError::NotFound(_) | ApiError::Forbidden(_) | ApiError::Unauthorized(_)) => {
            E::ObservedInactive
        }
        Err(_) => E::Unknown,
    }
}

/// Target-scoped observations for admitting a *new* trial. None of these
/// values authenticates the current socket or fences a subsequent policy
/// change: only a shared authority revision can make them durable evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialServerEvidence {
    ObservedServer,
    ObservedClient,
    ObservedInactive,
    MissingApproval,
    ApprovalDisabled,
    Unknown,
}

/// Unlike `current_server_agents`, an unreadable owner for the target cannot
/// be silently omitted from a server list. Other tenants/devices do not block.
pub async fn trial_server_evidence(
    core: &Core,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) -> TrialServerEvidence {
    use TrialServerEvidence as E;
    if check_test_role_read_fail(tenant_id).is_err() {
        return E::Unknown;
    }
    let owner = match current_owner(core) {
        Ok(Some(owner)) => owner,
        Ok(None) => return E::ApprovalDisabled,
        Err(_) => return E::Unknown,
    };
    let key = format!("agent:{tenant_id}:{agent_id}");
    let approval_sql = format!(
        "SELECT {ROLE_APPROVAL_COLS} FROM {ROLE_APPROVALS_COLLECTION} WHERE id = $1"
    );
    let approval = match sqlx::query(&approval_sql)
        .bind(&key)
        .fetch_optional(core.db.pool())
        .await
    {
        Ok(Some(row)) => match row_to_role_approval(&row) {
            Ok(a) => a,
            Err(_) => return E::Unknown,
        },
        Ok(None) => return E::MissingApproval,
        Err(_) => return E::Unknown,
    };
    if approval.identity.kind != DeviceKind::Agent
        || approval.identity.tenant_id != tenant_id
        || approval.identity.device_id != agent_id
    {
        return E::Unknown;
    }
    // Match the existing server-list short circuit: approvals that cannot be
    // current Server approvals take the ordinary zone/ACL path, not a new
    // blanket denial. These are observations, not socket-role proof.
    if approval.revoked || approval.role == DeviceUseRole::Unknown || approval.approved_by != owner
    {
        return E::ObservedInactive;
    }
    if approval.role == DeviceUseRole::Client {
        return E::ObservedClient;
    }
    let agent = match AgentDao::new(&core.db)
        .find_live_in_tenant(tenant_id, agent_id)
        .await
    {
        Ok(agent) => agent,
        Err(DaoError::NotFound) => return E::ObservedInactive,
        Err(_) => return E::Unknown,
    };
    let device = match AuthenticatedDevice::from_agent(&agent) {
        Ok(device) => device,
        Err(_) => return E::ObservedInactive,
    };
    if effective_role(Some(&approval), &device, Some(owner), now_ms_truncated())
        != DeviceUseRole::Server
        || matches!(agent.status, AgentStatus::Quarantined)
    {
        return E::ObservedInactive;
    }
    match crate::admission::authorize_user_id(core, agent.owner_user_id, None).await {
        Ok(()) => E::ObservedServer,
        // The legacy role list excludes these confirmed admission outcomes.
        Err(ApiError::NotFound(_) | ApiError::Forbidden(_) | ApiError::Unauthorized(_)) => {
            E::ObservedInactive
        }
        // Includes storage, deserialization and timeout; not non-server proof.
        Err(_) => E::Unknown,
    }
}

/// Private operator diagnostics. The caller must enforce the central-owner gate
/// before serializing this view. This does not mint or return business grants.
pub async fn get_device_authority(
    core: &Core,
    device: &AuthenticatedDevice,
) -> Result<DeviceAuthorityView, ApiError> {
    verify_current_device(core, device, false).await?;
    let approval_sql = format!(
        "SELECT {ROLE_APPROVAL_COLS} FROM {ROLE_APPROVALS_COLLECTION} WHERE id = $1"
    );
    let role_approval = sqlx::query(&approval_sql)
        .bind(device.key())
        .fetch_optional(core.db.pool())
        .await
        .map_err(storage_error)?
        .as_ref()
        .map(row_to_role_approval)
        .transpose()?;
    let identity = serde_json::to_value(&device.identity)
        .map_err(|_| ApiError::Internal("Device identity serialization failed".into()))?;
    let last_sql = format!(
        "SELECT {OBSERVATION_COLS} \
         FROM {OBSERVATIONS_COLLECTION} \
         WHERE tenant_id = $1 \
           AND device_id = $2 \
           AND device_kind = $3 \
           AND identity = $4::jsonb \
           AND expires_at > NOW() \
         ORDER BY captured_at DESC \
         LIMIT 1"
    );
    let last_observation = sqlx::query(&last_sql)
        .bind(device.identity.tenant_id)
        .bind(device.identity.device_id)
        .bind(device_kind_str(device.identity.kind))
        .bind(&identity)
        .fetch_optional(core.db.pool())
        .await
        .map_err(storage_error)?
        .as_ref()
        .map(row_to_observation)
        .transpose()?;
    // A newer closed row must not hide an older connection that is still open.
    let now = now_ms_truncated();
    let current_sql = format!(
        "SELECT {OBSERVATION_COLS} \
         FROM {OBSERVATIONS_COLLECTION} \
         WHERE tenant_id = $1 \
           AND device_id = $2 \
           AND device_kind = $3 \
           AND identity = $4::jsonb \
           AND closed_at IS NULL \
           AND expires_at > NOW() \
         ORDER BY captured_at DESC \
         LIMIT 1"
    );
    let current_observation = sqlx::query(&current_sql)
        .bind(device.identity.tenant_id)
        .bind(device.identity.device_id)
        .bind(device_kind_str(device.identity.kind))
        .bind(&identity)
        .fetch_optional(core.db.pool())
        .await
        .map_err(storage_error)?
        .as_ref()
        .map(row_to_observation)
        .transpose()?
        .filter(|o| o.is_current_for(device, &o.connection_id, now));
    Ok(DeviceAuthorityView {
        identity: device.identity.clone(),
        effective_role: effective_role(role_approval.as_ref(), device, current_owner(core)?, now),
        role_approval,
        last_observation,
        observation_is_current: current_observation.is_some(),
        current_observation,
    })
}

#[cfg(test)]
mod t12_zone_pin_tests {
    use super::{BusinessZone, zone_pin};

    #[test]
    fn t12_a_pin_names_exactly_one_zone_and_a_typo_names_none() {
        let mut pins = std::collections::BTreeMap::new();
        pins.insert("aa".to_string(), "mainland".to_string());
        pins.insert("bb".to_string(), " Non_Mainland ".to_string());
        pins.insert("cc".to_string(), "mainlnd".to_string());
        assert_eq!(zone_pin(&pins, "aa"), Some(BusinessZone::Mainland));
        assert_eq!(zone_pin(&pins, "bb"), Some(BusinessZone::NonMainland));
        assert_eq!(
            zone_pin(&pins, "cc"),
            None,
            "a typo must never become a zone"
        );
        assert_eq!(
            zone_pin(&pins, "dd"),
            None,
            "an unpinned device keeps GeoIP"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn device(kind: DeviceKind) -> AuthenticatedDevice {
        AuthenticatedDevice::new(
            kind,
            ObjectId::new(),
            Some(ObjectId::new()),
            "machine-fixture",
            7,
        )
        .unwrap()
    }
    fn origin() -> ConnectionOrigin {
        ConnectionOrigin::capture(
            &HeaderMap::new(),
            Some("198.51.100.9:443".parse().unwrap()),
            &[],
            0,
        )
    }
    fn geo(code: Option<&str>) -> GeoIpSecurityLookup {
        GeoIpSecurityLookup {
            country_code: code.map(str::to_string),
            dataset: Some(GeoIpDatasetIdentity {
                database_type: "fixture-country".into(),
                build_epoch: (now_ms_truncated().timestamp_millis() / 1000 - 86_400) as u64,
                ip_version: 4,
            }),
        }
    }
    fn approval(
        device: &AuthenticatedDevice,
        owner: ObjectId,
        role: DeviceUseRole,
        now: DateTime<Utc>,
    ) -> RoleApproval {
        RoleApproval {
            id: device.key(),
            identity: device.identity.clone(),
            role,
            approved_by: owner,
            approved_at: now,
            revision: 1,
            reason: "fixture".into(),
            revoked: false,
        }
    }

    #[test]
    fn missing_roles_never_make_agents_servers_or_clients_overseas() {
        for kind in [DeviceKind::Agent, DeviceKind::TunnelClient] {
            let d = device(kind);
            let o = origin();
            let row = observation(
                &d,
                &o,
                "connection-a",
                geo(None),
                None,
                None,
                o.captured_at(),
            )
            .unwrap();
            assert_eq!(row.role_at_capture, DeviceUseRole::Unknown);
            assert_eq!(row.zone, None);
            assert_eq!(row.country_code, None);
        }
    }

    #[test]
    fn only_explicit_enabled_central_owner_can_approve_or_revoke_roles() {
        use meshharbor_config::AccountApprovalSettings;
        let owner = ObjectId::new();
        let configured = AccountApprovalSettings {
            enabled: true,
            owner_user_id: Some(owner.to_hex()),
        };
        assert!(require_role_approver(&configured, owner).is_ok());
        assert!(require_role_approver(&configured, ObjectId::new()).is_err());
        assert!(require_role_approver(&AccountApprovalSettings::default(), owner).is_err());
        assert!(
            require_role_approver(
                &AccountApprovalSettings {
                    enabled: false,
                    owner_user_id: Some(owner.to_hex())
                },
                owner
            )
            .is_err()
        );
        assert!(
            require_role_approver(
                &AccountApprovalSettings {
                    enabled: true,
                    owner_user_id: Some("not-an-objectid".into())
                },
                owner
            )
            .is_err()
        );
    }

    #[test]
    fn country_classification_is_binary_but_unknown_is_not_non_mainland() {
        assert_eq!(known_zone(Some("CN")), Some(BusinessZone::Mainland));
        for code in ["US", "HK", "MO", "TW", "GB"] {
            assert_eq!(known_zone(Some(code)), Some(BusinessZone::NonMainland));
        }
        for code in [
            None,
            Some(""),
            Some("unknown"),
            Some("ZZ"),
            Some("XX"),
            Some("EU"),
            Some("AP"),
            Some("cn"),
            Some(" CN"),
        ] {
            assert_eq!(known_zone(code), None);
        }
    }

    #[test]
    fn role_approval_binds_owner_machine_generation_and_current_time() {
        let d = device(DeviceKind::Agent);
        let owner = ObjectId::new();
        let now = now_ms_truncated();
        let a = approval(&d, owner, DeviceUseRole::Server, now);
        assert_eq!(
            effective_role(Some(&a), &d, Some(owner), now),
            DeviceUseRole::Server
        );
        assert_eq!(
            effective_role(Some(&a), &d, None, now),
            DeviceUseRole::Unknown
        );
        assert_eq!(
            effective_role(Some(&a), &d, Some(ObjectId::new()), now),
            DeviceUseRole::Unknown
        );
        let mut changed = d.clone();
        changed.identity.machine_id = "different".into();
        assert_eq!(
            effective_role(Some(&a), &changed, Some(owner), now),
            DeviceUseRole::Unknown
        );
        changed = d.clone();
        changed.identity.token_generation += 1;
        assert_eq!(
            effective_role(Some(&a), &changed, Some(owner), now),
            DeviceUseRole::Unknown
        );
        let mut revoked = a.clone();
        revoked.revoked = true;
        assert_eq!(
            effective_role(Some(&revoked), &d, Some(owner), now),
            DeviceUseRole::Unknown
        );
        let mut future = a.clone();
        future.approved_at = from_millis(now.timestamp_millis() + 1);
        assert_eq!(
            effective_role(Some(&future), &d, Some(owner), now),
            DeviceUseRole::Unknown
        );
    }

    #[test]
    fn observations_keep_exact_connection_and_do_not_restamp_stale_capture() {
        let d = device(DeviceKind::Agent);
        let o = origin();
        let now = o.captured_at();
        let row = observation(&d, &o, "connection-a", geo(Some("CN")), None, None, now).unwrap();
        assert_eq!(row.identity, d.identity);
        assert_eq!(row.client_ip.as_deref(), Some("198.51.100.9"));
        assert!(row.is_current_for(&d, "connection-a", now));
        assert!(!row.is_current_for(&d, "connection-b", now));
        assert_eq!(row.zone, Some(BusinessZone::Mainland));
        let later = from_millis(now.timestamp_millis() + OBSERVATION_TTL_MILLIS + 1);
        let expired =
            observation(&d, &o, "connection-a", geo(Some("CN")), None, None, later).unwrap();
        assert_eq!(expired.client_ip, None);
        assert_eq!(expired.zone, None);
        assert!(!expired.is_current_for(&d, "connection-a", later));
    }

    #[test]
    fn unknown_source_and_missing_or_future_dataset_never_yield_a_zone() {
        let d = device(DeviceKind::TunnelClient);
        let missing = ConnectionOrigin::capture(&HeaderMap::new(), None, &[], 0);
        let row = observation(
            &d,
            &missing,
            "c",
            geo(Some("CN")),
            None,
            None,
            missing.captured_at(),
        )
        .unwrap();
        assert_eq!(row.client_ip, None);
        assert_eq!(row.zone, None);
        let o = origin();
        let no_db = GeoIpSecurityLookup {
            dataset: None,
            country_code: Some("CN".into()),
        };
        assert_eq!(
            observation(&d, &o, "c", no_db, None, None, o.captured_at())
                .unwrap()
                .zone,
            None
        );
        let mut future = geo(Some("CN"));
        future.dataset.as_mut().unwrap().build_epoch = u64::MAX;
        assert_eq!(
            observation(&d, &o, "c", future, None, None, o.captured_at())
                .unwrap()
                .zone,
            None
        );
        let mut stale = geo(Some("CN"));
        stale.dataset.as_mut().unwrap().build_epoch -= MAX_GEOIP_DATASET_AGE_SECS;
        assert_eq!(
            observation(&d, &o, "c", stale, None, None, o.captured_at())
                .unwrap()
                .zone,
            None,
            "a database older than the bound is not security evidence"
        );
        assert_eq!(
            observation(&d, &o, "c", geo(Some("CN")), None, None, o.captured_at())
                .unwrap()
                .zone,
            Some(BusinessZone::Mainland)
        );
    }

    #[test]
    fn private_records_use_distinct_subjects_and_no_credential_fields() {
        let mut d = device(DeviceKind::Agent);
        let first = d.key();
        d.identity.kind = DeviceKind::TunnelClient;
        assert_ne!(first, d.key());
        let o = origin();
        let row = observation(&d, &o, "c", geo(Some("US")), None, None, o.captured_at()).unwrap();
        let doc = serde_json::to_value(&row).unwrap();
        let map = doc.as_object().unwrap();
        for forbidden in [
            "token",
            "credential",
            "headers",
            "xff",
            "agent_token",
            "password",
        ] {
            assert!(!map.contains_key(forbidden));
        }
        let restored: ConnectionObservation = serde_json::from_value(doc).unwrap();
        assert_eq!(restored.identity, d.identity);
        assert_eq!(restored.zone, Some(BusinessZone::NonMainland));
    }

    #[test]
    fn malformed_stored_observation_is_not_current_authority() {
        let d = device(DeviceKind::Agent);
        let o = origin();
        let now = o.captured_at();
        let row = observation(&d, &o, "c", geo(Some("CN")), None, None, now).unwrap();
        assert!(row.is_current_for(&d, "c", now));
        let mut invalid = row.clone();
        invalid.client_ip = Some("not-an-address".into());
        assert!(!invalid.is_current_for(&d, "c", now));
        invalid = row.clone();
        invalid.transport_peer_ip = Some("198.51.100.10".into());
        assert!(!invalid.is_current_for(&d, "c", now));
        invalid = row.clone();
        invalid.origin_source = "unknown".into();
        assert!(!invalid.is_current_for(&d, "c", now));
        invalid = row.clone();
        invalid.recorded_at = from_millis(now.timestamp_millis() + 1);
        assert!(!invalid.is_current_for(&d, "c", now));
        invalid = row.clone();
        invalid.closed_at = Some(now);
        assert!(!invalid.is_current_for(&d, "c", now));
    }

    #[test]
    fn invalid_identity_or_connection_id_is_not_an_observation() {
        assert!(
            AuthenticatedDevice::new(DeviceKind::Agent, ObjectId::new(), None, "machine", 0)
                .is_err()
        );
        assert!(
            AuthenticatedDevice::new(
                DeviceKind::Agent,
                ObjectId::new(),
                Some(ObjectId::new()),
                "",
                0
            )
            .is_err()
        );
        let d = device(DeviceKind::Agent);
        let o = origin();
        for id in ["", "credential\nleak", "bad/id"] {
            assert!(observation(&d, &o, id, geo(Some("CN")), None, None, o.captured_at()).is_err());
        }
    }
}
