// SPDX-License-Identifier: AGPL-3.0-only
//! Directed application grants. The same evaluator runs the owner's tests and
//! live admissions. Only the latter receives a source from authenticated state.
use std::collections::{BTreeMap, BTreeSet};

use meshharbor_id::ObjectId;
use meshharbor_remote_control::permissions::Permissions;
use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Ssh,
    Exec,
    Files,
    DesktopView,
    DesktopControl,
    Clipboard,
    Manage,
    Share,
}

#[derive(Clone, Copy)]
pub struct Access {
    pub(super) revision: Option<i64>,
    bits: u16,
}

impl Access {
    pub(super) const LEGACY: Self = Self {
        revision: None,
        bits: u16::MAX,
    };
    pub(super) const fn deny(revision: i64) -> Self {
        Self {
            revision: Some(revision),
            bits: 0,
        }
    }
    pub(super) const fn allow_all(revision: i64) -> Self {
        Self {
            revision: Some(revision),
            bits: u16::MAX,
        }
    }
    pub(super) fn applications_only(mut self) -> Self {
        self.bits &= !(1 << Capability::Manage as u16 | 1 << Capability::Share as u16);
        self
    }
    pub fn revision(self) -> Option<i64> {
        self.revision
    }
    pub fn allows(self, cap: Capability) -> bool {
        self.bits & (1 << cap as u16) != 0
    }
    pub fn permits_session(self, p: Permissions) -> bool {
        use Capability::*;
        use Permissions as P;
        if self.revision.is_none() {
            return true;
        }
        !p.is_empty()
            && P::all().contains(p)
            && (!p.intersects(P::VIEW | P::AUDIO | P::RECORD) || self.allows(DesktopView))
            && (!p.intersects(P::INPUT | P::PRIVACY)
                || (self.allows(DesktopView) && self.allows(DesktopControl)))
            && (!p.contains(P::CLIPBOARD) || (self.allows(DesktopView) && self.allows(Clipboard)))
            && (!p.contains(P::FILES) || self.allows(Files))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub groups: BTreeMap<String, BTreeSet<ObjectId>>,
    pub tags: BTreeMap<String, BTreeSet<ObjectId>>,
    pub postures: BTreeMap<String, Posture>,
    pub grants: Vec<Grant>,
    pub tests: Vec<Assertion>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Posture {
    pub devices: BTreeSet<ObjectId>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub src: BTreeSet<String>,
    pub dst: BTreeSet<String>,
    #[serde(default)]
    pub src_posture: BTreeSet<String>,
    pub app: BTreeSet<Capability>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub user_id: ObjectId,
    pub device_id: Option<ObjectId>,
    pub target_id: ObjectId,
    pub app: Capability,
    pub allow: bool,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub passed: bool,
    pub results: Vec<Decision>,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    pub allow: bool,
    /// One-based positions in the submitted list, stable across JSON round-trips.
    pub matched: Vec<usize>,
}

fn valid_name(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix).is_some_and(|s| {
        (1..=48).contains(&s.len())
            && s.as_bytes()[0].is_ascii_lowercase()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    })
}

fn selector_id(s: &str, prefix: &str) -> Option<ObjectId> {
    let raw = s.strip_prefix(prefix)?;
    let id = ObjectId::parse_str(raw).ok()?;
    (id.to_hex() == raw).then_some(id)
}

pub const AUTOGROUP_STANDARD: &str = "autogroup:standard";
pub const AUTOGROUP_NON_MANAGEMENT: &str = "autogroup:non_management";

/// Server-built inventory. A test must use the same user/device relationship
/// as a live request. It cannot confer authority or test another tenant.
pub struct Inventory {
    pub users: BTreeSet<ObjectId>,
    pub owners: BTreeMap<ObjectId, ObjectId>,
    pub contained: BTreeSet<ObjectId>,
}

impl Policy {
    /// Build the canonical 3-tier one-way policy for a tenant's management
    /// devices (`management` > `standard` > `invited`):
    /// - `management` devices (`device:<id>`) -> all tenant devices (full capabilities)
    /// - `standard` devices (`autogroup:standard`) -> non-management devices
    ///   (`autogroup:non_management`) with application capabilities only
    /// - `standard` -> `management` is strictly denied; `invited`/`guest`
    ///   sources are denied by live containment/source admission checks.
    pub fn three_tier_for_management_devices(management_ids: &BTreeSet<ObjectId>) -> Self {
        use Capability::*;
        if management_ids.is_empty() {
            return Self {
                groups: BTreeMap::new(),
                tags: BTreeMap::new(),
                postures: BTreeMap::new(),
                grants: Vec::new(),
                tests: Vec::new(),
            };
        }
        let mgmt_src: BTreeSet<String> = management_ids
            .iter()
            .map(|id| format!("device:{id}"))
            .collect();
        let all_caps = BTreeSet::from([
            Ssh,
            Exec,
            Files,
            DesktopView,
            DesktopControl,
            Clipboard,
            Manage,
            Share,
        ]);
        let app_caps = BTreeSet::from([Ssh, Exec, Files, DesktopView, DesktopControl, Clipboard]);
        Self {
            groups: BTreeMap::new(),
            tags: BTreeMap::new(),
            postures: BTreeMap::new(),
            grants: vec![
                Grant {
                    src: mgmt_src,
                    dst: BTreeSet::from(["autogroup:devices".to_string()]),
                    src_posture: BTreeSet::new(),
                    app: all_caps,
                },
                Grant {
                    src: BTreeSet::from([AUTOGROUP_STANDARD.to_string()]),
                    dst: BTreeSet::from([AUTOGROUP_NON_MANAGEMENT.to_string()]),
                    src_posture: BTreeSet::new(),
                    app: app_caps,
                },
            ],
            tests: Vec::new(),
        }
    }

    /// Extract all device IDs explicitly granted `Capability::Manage` by this
    /// policy (direct `device:<id>`, `tag:<name>`, or posture-bound `user:` /
    /// `group:` grants). `autogroup:standard` never confers management status.
    pub fn management_devices(&self) -> BTreeSet<ObjectId> {
        let mut out = BTreeSet::new();
        let all_tagged: BTreeSet<ObjectId> = self
            .tags
            .values()
            .flat_map(|ids| ids.iter().copied())
            .collect();
        for g in &self.grants {
            if !g.app.contains(&Capability::Manage) {
                continue;
            }
            let posture_devices: Option<BTreeSet<ObjectId>> = if g.src_posture.is_empty() {
                None
            } else {
                let mut iter = g.src_posture.iter();
                let mut acc = match iter.next().and_then(|p| self.postures.get(p)) {
                    Some(first) => first.devices.clone(),
                    None => BTreeSet::new(),
                };
                for p in iter {
                    match self.postures.get(p) {
                        Some(posture) => acc.retain(|id| posture.devices.contains(id)),
                        None => {
                            acc.clear();
                            break;
                        }
                    }
                }
                Some(acc)
            };
            let matches_posture =
                |id: &ObjectId| posture_devices.as_ref().is_none_or(|p| p.contains(id));
            for s in &g.src {
                if s == AUTOGROUP_STANDARD {
                    continue;
                }
                if let Some(id) = selector_id(s, "device:") {
                    if matches_posture(&id) {
                        out.insert(id);
                    }
                } else if let Some(tag_ids) = self.tags.get(s) {
                    for &id in tag_ids {
                        if matches_posture(&id) {
                            out.insert(id);
                        }
                    }
                } else if (selector_id(s, "user:").is_some() || self.groups.contains_key(s))
                    && let Some(p_ids) = &posture_devices
                {
                    for &id in p_ids {
                        if !all_tagged.contains(&id) {
                            out.insert(id);
                        }
                    }
                }
            }
        }
        out
    }

    pub fn validate(&self, inv: &Inventory) -> Result<Check, String> {
        if self.groups.len() + self.tags.len() + self.postures.len() > 256
            || self.grants.len() > 256
            || self.tests.len() > 512
        {
            return Err("Too many groups, tags, postures, rules or tests".into());
        }
        for (name, ids) in &self.groups {
            if !valid_name(name, "group:") || ids.is_empty() || !ids.is_subset(&inv.users) {
                return Err("Invalid group name or unknown user".into());
            }
        }
        for (name, ids) in &self.tags {
            if !valid_name(name, "tag:")
                || ids.is_empty()
                || !ids.iter().all(|i| inv.owners.contains_key(i))
            {
                return Err("Invalid tag name or unknown device".into());
            }
        }
        for (name, p) in &self.postures {
            if !valid_name(name, "posture:")
                || p.devices.is_empty()
                || !p.devices.iter().all(|i| inv.owners.contains_key(i))
            {
                return Err("Invalid posture name or unknown device".into());
            }
        }
        let known_device = |s: &String| {
            self.tags.contains_key(s)
                || selector_id(s, "device:").is_some_and(|id| inv.owners.contains_key(&id))
        };
        for (idx, g) in self.grants.iter().enumerate() {
            let uses_standard_src = g.src.contains(AUTOGROUP_STANDARD);
            if g.src.is_empty()
                || g.dst.is_empty()
                || g.app.is_empty()
                || g.src.len() + g.dst.len() + g.src_posture.len() > 512
                || !g.src.iter().all(|s| {
                    s == AUTOGROUP_STANDARD
                        || known_device(s)
                        || self.groups.contains_key(s)
                        || selector_id(s, "user:").is_some_and(|id| inv.users.contains(&id))
                })
                || (uses_standard_src
                    && (g.app.contains(&Capability::Manage)
                        || g.app.contains(&Capability::Share)
                        || g.dst.contains("autogroup:devices")))
                || !g.dst.iter().all(|s| {
                    s == "autogroup:devices"
                        || s == AUTOGROUP_NON_MANAGEMENT
                        || known_device(s)
                })
                || !g.src_posture.iter().all(|s| self.postures.contains_key(s))
            {
                return Err(format!(
                    "Rule {} has an empty or unknown selector or capability",
                    idx + 1
                ));
            }
        }
        let mut results = Vec::new();
        let mut passed = true;
        for (i, t) in self.tests.iter().enumerate() {
            if !inv.users.contains(&t.user_id)
                || !inv.owners.contains_key(&t.target_id)
                || t.device_id.is_some_and(|d| !inv.owners.contains_key(&d))
            {
                return Err(format!("Test {} references an unknown principal", i + 1));
            }
            let mut matched = Vec::new();
            if let Some(device) = t.device_id
                && inv.owners.get(&device) == Some(&t.user_id)
                && !inv.contained.contains(&device)
            {
                self.evaluate(t.user_id, device, t.target_id, 1, |index, rule| {
                    if rule.app.contains(&t.app) {
                        matched.push(index + 1);
                    }
                });
            }
            let allow = !matched.is_empty();
            passed &= allow == t.allow;
            results.push(Decision { allow, matched });
        }
        Ok(Check { passed, results })
    }

    fn matches_tag(&self, key: &str, device: ObjectId) -> bool {
        self.tags.get(key).is_some_and(|ids| ids.contains(&device))
    }

    fn source_matches_explicit(
        &self,
        g: &Grant,
        actor: ObjectId,
        source: ObjectId,
        tagged: bool,
    ) -> bool {
        let device = format!("device:{source}");
        let user = format!("user:{actor}");
        g.src_posture.iter().all(|s| {
            self.postures
                .get(s)
                .is_some_and(|p| p.devices.contains(&source))
        }) && g.src.iter().any(|s| {
            s == &device
                || self.matches_tag(s, source)
                || (!tagged
                    && (s == &user || self.groups.get(s).is_some_and(|g| g.contains(&actor))))
        })
    }

    fn source_matches(
        &self,
        g: &Grant,
        actor: ObjectId,
        source: ObjectId,
        tagged: bool,
        mgmt: &BTreeSet<ObjectId>,
    ) -> bool {
        if self.source_matches_explicit(g, actor, source, tagged) {
            return true;
        }
        !tagged
            && !mgmt.contains(&source)
            && g.src.contains(AUTOGROUP_STANDARD)
            && g.src_posture.iter().all(|s| {
                self.postures
                    .get(s)
                    .is_some_and(|p| p.devices.contains(&source))
            })
    }

    /// Whether `source` (an untagged non-management standard device) is allowed
    /// application capability `cap` against non-management targets via a
    /// standard-tier rule. Never grants `Manage` or `Share`.
    pub(super) fn allows_standard_app(
        &self,
        source: ObjectId,
        cap: Capability,
    ) -> bool {
        if matches!(cap, Capability::Manage | Capability::Share) {
            return false;
        }
        let tagged = self.tags.values().any(|devices| devices.contains(&source));
        if tagged {
            return false;
        }
        let mgmt = self.management_devices();
        if mgmt.contains(&source) {
            return false;
        }
        self.grants.iter().any(|g| {
            g.src.contains(AUTOGROUP_STANDARD)
                && g.dst.contains(AUTOGROUP_NON_MANAGEMENT)
                && g.app.contains(&cap)
                && g.src_posture.iter().all(|s| {
                    self.postures
                        .get(s)
                        .is_some_and(|p| p.devices.contains(&source))
                })
        })
    }

    /// Whether this policy defines a 3-tier `autogroup:standard` ->
    /// `autogroup:non_management` rule (without posture restrictions), allowing
    /// an unpaired browser session on an ordinary account to continue accessing
    /// non-management (`standard` / `invited`) devices with application
    /// capabilities while strictly blocking management devices and `Manage`.
    pub(super) fn has_unpaired_standard_tier(&self) -> bool {
        self.grants.iter().any(|g| {
            g.src.contains(AUTOGROUP_STANDARD)
                && g.dst.contains(AUTOGROUP_NON_MANAGEMENT)
                && g.src_posture.is_empty()
                && !g.app.contains(&Capability::Manage)
                && !g.app.contains(&Capability::Share)
        })
    }

    pub(super) fn evaluate_unpaired_standard(
        &self,
        destination: ObjectId,
        revision: i64,
    ) -> Access {
        let mgmt = self.management_devices();
        if mgmt.contains(&destination) {
            return Access::deny(revision);
        }
        let mut decision = Access::deny(revision);
        for rule in &self.grants {
            if rule.src.contains(AUTOGROUP_STANDARD)
                && rule.dst.contains(AUTOGROUP_NON_MANAGEMENT)
                && rule.src_posture.is_empty()
            {
                for cap in &rule.app {
                    if !matches!(cap, Capability::Manage | Capability::Share) {
                        decision.bits |= 1 << *cap as u16;
                    }
                }
            }
        }
        decision
    }

    pub fn can_pair(&self, actor: ObjectId, source: ObjectId) -> bool {
        !self.tags.values().any(|devices| devices.contains(&source))
            && self
                .grants
                .iter()
                .any(|g| self.source_matches_explicit(g, actor, source, false))
    }

    pub fn evaluate(
        &self,
        actor: ObjectId,
        source: ObjectId,
        destination: ObjectId,
        revision: i64,
        hit: impl FnMut(usize, &Grant),
    ) -> Access {
        self.decide(actor, source, Some(destination), revision, hit)
    }

    // A foreign target is never matched against a local device, tag, or
    // `autogroup:non_management`. Only an explicit all-device rule can
    // authorize a linked scope.
    pub(super) fn decide(
        &self,
        actor: ObjectId,
        source: ObjectId,
        destination: Option<ObjectId>,
        revision: i64,
        mut hit: impl FnMut(usize, &Grant),
    ) -> Access {
        let mut decision = Access::deny(revision);
        let tagged = self.tags.values().any(|devices| devices.contains(&source));
        let mgmt = self.management_devices();
        let dst_device = destination.map(|id| format!("device:{id}"));
        for (index, rule) in self.grants.iter().enumerate() {
            if self.source_matches(rule, actor, source, tagged, &mgmt)
                && (rule.dst.contains("autogroup:devices")
                    || destination.is_some_and(|id| {
                        rule.dst.iter().any(|s| {
                            Some(s) == dst_device.as_ref()
                                || self.matches_tag(s, id)
                                || (s == AUTOGROUP_NON_MANAGEMENT && !mgmt.contains(&id))
                        })
                    }))
            {
                for cap in &rule.app {
                    decision.bits |= 1 << *cap as u16;
                }
                hit(index, rule);
            }
        }
        decision
    }
}
