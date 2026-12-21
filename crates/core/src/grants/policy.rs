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

/// Server-built inventory. A test must use the same user/device relationship
/// as a live request. It cannot confer authority or test another tenant.
pub struct Inventory {
    pub users: BTreeSet<ObjectId>,
    pub owners: BTreeMap<ObjectId, ObjectId>,
    pub contained: BTreeSet<ObjectId>,
}

impl Policy {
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
            if g.src.is_empty()
                || g.dst.is_empty()
                || g.app.is_empty()
                || g.src.len() + g.dst.len() + g.src_posture.len() > 512
                || !g.src.iter().all(|s| {
                    known_device(s)
                        || self.groups.contains_key(s)
                        || selector_id(s, "user:").is_some_and(|id| inv.users.contains(&id))
                })
                || !g
                    .dst
                    .iter()
                    .all(|s| s == "autogroup:devices" || known_device(s))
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

    fn source_matches(&self, g: &Grant, actor: ObjectId, source: ObjectId, tagged: bool) -> bool {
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

    pub fn can_pair(&self, actor: ObjectId, source: ObjectId) -> bool {
        !self.tags.values().any(|devices| devices.contains(&source))
            && self
                .grants
                .iter()
                .any(|g| self.source_matches(g, actor, source, false))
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

    // A foreign target is never matched against a local device or tag.
    // Only an explicit all-device rule can authorize a linked scope.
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
        let dst_device = destination.map(|id| format!("device:{id}"));
        for (index, rule) in self.grants.iter().enumerate() {
            if self.source_matches(rule, actor, source, tagged)
                && (rule.dst.contains("autogroup:devices")
                    || destination.is_some_and(|id| {
                        rule.dst
                            .iter()
                            .any(|s| Some(s) == dst_device.as_ref() || self.matches_tag(s, id))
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
