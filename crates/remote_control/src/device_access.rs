// SPDX-License-Identifier: MPL-2.0
//! Capabilities selected by the person accepting a device invitation.
//! Missing bits never grant access. This is a ceiling, not a service switch.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "DeviceAccessFeaturesWire")]
pub struct DeviceAccessFeatures {
    pub desktop_view: bool,
    pub desktop_control: bool,
    pub clipboard: bool,
    pub files: bool,
    pub ssh: bool,
    pub exec: bool,
    pub network: bool,
}

/// Wire/DB deserialization shim: keeps `deny_unknown_fields` for strict validation
/// while accepting & discarding legacy `"rdp"` flags from existing MongoDB
/// `device_invites` documents and older clients during rolling upgrades.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DeviceAccessFeaturesWire {
    desktop_view: bool,
    desktop_control: bool,
    clipboard: bool,
    files: bool,
    ssh: bool,
    exec: bool,
    #[serde(rename = "rdp")]
    _legacy_rdp: bool,
    network: bool,
}

impl From<DeviceAccessFeaturesWire> for DeviceAccessFeatures {
    fn from(w: DeviceAccessFeaturesWire) -> Self {
        Self {
            desktop_view: w.desktop_view,
            desktop_control: w.desktop_control,
            clipboard: w.clipboard,
            files: w.files,
            ssh: w.ssh,
            exec: w.exec,
            network: w.network,
        }
    }
}

impl DeviceAccessFeatures {
    pub const fn none() -> Self {
        Self {
            desktop_view: false,
            desktop_control: false,
            clipboard: false,
            files: false,
            ssh: false,
            exec: false,
            network: false,
        }
    }

    pub const fn all() -> Self {
        Self {
            desktop_view: true,
            desktop_control: true,
            clipboard: true,
            files: true,
            ssh: true,
            exec: true,
            network: true,
        }
    }

    pub const fn valid(self) -> bool {
        self.desktop_view || (!self.desktop_control && !self.clipboard)
    }

    pub fn permits_session(self, requested: crate::permissions::Permissions) -> bool {
        use crate::permissions::Permissions as P;
        (!requested.intersects(P::VIEW | P::AUDIO | P::RECORD) || self.desktop_view)
            && (!requested.intersects(P::INPUT | P::PRIVACY) || self.desktop_control)
            && (!requested.contains(P::CLIPBOARD) || self.clipboard)
            && (!requested.contains(P::FILES) || self.files)
    }

    pub const fn allows(self, feature: DeviceAccessFeature) -> bool {
        match feature {
            DeviceAccessFeature::DesktopView => self.desktop_view,
            DeviceAccessFeature::DesktopControl => self.desktop_control,
            DeviceAccessFeature::Clipboard => self.clipboard,
            DeviceAccessFeature::Files => self.files,
            DeviceAccessFeature::Ssh => self.ssh,
            DeviceAccessFeature::Exec => self.exec,
            DeviceAccessFeature::Network => self.network,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAccessFeature {
    DesktopView,
    DesktopControl,
    Clipboard,
    Files,
    Ssh,
    Exec,
    Network,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_feature_is_an_independent_allow_and_deny() {
        let fields = [
            "desktop_view",
            "desktop_control",
            "clipboard",
            "files",
            "ssh",
            "exec",
            "network",
        ];
        let features = [
            DeviceAccessFeature::DesktopView,
            DeviceAccessFeature::DesktopControl,
            DeviceAccessFeature::Clipboard,
            DeviceAccessFeature::Files,
            DeviceAccessFeature::Ssh,
            DeviceAccessFeature::Exec,
            DeviceAccessFeature::Network,
        ];
        for (index, field) in fields.iter().enumerate() {
            let mut value = serde_json::to_value(DeviceAccessFeatures::none()).unwrap();
            value[*field] = serde_json::json!(true);
            let selected: DeviceAccessFeatures = serde_json::from_value(value).unwrap();
            for (other, feature) in features.iter().enumerate() {
                assert_eq!(
                    selected.allows(*feature),
                    index == other,
                    "{field} vs {feature:?}"
                );
                assert!(DeviceAccessFeatures::all().allows(*feature));
                assert!(!DeviceAccessFeatures::none().allows(*feature));
            }
        }
    }

    #[test]
    fn partial_selection_never_grants_unspecified_features() {
        let selected: DeviceAccessFeatures = serde_json::from_str(r#"{"ssh":true}"#).unwrap();
        assert!(selected.ssh);
        assert!(!selected.exec && !selected.files && !selected.network);
        assert_eq!(
            serde_json::from_str::<DeviceAccessFeatures>("{}").unwrap(),
            DeviceAccessFeatures::none()
        );
        assert!(
            serde_json::from_str::<DeviceAccessFeatures>(r#"{"ssh":true,"admin":true}"#).is_err()
        );
    }

    #[test]
    fn legacy_rdp_field_is_ignored_without_granting_anything() {
        let from_json: DeviceAccessFeatures =
            serde_json::from_str(r#"{"ssh":true,"rdp":true}"#).unwrap();
        assert_eq!(
            from_json,
            DeviceAccessFeatures {
                ssh: true,
                ..DeviceAccessFeatures::none()
            }
        );
        assert!(!from_json.network);
        assert_eq!(
            serde_json::from_str::<DeviceAccessFeatures>(r#"{"rdp":true}"#).unwrap(),
            DeviceAccessFeatures::none()
        );
        assert_eq!(
            serde_json::from_str::<DeviceAccessFeatures>(r#"{"rdp":false}"#).unwrap(),
            DeviceAccessFeatures::none()
        );
        assert!(
            serde_json::to_value(from_json)
                .unwrap()
                .get("rdp")
                .is_none()
        );

        let doc = serde_json::json!({ "desktop_view": true, "rdp": true });
        let from_stored: DeviceAccessFeatures = serde_json::from_value(doc).unwrap();
        assert_eq!(
            from_stored,
            DeviceAccessFeatures {
                desktop_view: true,
                ..DeviceAccessFeatures::none()
            }
        );
        assert!(!from_stored.network);
    }
    #[test]
    fn control_and_clipboard_require_view() {
        assert!(DeviceAccessFeatures::all().valid());
        assert!(DeviceAccessFeatures::none().valid());
        assert!(
            !DeviceAccessFeatures {
                desktop_control: true,
                ..DeviceAccessFeatures::none()
            }
            .valid()
        );
        assert!(
            !DeviceAccessFeatures {
                clipboard: true,
                ..DeviceAccessFeatures::none()
            }
            .valid()
        );
    }
}

/// One host-selected grant; identity and capabilities must stay paired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFeatureGrant {
    #[serde(default)]
    pub access_until_ms: Option<u64>,
    pub inviter_user_id: meshharbor_id::ObjectId,
    pub allow_role_ids: Vec<meshharbor_id::ObjectId>,
    pub features: Option<DeviceAccessFeatures>,
}
