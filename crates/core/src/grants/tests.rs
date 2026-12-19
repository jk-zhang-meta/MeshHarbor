// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use meshharbor_remote_control::permissions::Permissions as P;
use serde_json::json;

fn policy(data: serde_json::Value) -> Policy {
    serde_json::from_value(data).unwrap()
}

#[test]
fn same_owner_does_not_grant_reverse_or_lateral_access() {
    let owner = ObjectId::new();
    let other = ObjectId::new();
    let devices = (0..30).map(|_| ObjectId::new()).collect::<Vec<_>>();
    let p = policy(json!({
        "groups":{"group:operators":[owner]},
        "tags":{"tag:relay":devices[7..15]},
        "postures":{"posture:personal":{"devices":devices[..7]}},
        "grants":[{"src":["group:operators"], "src_posture":["posture:personal"],
                   "dst":["autogroup:devices"],"app":["manage","share","files","ssh",
                              "desktop_view","desktop_control","clipboard","exec"]}],
        "tests":[]
    }));
    use Capability::*;
    for (i, &source) in devices.iter().enumerate() {
        assert_eq!(p.can_pair(owner, source), i < 7);
        for &dst in &devices {
            for actor in [owner, other] {
                let a = p.evaluate(actor, source, dst, 17, |_, _| {});
                assert_eq!(a.revision(), Some(17));
                for cap in [
                    Manage,
                    Share,
                    Files,
                    Ssh,
                    DesktopView,
                    DesktopControl,
                    Clipboard,
                    Exec,
                ] {
                    assert_eq!(
                        a.allows(cap),
                        actor == owner && i < 7,
                        "{cap:?} for device {i}"
                    );
                }
            }
        }
    }
    assert!(!p.can_pair(owner, ObjectId::new()));
}

#[test]
fn additive_rules_require_each_posture_and_tagged_sources_do_not_inherit_the_owner() {
    let (u, a, b, c) = (
        ObjectId::new(),
        ObjectId::new(),
        ObjectId::new(),
        ObjectId::new(),
    );
    let p = policy(json!({
        "groups": {"group:ops":[u]},
        "tags":{"tag:service":[c]},
        "postures":{"posture:approved":{"devices":[a,b,c]}, "posture:local":{"devices":[a,c]}},
        "grants":[
            {"src":["group:ops"],"dst":["tag:service"],"src_posture":["posture:approved","posture:local"],"app":["desktop_control","clipboard"]},
            {"src":[format!("device:{a}")],"dst":[format!("device:{c}")],"app":["desktop_view"]},
            {"src":[format!("user:{u}")],"dst":["autogroup:devices"],"app":["files"]},
            {"src":["tag:service"],"dst":[format!("device:{b}")],"app":["ssh"]}
        ],
        "tests":[]
    }));
    let get = |s, d| p.evaluate(u, s, d, 2, |_, _| {});
    let session = P::VIEW | P::INPUT | P::CLIPBOARD | P::FILES;
    assert!(get(a, c).permits_session(session));
    assert!(!get(a, c).permits_session(P::empty()));
    assert!(!get(a, b).permits_session(session));
    assert!(!get(b, c).allows(Capability::DesktopControl));
    assert!(get(b, c).permits_session(P::FILES));
    assert!(!p.can_pair(u, c));
    assert!(!get(c, c).allows(Capability::DesktopControl));
    assert!(!get(c, b).allows(Capability::Files));
    assert!(get(c, b).allows(Capability::Ssh));
    assert!(!get(c, a).allows(Capability::Ssh));
}

#[test]
fn control_and_clipboard_require_view_and_assertions_use_live_inventory() {
    let (u, a, b) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    let mut inv = Inventory {
        users: [u].into(),
        owners: [(a, u), (b, u)].into(),
        contained: Default::default(),
    };
    let mut data = json!({
        "groups":{}, "tags":{}, "postures":{},
        "grants":[{"src":[format!("device:{a}")],"dst":["autogroup:devices"],"app":["desktop_control","clipboard"]}],
        "tests":[
            {"user_id":u,"device_id":a,"target_id":b,"app":"clipboard","allow":true},
            {"user_id":u,"device_id":null,"target_id":b,"app":"clipboard","allow":false}
        ]
    });
    let p = policy(data.clone());
    let check = p.validate(&inv).unwrap();
    assert!(check.passed);
    assert_eq!(check.results[0].matched, [1]);
    let a_to_b = p.evaluate(u, a, b, 1, |_, _| {});
    for request in [
        P::INPUT,
        P::PRIVACY,
        P::CLIPBOARD,
        P::AUDIO,
        P::RECORD,
        P::FILES,
    ] {
        assert!(!a_to_b.permits_session(request));
    }
    inv.contained.insert(a);
    assert!(!p.validate(&inv).unwrap().passed);
    inv.owners.remove(&b);
    assert!(p.validate(&inv).is_err());
    data["tests"] = json!([]);
    data["grants"][0]["src"] = json!(["group:missing"]);
    assert!(policy(data.clone()).validate(&inv).is_err());
    data["grants"][0]["any_source"] = json!(true);
    assert!(serde_json::from_value::<Policy>(data).is_err());
}
