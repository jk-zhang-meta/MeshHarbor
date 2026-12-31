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

#[test]
fn three_tier_one_way_hierarchy_matrix_enforces_same_and_downward_only() {
    use Capability::*;
    let owner = ObjectId::new();
    let m1 = ObjectId::new();
    let m2 = ObjectId::new();
    let s1 = ObjectId::new();
    let s2 = ObjectId::new();
    let i1 = ObjectId::new();

    let mgmt_set = std::collections::BTreeSet::from([m1, m2]);
    let p = Policy::three_tier_for_management_devices(&mgmt_set);

    // Extracted management devices match exact configured set.
    assert_eq!(p.management_devices(), mgmt_set);

    // Validate against live inventory (with i1 in `contained`, modeling an invited/guest device).
    let inv = Inventory {
        users: [owner].into(),
        owners: [(m1, owner), (m2, owner), (s1, owner), (s2, owner), (i1, owner)].into(),
        contained: [i1].into(),
    };
    assert!(p.validate(&inv).unwrap().passed);

    // Only management devices may pair a browser or satisfy Manage.
    assert!(p.can_pair(owner, m1));
    assert!(p.can_pair(owner, m2));
    assert!(!p.can_pair(owner, s1));
    assert!(!p.can_pair(owner, s2));
    assert!(!p.can_pair(owner, i1));

    let all_caps = [
        Ssh,
        Exec,
        Files,
        DesktopView,
        DesktopControl,
        Clipboard,
        Manage,
        Share,
    ];
    let app_caps = [Ssh, Exec, Files, DesktopView, DesktopControl, Clipboard];

    // 1. management <-> management: ALLOW ALL
    for (src, dst) in [(m1, m2), (m2, m1), (m1, m1)] {
        let a = p.evaluate(owner, src, dst, 3, |_, _| {});
        for cap in all_caps {
            assert!(a.allows(cap), "management -> management must allow {cap:?}");
        }
    }

    // 2. management -> standard / invited: ALLOW ALL
    for dst in [s1, s2, i1] {
        let a = p.evaluate(owner, m1, dst, 3, |_, _| {});
        for cap in all_caps {
            assert!(a.allows(cap), "management -> {dst} must allow {cap:?}");
        }
    }

    // 3. standard <-> standard & standard -> invited: ALLOW application caps, NEVER Manage/Share
    for (src, dst) in [(s1, s2), (s2, s1), (s1, i1), (s2, i1)] {
        let a = p.evaluate(owner, src, dst, 3, |_, _| {});
        for cap in app_caps {
            assert!(a.allows(cap), "standard -> standard/invited must allow {cap:?}");
        }
        assert!(!a.allows(Manage), "standard must NEVER get Manage");
        assert!(!a.allows(Share), "standard must NEVER get Share");
        assert!(a.permits_session(P::VIEW | P::INPUT | P::FILES | P::AUDIO | P::CLIPBOARD));
    }

    // 4. standard -> management: STRICTLY BLOCKED across EVERY capability!
    for (src, dst) in [(s1, m1), (s1, m2), (s2, m1), (s2, m2)] {
        let a = p.evaluate(owner, src, dst, 3, |_, _| {});
        for cap in all_caps {
            assert!(
                !a.allows(cap),
                "standard -> management MUST DENY {cap:?}"
            );
        }
        assert!(!a.permits_session(P::VIEW));
        assert!(!a.permits_session(P::FILES));
    }

    // 5. standard -> wildcard (None, e.g. cross-tenant / Manage): STRICTLY BLOCKED!
    let std_wild = p.decide(owner, s1, None, 3, |_, _| {});
    for cap in all_caps {
        assert!(!std_wild.allows(cap), "standard -> wildcard MUST DENY {cap:?}");
    }
    // management -> wildcard (None): ALLOWED!
    let mgmt_wild = p.decide(owner, m1, None, 3, |_, _| {});
    assert!(mgmt_wild.allows(Manage));
    assert!(mgmt_wild.allows(Exec));
    assert!(mgmt_wild.allows(Ssh));
    assert!(mgmt_wild.allows(Files));

    // 6. invited (contained) -> management or standard: STRICTLY BLOCKED by inventory/containment!
    let mut p_with_tests = Policy::three_tier_for_management_devices(&mgmt_set);
    p_with_tests.tests = vec![
        policy::Assertion {
            user_id: owner,
            device_id: Some(i1),
            target_id: m1,
            app: Exec,
            allow: false,
        },
        policy::Assertion {
            user_id: owner,
            device_id: Some(i1),
            target_id: s1,
            app: Ssh,
            allow: false,
        },
        policy::Assertion {
            user_id: owner,
            device_id: Some(s1),
            target_id: m1,
            app: Files,
            allow: false,
        },
        policy::Assertion {
            user_id: owner,
            device_id: Some(s1),
            target_id: s2,
            app: Files,
            allow: true,
        },
        policy::Assertion {
            user_id: owner,
            device_id: Some(m1),
            target_id: s1,
            app: Manage,
            allow: true,
        },
    ];
    let check = p_with_tests.validate(&inv).unwrap();
    assert!(check.passed, "3-tier assertions must all pass: {:?}", check.results);

    // 7. Newly enrolled standard device s_new works automatically without policy edits,
    //    and is still blocked from reaching m1/m2!
    let s_new = ObjectId::new();
    assert!(p.evaluate(owner, s_new, s1, 3, |_, _| {}).allows(Exec));
    assert!(p.evaluate(owner, s1, s_new, 3, |_, _| {}).allows(Files));
    assert!(!p.evaluate(owner, s_new, m1, 3, |_, _| {}).allows(Exec));
    assert!(!p.evaluate(owner, s_new, m2, 3, |_, _| {}).allows(Files));
    assert!(p.evaluate(owner, m1, s_new, 3, |_, _| {}).allows(Manage));

    // 8. Validate refuses any attempt to grant Manage/Share or autogroup:devices to autogroup:standard!
    let bad_manage = policy(json!({
        "groups": {}, "tags": {}, "postures": {},
        "grants": [{
            "src": ["autogroup:standard"],
            "dst": ["autogroup:non_management"],
            "app": ["manage"]
        }],
        "tests": []
    }));
    assert!(bad_manage.validate(&inv).is_err());

    let bad_dst = policy(json!({
        "groups": {}, "tags": {}, "postures": {},
        "grants": [{
            "src": ["autogroup:standard"],
            "dst": ["autogroup:devices"],
            "app": ["exec"]
        }],
        "tests": []
    }));
    assert!(bad_dst.validate(&inv).is_err());

    // 9. Unpaired browser on an ordinary 3-tier account gets standard-tier
    //    application access ONLY against non-management targets, NEVER against
    //    management devices and NEVER Manage/Share. Strict custom ACLs (no
    //    `autogroup:standard`) keep `has_unpaired_standard_tier() == false`.
    assert!(p.has_unpaired_standard_tier());
    let unpaired_to_std = p.evaluate_unpaired_standard(s1, 3);
    for cap in app_caps {
        assert!(
            unpaired_to_std.allows(cap),
            "unpaired browser -> standard must allow {cap:?}"
        );
    }
    assert!(!unpaired_to_std.allows(Manage));
    assert!(!unpaired_to_std.allows(Share));
    let unpaired_to_invited = p.evaluate_unpaired_standard(i1, 3);
    assert!(unpaired_to_invited.allows(Exec));
    assert!(!unpaired_to_invited.allows(Manage));
    for mgmt in [m1, m2] {
        let unpaired_to_mgmt = p.evaluate_unpaired_standard(mgmt, 3);
        for cap in all_caps {
            assert!(
                !unpaired_to_mgmt.allows(cap),
                "unpaired browser -> management MUST DENY {cap:?}"
            );
        }
    }
    let strict_custom = policy(json!({
        "groups": {}, "tags": {}, "postures": {},
        "grants": [{
            "src": [format!("device:{m1}")],
            "dst": ["autogroup:devices"],
            "app": ["manage", "exec"]
        }],
        "tests": []
    }));
    assert!(!strict_custom.has_unpaired_standard_tier());
}
