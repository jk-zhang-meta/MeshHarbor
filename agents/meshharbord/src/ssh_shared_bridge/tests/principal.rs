// SPDX-License-Identifier: MPL-2.0
//! Real authenticated shared streams must obey administrative stops issued
//! for the recipient ID even when their human-readable callers differ.
use super::*;
use crate::ssh::revoke_classic_sessions;
use meshharbor_remote_control::signaling::ReturnContext;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_ssh_principal_stop_before_and_after_authentication() {
    for returning in [false, true] {
        for already_open in [false, true] {
            tokio::time::timeout(Duration::from_secs(8), check(returning, already_open))
                .await
                .expect("recipient stop deadline");
        }
    }
}

async fn check(returning: bool, already_open: bool) {
    let mut cfg = crate::config::test_fixture();
    let device = ObjectId::new();
    let actor = ObjectId::new();
    cfg.agent_id = device.to_hex();
    cfg.tenant_id = ObjectId::new().to_hex();
    cfg.server_url = "https://work.test/embedded/".into();
    cfg.ssh_enabled = true;
    cfg.ssh_host_key = Some(crate::ssh::generate_host_key().unwrap());
    let expected = PrivateKey::from_openssh(cfg.ssh_host_key.as_deref().unwrap())
        .unwrap()
        .public_key()
        .clone();
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[82u8; 32]));
    let grant = ObjectId::new();
    let sid = ObjectId::new();
    let setup = SharedSshSetup {
        device_id: device,
        owner_user_id: if returning { actor } else { ObjectId::new() },
        recipient_user_id: actor,
        shared_lease: SharedSessionLease {
            grant_id: grant,
            lease_epoch: "11111111-1111-4111-8111-111111111111".into(),
            account: None,
        },
        ssh_grant_id: ObjectId::new().to_hex(),
        public_key: key.public_key().to_openssh().unwrap(),
        caller: if returning {
            format!("recipient {actor} / return SSH {grant} / user nobody")
        } else {
            format!("approved recipient {actor} / share {grant}")
        },
        account_mode: SshAccountMode::Named,
        account: Some("nobody".into()),
        consent_mode: Some(ConsentMode::Auto),
        expires_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60_000,
        session_secs: 60,
        return_context: (!returning).then(|| ReturnContext("bb".repeat(32))),
    };
    let root = tempfile::tempdir().unwrap();
    let services = crate::ssh::SessionServices {
        power_activity: None,
        asker: crate::ssh::Asker::Here {
            broker: crate::consent::ConsentBroker::new(
                crate::consent::Mode::AutoGrant,
                root.path().to_owned(),
            )
            .unwrap(),
            indicator: crate::indicator::ViewerIndicator::disabled(),
        },
        activity: None,
        lifecycle: None,
    };
    let (work, _rx) = mpsc::channel(16);
    let mut slots = SharedSshTargets::default();
    let org = cfg.org_runtime_key();
    revoke_classic_sessions(&org, "org", None, None, Some("agent_access_changed"));
    assert!(slots.note(
        sid,
        setup,
        &cfg,
        services,
        &crate::ssh::ReturnWorkOutbox::new(&work)
    ));
    let target = slots.entries.get_mut(&sid).unwrap();
    let socket = target
        .stream
        .take()
        .unwrap()
        .socket_pair(target.cancel.clone())
        .await
        .unwrap();
    let mut client = russh::client::connect_stream(
        Arc::new(russh::client::Config::default()),
        socket,
        Client { expected },
    )
    .await
    .unwrap();
    let hash = client.best_supported_rsa_hash().await.unwrap().flatten();
    let stop = |user: ObjectId| {
        revoke_classic_sessions(&org, "principal", Some(&user.to_hex()), None, None)
    };
    if !already_open {
        assert_eq!(stop(actor), 0);
    }
    let auth = client
        .authenticate_publickey(
            "meshharbor",
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
        )
        .await;
    if !already_open {
        assert!(!auth.is_ok_and(|a| a.success()));
        return;
    }
    assert!(auth.unwrap().success());
    assert_eq!(stop(ObjectId::new()), 0);
    let mut channel = client
        .channel_open_session()
        .await
        .expect("unrelated principal must not disconnect");
    assert_eq!(stop(actor), 1);
    while let Some(msg) = channel.wait().await {
        if matches!(msg, russh::ChannelMsg::Close | russh::ChannelMsg::Eof) {
            break;
        }
    }
    assert!(client.channel_open_session().await.is_err());
}
