// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use meshharbor_mod_fleet::hub::Hub;
use meshharbor_remote_control::{
    audit::AuditSink,
    models::OsKind,
    signaling::{CloseReason, ServerMsg},
};

fn peer(
    hub: &Hub,
    device: ObjectId,
    tenant: ObjectId,
    owner: ObjectId,
) -> (AgentCtx, tokio::sync::mpsc::Receiver<ServerMsg>) {
    let (tx, _, rx) = hub.register_agent(device, tenant, owner, OsKind::Linux, 1, false, false);
    let ctx = AgentCtx {
        agent_id: device,
        tenant_id: tenant,
        owner_user_id: owner,
        conn_id: ObjectId::new().to_hex(),
        os: OsKind::Linux,
        tx,
        agent_version: "fixture".into(),
        dialed_tid: None,
        conn_established_ms: 0,
        resume: Default::default(),
    };
    hub.set_agent_live_public_ip(device, &ctx.conn_id, None);
    hub.bind_control_connection(&ctx);
    hub.set_agent_ssh_support(device, true);
    (ctx, rx)
}

#[tokio::test]
async fn registration_reuses_expired_capacity_and_never_reopens_expired_work() {
    let (audit, _rx) = AuditSink::channel_for_tests();
    let hub = Hub::new(audit, None);
    let (ctx, _inbox) = peer(&hub, ObjectId::new(), ObjectId::new(), ObjectId::new());
    let broker = Arc::new(Broker::default());
    let fixture = || {
        Parent::fixture(
            &ctx,
            hub.control_connection(ctx.agent_id, ctx.tenant_id).unwrap(),
        )
    };
    let mut hold = Vec::new();
    let first = fixture();
    let grant = first.grant.clone();
    let (_, first) = broker.register(first).unwrap();
    broker.activity(&ctx, &grant, true);
    let work = broker.candidate(&first.key).await.unwrap();
    broker
        .start(first.key, work.clone(), "fixture".into(), 60)
        .unwrap();
    for _ in 1..LIMIT {
        hold.push(broker.register(fixture()).unwrap());
    }
    assert!(broker.register(fixture()).is_none());
    {
        let s = broker.lock().unwrap();
        s.parents[&first.key]
            .open
            .send_replace(Some(Instant::now() - Duration::from_millis(1)));
    }
    // No further activity and the original registration is still held.
    let newest = broker.register(fixture()).unwrap();
    assert!(!work.active());
    assert!(broker.lock().unwrap().requests.is_empty());
    broker.activity(&ctx, &grant, true);
    assert!(broker.candidate(&first.key).await.is_err());
    assert!(broker.register(fixture()).is_none());
    // Unopened grants have a bounded TTL too.
    broker
        .lock()
        .unwrap()
        .parents
        .get_mut(&newest.1.key)
        .unwrap()
        .open_by = Instant::now();
    let _last = broker.register(fixture()).unwrap();
    assert!(!broker.lock().unwrap().parents.contains_key(&newest.1.key));
    broker.disconnect(&ctx);
    assert!(broker.lock().unwrap().parents.is_empty());
}

#[tokio::test]
async fn replacing_the_device_between_approval_and_dispatch_cannot_retarget_any_frame() {
    let (audit, _rx) = AuditSink::channel_for_tests();
    let hub = Hub::new(audit, None);
    let (device, tenant, owner) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    let (old, mut first) = peer(&hub, device, tenant, owner);
    let approved = hub.control_connection(device, tenant).unwrap();
    let msg = || ServerMsg::TunnelTerminate {
        session_id: ObjectId::new(),
        reason: CloseReason::IoError,
    };
    approved.send(&hub, msg()).unwrap();
    assert!(matches!(
        first.try_recv(),
        Ok(ServerMsg::TunnelTerminate { .. })
    ));
    assert!(approved.matches(&old));
    let (new, mut second) = peer(&hub, device, tenant, owner);
    let current = hub.control_connection(device, tenant).unwrap();
    // Late teardown of the displaced registration cannot unbind its successor.
    hub.unbind_control_connection(&old);
    assert!(!approved.current(&hub));
    assert!(!approved.matches(&new));
    assert!(!approved.matches(&AgentCtx {
        tx: new.tx.clone(),
        ..old.clone()
    }));
    assert!(approved.send(&hub, msg()).is_err());
    assert!(
        hub.push_ssh_grant_on(device, tenant, msg(), Some(&approved))
            .is_err()
    );
    assert!(second.try_recv().is_err());
    assert!(current.current(&hub));
    current.send(&hub, msg()).unwrap();
    assert!(matches!(
        second.try_recv(),
        Ok(ServerMsg::TunnelTerminate { .. })
    ));
    let broker = Arc::new(Broker::default());
    let (_, held) = broker.register(Parent::fixture(&new, current)).unwrap();
    broker.disconnect(&old);
    assert!(broker.lock().unwrap().parents.contains_key(&held.key));
    broker.disconnect(&new);
    assert!(!broker.lock().unwrap().parents.contains_key(&held.key));
}
