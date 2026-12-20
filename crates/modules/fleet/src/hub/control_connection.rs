// SPDX-License-Identifier: AGPL-3.0-only
//! Session-specific traffic must not follow a device across reconnects.
//! The connection id and sender come from one authenticated AgentCtx. The
//! public IP observation can change before a replacement registers, so the
//! observation by itself is not proof of the current connection.
use super::{ConnectedAgent, Error, Hub, ObjectId, Result, ServerMsg};
use meshharbor_core::AgentCtx;
use tokio::sync::mpsc::WeakSender;

#[derive(Clone)]
pub struct ControlConnection {
    device: ObjectId,
    tenant: ObjectId,
    id: String,
    tx: WeakSender<ServerMsg>,
}

impl ControlConnection {
    pub fn matches(&self, ctx: &AgentCtx) -> bool {
        self.device == ctx.agent_id
            && self.tenant == ctx.tenant_id
            && self.id == ctx.conn_id
            && self.tx.upgrade().is_some_and(|tx| tx.same_channel(&ctx.tx))
    }

    fn registered(&self, hub: &Hub, entry: &ConnectedAgent) -> bool {
        self.device == entry.agent_id
            && self.tenant == entry.tenant_id
            && entry.control_id.as_ref() == Some(&self.id)
            && self
                .tx
                .upgrade()
                .is_some_and(|tx| tx.same_channel(&entry.tx))
            && !entry.tx.is_closed()
            && hub.agent_live_conn_id(self.device).as_ref() == Some(&self.id)
    }

    pub fn current(&self, hub: &Hub) -> bool {
        hub.inner
            .agents
            .get(&self.device)
            .is_some_and(|entry| self.registered(hub, &entry))
    }

    /// Hold the registration guard through the non-blocking enqueue.
    pub fn send(&self, hub: &Hub, msg: ServerMsg) -> Result<()> {
        let entry = hub
            .inner
            .agents
            .get(&self.device)
            .filter(|a| self.registered(hub, a))
            .ok_or_else(|| Error::AgentOffline(self.device.to_hex()))?;
        Hub::try_on_channel(self.device, &entry.tx, msg)
    }
}

impl Hub {
    pub fn bind_control_connection(&self, ctx: &AgentCtx) {
        if !ctx.conn_id.is_empty()
            && let Some(mut entry) = self.inner.agents.get_mut(&ctx.agent_id)
            && entry.tenant_id == ctx.tenant_id
            && entry.owner_user_id == ctx.owner_user_id
            && entry.tx.same_channel(&ctx.tx)
            && entry.control_id.is_none()
        {
            entry.control_id = Some(ctx.conn_id.clone());
        }
    }

    pub fn unbind_control_connection(&self, ctx: &AgentCtx) {
        if let Some(mut entry) = self.inner.agents.get_mut(&ctx.agent_id)
            && entry.control_id.as_ref() == Some(&ctx.conn_id)
            && entry.tx.same_channel(&ctx.tx)
        {
            entry.control_id = None;
        }
    }

    pub fn control_connection(
        &self,
        device: ObjectId,
        tenant: ObjectId,
    ) -> Option<ControlConnection> {
        let entry = self.inner.agents.get(&device)?;
        let connection = ControlConnection {
            device,
            tenant,
            id: entry.control_id.clone()?,
            tx: entry.tx.downgrade(),
        };
        connection.registered(self, &entry).then_some(connection)
    }

    /// Check the tenant, optional work connection and capabilities on the
    /// same registration as the outbound queue, including legacy callers.
    pub fn push_ssh_grant_on(
        &self,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        msg: ServerMsg,
        expected: Option<&ControlConnection>,
    ) -> Result<bool> {
        let entry = self
            .inner
            .agents
            .get(&agent_id)
            .filter(|a| a.tenant_id == tenant_id && expected.is_none_or(|c| c.registered(self, a)))
            .ok_or_else(|| Error::AgentOffline(agent_id.to_hex()))?;
        if !entry.supports_ssh {
            return Err(Error::ExecUnsupported(agent_id.to_hex()));
        }
        Self::try_on_channel(agent_id, &entry.tx, msg)?;
        Ok(entry.supports_ssh_grant_ack)
    }
}
