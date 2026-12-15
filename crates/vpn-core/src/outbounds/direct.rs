//! Protected Direct TCP/UDP outbound (bypasses VPN via [`SocketBinder`]).

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use parking_lot::RwLock;
use tokio::net::UdpSocket;

use crate::outbounds::{Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps};
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, connect_tcp_host_protected, connect_tcp_protected,
    resolve_host_protected, unspecified_for,
};
use crate::types::SharedSocketBinder;

pub struct DirectOutbound {
    binder: SharedSocketBinder,
    domestic_dns: RwLock<Vec<String>>,
}

impl DirectOutbound {
    pub fn new(binder: SharedSocketBinder, domestic_dns: Vec<String>) -> Self {
        Self {
            binder,
            domestic_dns: RwLock::new(domestic_dns),
        }
    }

    pub fn set_domestic_dns(&self, dns: Vec<String>) {
        *self.domestic_dns.write() = dns;
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn name(&self) -> &str {
        "DIRECT"
    }

    fn kind(&self) -> &'static str {
        "direct"
    }

    fn capabilities(&self) -> TransportCaps {
        TransportCaps {
            tcp: true,
            udp: true,
            domain_dst: true,
            ipv4: true,
            ipv6: true,
            max_udp_payload: 1472,
            half_close: true,
            native_l3: false,
        }
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let stream = match target {
            TargetAddr::Socket(sa) => {
                connect_tcp_protected(*sa, &self.binder, DEFAULT_DIAL_TIMEOUT).await?
            }
            TargetAddr::Domain(host, port) => {
                let dns = self.domestic_dns.read().clone();
                connect_tcp_host_protected(
                    host,
                    *port,
                    &dns,
                    &self.binder,
                    DEFAULT_DIAL_TIMEOUT,
                    true,
                )
                .await?
            }
        };
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        let bind_addr = match target {
            TargetAddr::Socket(sa) => unspecified_for(*sa),
            TargetAddr::Domain(_, _) => {
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            }
        };
        let sock = Arc::new(bind_udp_protected(bind_addr, &self.binder)?);
        Ok(Box::new(DirectUdpSocket {
            sock,
            binder: Arc::clone(&self.binder),
            domestic_dns: self.domestic_dns.read().clone(),
        }))
    }
}

struct DirectUdpSocket {
    sock: Arc<UdpSocket>,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
}

#[async_trait]
impl OutboundUdpSocket for DirectUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let dst = match target {
            TargetAddr::Socket(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                let addrs = resolve_host_protected(
                    host,
                    *port,
                    &self.domestic_dns,
                    &self.binder,
                    true,
                )
                .await?;
                *addrs
                    .first()
                    .ok_or_else(|| anyhow!("no resolved IP for direct UDP target {host}:{port}"))?
            }
        };
        let n = self.sock.send_to(payload, dst).await?;
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (n, src) = self.sock.recv_from(buf).await?;
        Ok((n, TargetAddr::Socket(src)))
    }
}
