use crate::ifaces::{Interface, Kind, NextHop};

use std::ffi::CStr;
use std::io::Error;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

unsafe fn sockaddr_to_netsa(sa: *const libc::sockaddr) -> Option<SocketAddr> {
    if sa.is_null() {
        return None;
    }
    match (*sa).sa_family as libc::c_int {
        libc::AF_INET => {
            let sin = &*(sa as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            let sin6 = &*(sa as *const libc::sockaddr_in6);
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

unsafe fn sockaddr_kind(sa: *const libc::sockaddr) -> Option<Kind> {
    if sa.is_null() {
        return None;
    }
    match (*sa).sa_family as libc::c_int {
        libc::AF_INET => Some(Kind::Ipv4),
        libc::AF_INET6 => Some(Kind::Ipv6),
        #[cfg(any(
            target_os = "android",
            target_os = "linux",
            target_os = "illumos",
            target_os = "fuchsia",
            target_os = "solaris"
        ))]
        libc::AF_PACKET => Some(Kind::Packet),
        #[cfg(any(
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "ios",
            target_os = "macos",
            target_os = "illumos",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        libc::AF_LINK => Some(Kind::Link),
        _ => None,
    }
}

/// Query the local system for all interface addresses using `libc::getifaddrs`
/// (avoids `nix/socket` which breaks on `aarch64-apple-ios` with `libc >= 0.2.155`).
pub fn ifaces() -> Result<Vec<Interface>, Error> {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return Err(Error::last_os_error());
    }

    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }
    let _guard = Guard(addrs);

    let mut ret = Vec::new();
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        let Some(kind) = (unsafe { sockaddr_kind(ifa.ifa_addr) }) else {
            continue;
        };
        if ifa.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let addr = unsafe { sockaddr_to_netsa(ifa.ifa_addr) };
        let mask = unsafe { sockaddr_to_netsa(ifa.ifa_netmask) };

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let hop = {
            let flags = ifa.ifa_flags as libc::c_int;
            if (flags & libc::IFF_POINTOPOINT) != 0 {
                unsafe { sockaddr_to_netsa(ifa.ifa_ifu) }.map(NextHop::Destination)
            } else if (flags & libc::IFF_BROADCAST) != 0 {
                unsafe { sockaddr_to_netsa(ifa.ifa_ifu) }.map(NextHop::Broadcast)
            } else {
                None
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let hop = {
            let flags = ifa.ifa_flags as libc::c_int;
            if (flags & libc::IFF_POINTOPOINT) != 0 {
                unsafe { sockaddr_to_netsa(ifa.ifa_dstaddr) }.map(NextHop::Destination)
            } else if (flags & libc::IFF_BROADCAST) != 0 {
                unsafe { sockaddr_to_netsa(ifa.ifa_dstaddr) }.map(NextHop::Broadcast)
            } else {
                None
            }
        };

        ret.push(Interface {
            name,
            kind,
            addr,
            mask,
            hop,
        });
    }

    Ok(ret)
}
