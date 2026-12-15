//! TLS ClientHello SNI & HTTP `Host:` header sniffer.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffProtocol {
    Tls,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffedDomain {
    pub domain: String,
    pub protocol: SniffProtocol,
}

/// Inspect the initial payload bytes of a TCP stream for TLS SNI or HTTP Host.
pub fn sniff_domain(payload: &[u8]) -> Option<SniffedDomain> {
    if let Some(domain) = sniff_tls_sni(payload) {
        return Some(SniffedDomain {
            domain,
            protocol: SniffProtocol::Tls,
        });
    }
    if let Some(domain) = sniff_http_host(payload) {
        return Some(SniffedDomain {
            domain,
            protocol: SniffProtocol::Http,
        });
    }
    None
}

/// Parse TLS ClientHello record (RFC 5246 / RFC 8446) and extract the SNI
/// `host_name` extension (type `0x0000`).
pub fn sniff_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 9 {
        return None;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = (5 + record_len).min(buf.len());
    let hs = &buf[5..record_end];

    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    let mut pos = 4usize;

    pos = pos.checked_add(34)?;
    if pos >= body_end {
        return None;
    }

    let sid_len = hs[pos] as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > body_end {
        return None;
    }

    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    if pos >= body_end {
        return None;
    }

    let comp_len = hs[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > body_end {
        return None;
    }

    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            let ext = &hs[pos..pos + ext_len];
            if ext.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = (2 + list_len).min(ext.len());
            let mut ep = 2usize;
            while ep + 3 <= list_end {
                let name_type = ext[ep];
                let name_len = u16::from_be_bytes([ext[ep + 1], ext[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    return None;
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&ext[ep..ep + name_len]).ok()?;
                    return sanitize_domain(s);
                }
                ep += name_len;
            }
            return None;
        }
        pos += ext_len;
    }

    None
}

/// Parse an HTTP/1.x request head and extract the `Host:` header hostname.
pub fn sniff_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }

    let head = &buf[..buf.len().min(4096)];
    let text = std::str::from_utf8(head).ok()?;
    for line in text.split('\n').skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let host_port = val.trim();
                if host_port.starts_with('[') {
                    return None;
                }
                let host = host_port
                    .split_once(':')
                    .map(|(h, _)| h)
                    .unwrap_or(host_port);
                return sanitize_domain(host);
            }
        }
    }
    None
}

fn sanitize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_client_hello(sni: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let name_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0xAA; 32]);
        ch.push(0x00);
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        ch.extend_from_slice(&[0x01, 0x00]);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = ch.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn sniffs_tls_sni_and_http_host() {
        let ch = build_minimal_client_hello("API.OpenAI.com");
        let sniffed = sniff_domain(&ch).unwrap();
        assert_eq!(sniffed.protocol, SniffProtocol::Tls);
        assert_eq!(sniffed.domain, "api.openai.com");

        let http = b"GET /generate_204 HTTP/1.1\r\nHost: www.GStatic.com:80\r\nUser-Agent: test\r\n\r\n";
        let sniffed = sniff_domain(http).unwrap();
        assert_eq!(sniffed.protocol, SniffProtocol::Http);
        assert_eq!(sniffed.domain, "www.gstatic.com");

        let ip_http = b"GET / HTTP/1.1\r\nHost: 1.1.1.1:80\r\n\r\n";
        assert!(sniff_domain(ip_http).is_none());
        assert!(sniff_tls_sni(&ch[..12]).is_none());
    }
}
