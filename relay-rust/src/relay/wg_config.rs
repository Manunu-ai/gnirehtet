/*
 * Copyright (C) 2026 Contributors to gnirehtet-wg
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;

pub const DEFAULT_WG_MTU: u16 = 1280;
const DEFAULT_PERSISTENT_KEEPALIVE: u16 = 25;

#[derive(Clone)]
pub struct WgConfig {
    private_key: [u8; 32],
    local_ipv4: Ipv4Addr,
    dns_ipv4: Option<String>,
    mtu: u16,
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    endpoint: String,
    persistent_keepalive: Option<u16>,
    reserved: Option<[u8; 3]>,
}

impl WgConfig {
    pub fn from_file<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::parse(&content)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    pub fn parse(content: &str) -> Result<Self, String> {
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum Section {
            None,
            Interface,
            Peer,
            Other,
        }

        let mut section = Section::None;
        let mut private_key: Option<[u8; 32]> = None;
        let mut local_ipv4: Option<Ipv4Addr> = None;
        let mut dns_ipv4: Option<String> = None;
        let mut mtu: Option<u16> = None;
        let mut peer_public_key: Option<[u8; 32]> = None;
        let mut preshared_key: Option<[u8; 32]> = None;
        let mut endpoint: Option<String> = None;
        let mut persistent_keepalive: Option<u16> = Some(DEFAULT_PERSISTENT_KEEPALIVE);
        let mut reserved: Option<[u8; 3]> = None;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec_name = line[1..line.len() - 1].trim().to_ascii_lowercase();
                section = match sec_name.as_str() {
                    "interface" => Section::Interface,
                    "peer" => Section::Peer,
                    _ => Section::Other,
                };
                continue;
            }

            let eq_pos = line
                .find('=')
                .ok_or_else(|| format!("Invalid line {} in WireGuard config", line_idx + 1))?;
            let key = line[..eq_pos].trim().to_ascii_lowercase();
            let val = line[eq_pos + 1..].trim();

            match section {
                Section::Interface => match key.as_str() {
                    "privatekey" => {
                        private_key = Some(decode_key32(val, "PrivateKey")?);
                    }
                    "address" => {
                        local_ipv4 = Some(parse_first_ipv4_cidr(val)?);
                    }
                    "dns" => {
                        let ipv4_list = filter_ipv4_list(val);
                        if !ipv4_list.is_empty() {
                            dns_ipv4 = Some(ipv4_list.join(","));
                        }
                    }
                    "mtu" => {
                        let parsed = val
                            .parse::<u16>()
                            .map_err(|_| format!("Invalid MTU value: {}", val))?;
                        if !(576..=1420).contains(&parsed) {
                            return Err(format!(
                                "Unsupported WireGuard MTU {} (expected 576..=1420)",
                                parsed
                            ));
                        }
                        mtu = Some(parsed);
                    }
                    _ => {}
                },
                Section::Peer => match key.as_str() {
                    "publickey" => {
                        peer_public_key = Some(decode_key32(val, "PublicKey")?);
                    }
                    "presharedkey" => {
                        preshared_key = Some(decode_key32(val, "PresharedKey")?);
                    }
                    "endpoint" => {
                        if !val.contains(':') {
                            return Err(format!("Invalid Endpoint (missing port): {}", val));
                        }
                        endpoint = Some(val.to_string());
                    }
                    "persistentkeepalive" => {
                        let secs = val
                            .parse::<u16>()
                            .map_err(|_| format!("Invalid PersistentKeepalive: {}", val))?;
                        persistent_keepalive = if secs == 0 { None } else { Some(secs) };
                    }
                    "reserved" => {
                        reserved = Some(parse_reserved(val)?);
                    }
                    _ => {}
                },
                Section::None | Section::Other => {}
            }
        }

        Ok(Self {
            private_key: private_key.ok_or_else(|| String::from("Missing [Interface] PrivateKey"))?,
            local_ipv4: local_ipv4.ok_or_else(|| String::from("Missing IPv4 [Interface] Address"))?,
            dns_ipv4,
            mtu: mtu.unwrap_or(DEFAULT_WG_MTU),
            peer_public_key: peer_public_key
                .ok_or_else(|| String::from("Missing [Peer] PublicKey"))?,
            preshared_key,
            endpoint: endpoint.ok_or_else(|| String::from("Missing [Peer] Endpoint"))?,
            persistent_keepalive,
            reserved,
        })
    }

    pub fn private_key(&self) -> [u8; 32] {
        self.private_key
    }

    pub fn local_ipv4_u32(&self) -> u32 {
        u32::from(self.local_ipv4)
    }

    pub fn local_ipv4(&self) -> Ipv4Addr {
        self.local_ipv4
    }

    pub fn dns_ipv4(&self) -> Option<&str> {
        self.dns_ipv4.as_deref()
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn peer_public_key(&self) -> [u8; 32] {
        self.peer_public_key
    }

    pub fn preshared_key(&self) -> Option<[u8; 32]> {
        self.preshared_key
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn persistent_keepalive(&self) -> Option<u16> {
        self.persistent_keepalive
    }

    pub fn reserved(&self) -> Option<[u8; 3]> {
        self.reserved
    }

    pub fn resolve_endpoint(&self) -> io::Result<SocketAddr> {
        let mut addrs = self.endpoint.to_socket_addrs()?;
        // Prefer IPv4 since the user-space UdpSocket binds to 0.0.0.0:0
        let mut fallback = None;
        for addr in &mut addrs {
            if addr.is_ipv4() {
                return Ok(addr);
            }
            if fallback.is_none() {
                fallback = Some(addr);
            }
        }
        fallback.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Could not resolve WireGuard endpoint: {}", self.endpoint),
            )
        })
    }
}

fn strip_comment(line: &str) -> &str {
    let hash_pos = line.find('#');
    let semi_pos = line.find(';');
    let end = match (hash_pos, semi_pos) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return line,
    };
    &line[..end]
}

fn decode_key32(encoded: &str, name: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD
        .decode(encoded.trim())
        .map_err(|_| format!("Invalid base64 for {}", name))?;
    if bytes.len() != 32 {
        return Err(format!(
            "Invalid key length for {}: expected 32 bytes, got {}",
            name,
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_first_ipv4_cidr(val: &str) -> Result<Ipv4Addr, String> {
    for entry in val.split(',') {
        let candidate = entry.trim();
        let ip_part = candidate.split('/').next().unwrap_or("").trim();
        if let Ok(ipv4) = ip_part.parse::<Ipv4Addr>() {
            return Ok(ipv4);
        }
    }
    Err(format!("No valid IPv4 address found in Address = {}", val))
}

fn filter_ipv4_list(val: &str) -> Vec<String> {
    val.split(',')
        .filter_map(|entry| {
            let trimmed = entry.trim();
            trimmed.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
        })
        .collect()
}

fn parse_reserved(val: &str) -> Result<[u8; 3], String> {
    let trimmed = val.trim();
    if trimmed.contains(',') {
        let parts: Vec<&str> = trimmed.split(',').map(|s| s.trim()).collect();
        if parts.len() != 3 {
            return Err(format!("Reserved must have 3 comma-separated bytes: {}", val));
        }
        let mut out = [0u8; 3];
        for (i, p) in parts.iter().enumerate() {
            out[i] = p
                .parse::<u8>()
                .map_err(|_| format!("Invalid Reserved byte '{}'", p))?;
        }
        return Ok(out);
    }
    let bytes = STANDARD
        .decode(trimmed)
        .map_err(|_| format!("Invalid Reserved value (expected 3 bytes or base64): {}", val))?;
    if bytes.len() != 3 {
        return Err(format!(
            "Invalid Reserved length: expected 3 bytes, got {}",
            bytes.len()
        ));
    }
    Ok([bytes[0], bytes[1], bytes[2]])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_WARP_CONF: &str = r#"
[Interface]
PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=
Address = 172.16.0.2/32, 2606:4700:110:8e35:e386:7388:9104:3d42/128
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111
MTU = 1280
[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = engage.cloudflareclient.com:2408
"#;

    #[test]
    fn test_parse_warp_profile() {
        let cfg = WgConfig::parse(SAMPLE_WARP_CONF).unwrap();
        assert_eq!(Ipv4Addr::new(172, 16, 0, 2), cfg.local_ipv4());
        assert_eq!(0xac10_0002, cfg.local_ipv4_u32());
        assert_eq!(Some("1.1.1.1,1.0.0.1"), cfg.dns_ipv4());
        assert_eq!(1280, cfg.mtu());
        assert_eq!("engage.cloudflareclient.com:2408", cfg.endpoint());
        assert_eq!(Some(25), cfg.persistent_keepalive());
        assert!(cfg.preshared_key().is_none());
    }

    #[test]
    fn test_parse_with_psk_and_comments() {
        let conf = r#"
# Test config
[Interface]
PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE= ; inline
Address = 10.2.0.2/32

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
PresharedKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=
Endpoint = 198.51.100.10:51820
PersistentKeepalive = 15
"#;
        let cfg = WgConfig::parse(conf).unwrap();
        assert_eq!(Ipv4Addr::new(10, 2, 0, 2), cfg.local_ipv4());
        assert_eq!(DEFAULT_WG_MTU, cfg.mtu());
        assert!(cfg.preshared_key().is_some());
        assert_eq!(Some(15), cfg.persistent_keepalive());
        assert_eq!(
            "198.51.100.10:51820".parse::<SocketAddr>().unwrap(),
            cfg.resolve_endpoint().unwrap()
        );
    }

    #[test]
    fn test_missing_private_key() {
        let conf = "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = 1.2.3.4:51820";
        assert!(WgConfig::parse(conf).is_err());
    }

    #[test]
    fn test_invalid_base64_key() {
        let conf = "[Interface]\nPrivateKey = not_valid\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = 1.2.3.4:51820";
        assert!(WgConfig::parse(conf).is_err());
    }

    #[test]
    fn test_parse_reserved_bytes_and_base64() {
        let conf_csv = format!("{}\nReserved = 79, 72, 12\n", SAMPLE_WARP_CONF);
        assert_eq!(Some([79, 72, 12]), WgConfig::parse(&conf_csv).unwrap().reserved());

        let conf_b64 = format!("{}\nReserved = T0gM\n", SAMPLE_WARP_CONF);
        assert_eq!(Some([79, 72, 12]), WgConfig::parse(&conf_b64).unwrap().reserved());
    }
}
