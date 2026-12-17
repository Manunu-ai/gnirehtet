/*
 * Copyright (C) 2026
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

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

pub const VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const GREETING: [u8; 3] = [VERSION, 0x01, METHOD_NO_AUTH];

pub fn build_request(cmd: u8, target: SocketAddrV4) -> [u8; 10] {
    let octets = target.ip().octets();
    let port = target.port().to_be_bytes();
    [
        VERSION,
        cmd,
        0x00,
        ATYP_IPV4,
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        port[0],
        port[1],
    ]
}

pub fn encode_udp_header(dst: SocketAddrV4) -> [u8; 10] {
    let octets = dst.ip().octets();
    let port = dst.port().to_be_bytes();
    [
        0x00,
        0x00,
        0x00, // FRAG = 0
        ATYP_IPV4,
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        port[0],
        port[1],
    ]
}

pub fn decode_udp_packet(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if packet.len() < 4 || packet[2] != 0 {
        return None;
    }
    match packet[3] {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), &packet[10..]))
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Some((SocketAddr::new(IpAddr::V6(ip), port), &packet[22..]))
        }
        ATYP_DOMAIN => {
            if packet.len() < 5 {
                return None;
            }
            let len = packet[4] as usize;
            let header_len = 5 + len + 2;
            if packet.len() < header_len {
                return None;
            }
            let port = u16::from_be_bytes([packet[5 + len], packet[5 + len + 1]]);
            Some((
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                &packet[header_len..],
            ))
        }
        _ => None,
    }
}

pub fn write_nonblocking(stream: &mut impl Write, buf: &[u8], pos: &mut usize) -> io::Result<bool> {
    while *pos < buf.len() {
        let written = stream.write(&buf[*pos..])?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "SOCKS5 proxy closed connection during handshake write",
            ));
        }
        *pos += written;
    }
    Ok(true)
}

pub fn read_exact_nonblocking(
    stream: &mut impl Read,
    buf: &mut [u8],
    pos: &mut usize,
    target_len: usize,
) -> io::Result<bool> {
    while *pos < target_len {
        let read = stream.read(&mut buf[*pos..target_len])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SOCKS5 proxy closed connection during handshake read",
            ));
        }
        *pos += read;
    }
    Ok(true)
}

pub struct SocksReplyParser {
    buf: [u8; 262],
    pos: usize,
    expected_len: Option<usize>,
}

impl SocksReplyParser {
    pub fn new() -> Self {
        Self {
            buf: [0u8; 262],
            pos: 0,
            expected_len: None,
        }
    }

    pub fn read_reply(&mut self, stream: &mut impl Read) -> io::Result<Option<SocketAddr>> {
        if self.pos < 4 {
            if !read_exact_nonblocking(stream, &mut self.buf, &mut self.pos, 4)? {
                return Ok(None);
            }
        }
        if self.expected_len.is_none() {
            if self.buf[0] != VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid SOCKS version in reply: {}", self.buf[0]),
                ));
            }
            if self.buf[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("SOCKS5 request rejected with code 0x{:02x}", self.buf[1]),
                ));
            }
            match self.buf[3] {
                ATYP_IPV4 => self.expected_len = Some(10),
                ATYP_IPV6 => self.expected_len = Some(22),
                ATYP_DOMAIN => {
                    if !read_exact_nonblocking(stream, &mut self.buf, &mut self.pos, 5)? {
                        return Ok(None);
                    }
                    let domain_len = self.buf[4] as usize;
                    self.expected_len = Some(5 + domain_len + 2);
                }
                atyp => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Unsupported SOCKS5 address type: 0x{:02x}", atyp),
                    ));
                }
            }
        }

        let target_len = self.expected_len.unwrap();
        if !read_exact_nonblocking(stream, &mut self.buf, &mut self.pos, target_len)? {
            return Ok(None);
        }

        let addr = match self.buf[3] {
            ATYP_IPV4 => {
                let ip = Ipv4Addr::new(self.buf[4], self.buf[5], self.buf[6], self.buf[7]);
                let port = u16::from_be_bytes([self.buf[8], self.buf[9]]);
                SocketAddr::new(IpAddr::V4(ip), port)
            }
            ATYP_IPV6 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&self.buf[4..20]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([self.buf[20], self.buf[21]]);
                SocketAddr::new(IpAddr::V6(ip), port)
            }
            ATYP_DOMAIN => {
                let port = u16::from_be_bytes([self.buf[target_len - 2], self.buf[target_len - 1]]);
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
            }
            _ => unreachable!(),
        };
        Ok(Some(addr))
    }
}

pub fn resolve_udp_relay_addr(proxy_addr: SocketAddr, bound_addr: SocketAddr) -> SocketAddr {
    if bound_addr.ip().is_unspecified() {
        SocketAddr::new(proxy_addr.ip(), bound_addr.port())
    } else {
        bound_addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_build_connect_and_udp_associate() {
        let connect = build_request(
            CMD_CONNECT,
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
        );
        assert_eq!(connect, [0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]);

        let assoc = build_request(
            CMD_UDP_ASSOCIATE,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        );
        assert_eq!(assoc, [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn test_udp_framing_roundtrip() {
        let dst = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
        let hdr = encode_udp_header(dst);
        let mut frame = hdr.to_vec();
        frame.extend_from_slice(b"hello-dns");

        let (parsed_addr, payload) = decode_udp_packet(&frame).unwrap();
        assert_eq!(parsed_addr, SocketAddr::V4(dst));
        assert_eq!(payload, b"hello-dns");
    }

    #[test]
    fn test_reply_parser_does_not_overread_stream() {
        let raw = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38, b'S', b'S', b'H'];
        let mut cursor = Cursor::new(&raw[..]);
        let mut parser = SocksReplyParser::new();
        let addr = parser.read_reply(&mut cursor).unwrap().unwrap();
        assert_eq!(addr, "127.0.0.1:1080".parse().unwrap());
        assert_eq!(cursor.position(), 10);
    }

    #[test]
    fn test_resolve_unspecified_udp_relay_addr() {
        let proxy: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let bound: SocketAddr = "0.0.0.0:54321".parse().unwrap();
        assert_eq!(
            resolve_udp_relay_addr(proxy, bound),
            "127.0.0.1:54321".parse().unwrap()
        );
    }
}
