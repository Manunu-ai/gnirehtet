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

use blake2::digest::{FixedOutput, KeyInit, Update};
use blake2::{Blake2s256, Blake2sMac, Digest};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use byteorder::{BigEndian, ByteOrder};
use log::*;
use mio::{Event, PollOpt, Ready, Registration, SetReadiness, Token};
use std::cell::RefCell;
use std::cmp::min;
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::client::{Client, ClientChannel};
use super::ipv4_packet::{Ipv4Packet, MAX_PACKET_LENGTH};
use super::packet_source::PacketSource;
use super::selector::Selector;
use super::transport_header::TransportHeaderMut;
use super::wg_config::WgConfig;

const TAG: &str = "WgTunnel";

/// Android VPN address hardcoded in GnirehtetService.java (10.0.0.2)
const ANDROID_VPN_IP: u32 = 0x0a00_0002;
const WG_OVERHEAD_BUFFER: usize = 256;
const MAX_PENDING_TO_CLIENT: usize = 256;

pub struct WgTunnel {
    self_weak: Weak<RefCell<WgTunnel>>,
    client: Weak<RefCell<Client>>,
    tx_socket: UdpSocket,
    registration: Registration,
    set_readiness: SetReadiness,
    rx_channel: Receiver<(SocketAddr, Vec<u8>)>,
    rx_closed: Arc<AtomicBool>,
    token: Token,
    endpoint: SocketAddr,
    wg_local_ip: u32,
    mtu: u16,
    reserved: Option<[u8; 3]>,
    mac1_key: [u8; 32],
    tunn: Tunn,
    pending_to_client: VecDeque<Vec<u8>>,
    pending_source_registered: bool,
    tx_count: u64,
    rx_count: u64,
    ip_tx_count: u64,
    logged_tunnel_up: bool,
    closed: bool,
}

impl WgTunnel {
    pub fn create(
        selector: &mut Selector,
        client: Weak<RefCell<Client>>,
        config: &WgConfig,
    ) -> io::Result<Rc<RefCell<Self>>> {
        let endpoint = config.resolve_endpoint()?;
        let bind_addr: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
        let tx_socket = UdpSocket::bind(&bind_addr)?;
        let rx_socket = tx_socket.try_clone()?;
        rx_socket.set_read_timeout(Some(Duration::from_millis(500)))?;

        let private_key = StaticSecret::from(config.private_key());
        let peer_public_bytes = config.peer_public_key();
        let peer_public = PublicKey::from(peer_public_bytes);
        let mac1_key = compute_mac1_key(&peer_public_bytes);
        let tunn = Tunn::new(
            private_key,
            peer_public,
            config.preshared_key(),
            config.persistent_keepalive(),
            0,
            None,
        );

        let (registration, set_readiness) = Registration::new2();
        let (rx_sender, rx_channel) = mpsc::channel();
        let rx_closed = Arc::new(AtomicBool::new(false));

        let thread_closed = rx_closed.clone();
        let thread_readiness = set_readiness.clone();
        thread::Builder::new()
            .name(String::from("wg-udp-rx"))
            .spawn(move || {
                let mut buf = [0u8; MAX_PACKET_LENGTH + WG_OVERHEAD_BUFFER];
                while !thread_closed.load(Ordering::Relaxed) {
                    match rx_socket.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            if rx_sender.send((src, buf[..len].to_vec())).is_err() {
                                break;
                            }
                            let _ = thread_readiness.set_readiness(Ready::readable());
                        }
                        Err(ref err)
                            if err.kind() == io::ErrorKind::WouldBlock
                                || err.kind() == io::ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(err) => {
                            if !thread_closed.load(Ordering::Relaxed) {
                                warn!(target: TAG, "WireGuard UDP recv error: {}", err);
                            }
                            break;
                        }
                    }
                }
            })?;

        let rc = Rc::new(RefCell::new(Self {
            self_weak: Weak::new(),
            client,
            tx_socket,
            registration,
            set_readiness,
            rx_channel,
            rx_closed,
            token: Token(0),
            endpoint,
            wg_local_ip: config.local_ipv4_u32(),
            mtu: config.mtu(),
            reserved: config.reserved(),
            mac1_key,
            tunn,
            pending_to_client: VecDeque::new(),
            pending_source_registered: false,
            tx_count: 0,
            rx_count: 0,
            ip_tx_count: 0,
            logged_tunnel_up: false,
            closed: false,
        }));

        {
            let mut self_ref = rc.borrow_mut();
            self_ref.self_weak = Rc::downgrade(&rc);

            let rc2 = rc.clone();
            let handler =
                move |selector: &mut Selector, event| rc2.borrow_mut().on_ready(selector, event);
            let token = selector.register(
                &self_ref.registration,
                handler,
                Ready::readable(),
                PollOpt::level(),
            )?;
            self_ref.token = token;
        }

        info!(
            target: TAG,
            "WireGuard tunnel initialized (local={}, endpoint={}, mtu={})",
            config.local_ipv4(),
            endpoint,
            config.mtu()
        );

        // Initiate WireGuard handshake immediately so the tunnel is ready for traffic
        rc.borrow_mut().tick(selector);
        Ok(rc)
    }

    pub fn send_to_network(
        &mut self,
        selector: &mut Selector,
        client_channel: &mut ClientChannel,
        ipv4_packet: &mut Ipv4Packet,
    ) {
        if self.closed {
            return;
        }

        let pkt_len = ipv4_packet.length();
        if pkt_len > self.mtu {
            debug!(
                target: TAG,
                "Packet length {} exceeds WG MTU {}, sending ICMP Frag Needed", pkt_len, self.mtu
            );
            let icmp = build_icmp_frag_needed(ipv4_packet.raw(), self.mtu);
            if let Err(err) = client_channel.send_raw_to_client(selector, &icmp) {
                warn!(target: TAG, "Could not send ICMP Frag Needed: {}", err);
            }
            return;
        }

        let max_mss = self.mtu.saturating_sub(40);
        prepare_outgoing_packet(ipv4_packet, self.wg_local_ip, max_mss);

        self.ip_tx_count += 1;
        let hdr = ipv4_packet.ipv4_header_data();
        let src_ip = Ipv4Addr::from(hdr.source());
        let dst_ip = Ipv4Addr::from(hdr.destination());
        let dst_u32 = hdr.destination();
        let log_this = self.ip_tx_count <= 3
            || dst_u32 == 0x0a02_0001
            || dst_u32 == 0x0101_0101
            || dst_u32 == 0x36ad_28e8;
        if log_this {
            let raw_pkt = ipv4_packet.raw();
            let ihl = hdr.header_length() as usize;
            let l4_cksum = if raw_pkt.len() > ihl {
                internet_checksum(&raw_pkt[ihl..])
            } else {
                0xffff
            };
            let hex_dump: Vec<String> = raw_pkt.iter().take(64).map(|b| format!("{:02x}", b)).collect();
            info!(
                target: TAG,
                "OUT IP #{}: {} -> {} proto={:?} len={} ip_cksum={:04x} l4_cksum={:04x} [{}]",
                self.ip_tx_count,
                src_ip,
                dst_ip,
                hdr.protocol(),
                ipv4_packet.length(),
                internet_checksum(&raw_pkt[..ihl]),
                l4_cksum,
                hex_dump.join(" ")
            );
        }

        // Pad plaintext IPv4 packet to 16-byte boundary per WireGuard spec section 5.4.6
        let raw = ipv4_packet.raw();
        let padded_len = (raw.len() + 15) & !15;
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(raw);
        padded.resize(padded_len, 0);

        let mut out_buf = [0u8; MAX_PACKET_LENGTH + WG_OVERHEAD_BUFFER];
        match self.tunn.encapsulate(&padded, &mut out_buf) {
            TunnResult::WriteToNetwork(wg_bytes) => {
                if log_this {
                    let hex: Vec<String> = wg_bytes.iter().take(16).map(|b| format!("{:02x}", b)).collect();
                    info!(
                        target: TAG,
                        "  -> WG ENCAP for IP #{}: {} bytes [{}]",
                        self.ip_tx_count,
                        wg_bytes.len(),
                        hex.join(" ")
                    );
                }
                self.send_udp(selector, wg_bytes);
            }
            TunnResult::Done => {
                if log_this {
                    info!(target: TAG, "  -> WG ENCAP for IP #{}: queued (Done)", self.ip_tx_count);
                }
            }
            TunnResult::Err(err) => {
                warn!(target: TAG, "WireGuard encapsulate error: {:?}", err);
            }
            _ => {}
        }
    }

    pub fn tick(&mut self, selector: &mut Selector) {
        if self.closed {
            return;
        }
        let mut out_buf = [0u8; MAX_PACKET_LENGTH + WG_OVERHEAD_BUFFER];
        match self.tunn.update_timers(&mut out_buf) {
            TunnResult::WriteToNetwork(wg_bytes) => {
                self.send_udp(selector, wg_bytes);
            }
            TunnResult::Done => {}
            TunnResult::Err(err) => {
                warn!(target: TAG, "WireGuard timer error: {:?}", err);
            }
            _ => {}
        }
    }

    pub fn close(&mut self, selector: &mut Selector) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.rx_closed.store(true, Ordering::Relaxed);
        if let Err(err) = selector.deregister(&self.registration, self.token) {
            warn!(target: TAG, "Fail to deregister WireGuard registration: {:?}", err);
        }
        self.pending_to_client.clear();
    }

    fn on_ready(&mut self, selector: &mut Selector, event: Event) {
        if self.closed || !event.readiness().is_readable() {
            return;
        }
        // Clear readiness before draining so any datagram pushed concurrently re-arms it
        let _ = self.set_readiness.set_readiness(Ready::empty());
        while let Ok((src, mut datagram)) = self.rx_channel.try_recv() {
            self.rx_count += 1;
            if self.rx_count <= 20 {
                let hex: Vec<String> = datagram
                    .iter()
                    .take(32)
                    .map(|b| format!("{:02x}", b))
                    .collect();
                info!(
                    target: TAG,
                    "WG RX #{}: {} bytes from {} [{}]",
                    self.rx_count,
                    datagram.len(),
                    src,
                    hex.join(" ")
                );
            }
            if self.reserved.is_some() && datagram.len() >= 4 && datagram[0] == 4 {
                datagram[1] = 0;
                datagram[2] = 0;
                datagram[3] = 0;
            }
            self.handle_incoming_udp(selector, src, &datagram);
        }
    }

    fn handle_incoming_udp(&mut self, selector: &mut Selector, src: SocketAddr, datagram: &[u8]) {
        let mut dec_buf = [0u8; MAX_PACKET_LENGTH + WG_OVERHEAD_BUFFER];
        let mut res = self
            .tunn
            .decapsulate(Some(src.ip()), datagram, &mut dec_buf);

        loop {
            match res {
                TunnResult::WriteToNetwork(wg_bytes) => {
                    self.send_udp(selector, wg_bytes);
                    // Drain any handshake responses or queued packets waiting in boringtun
                    res = self.tunn.decapsulate(None, &[], &mut dec_buf);
                }
                TunnResult::WriteToTunnelV4(ip_bytes, _) => {
                    if !self.logged_tunnel_up {
                        self.logged_tunnel_up = true;
                        info!(
                            target: TAG,
                            "WireGuard tunnel active! First decrypted IPv4 packet ({} bytes)",
                            ip_bytes.len()
                        );
                    }
                    self.forward_to_client(selector, ip_bytes);
                    break;
                }
                TunnResult::WriteToTunnelV6(_, _) => {
                    debug!(target: TAG, "Ignoring incoming IPv6 packet (gnirehtet is IPv4-only)");
                    break;
                }
                TunnResult::Done => break,
                TunnResult::Err(err) => {
                    warn!(target: TAG, "WireGuard decapsulate error: {:?}", err);
                    break;
                }
            }
        }
    }

    fn forward_to_client(&mut self, selector: &mut Selector, ip_bytes: &[u8]) {
        if !is_valid_ipv4_slice(ip_bytes) {
            warn!(target: TAG, "Dropping malformed incoming IPv4 packet (len={})", ip_bytes.len());
            return;
        }

        let mut raw = ip_bytes.to_vec();
        let max_mss = self.mtu.saturating_sub(40);
        {
            let mut pkt = Ipv4Packet::parse(&mut raw[..]);
            prepare_incoming_packet(&mut pkt, self.wg_local_ip, max_mss);
        }

        if let Some(client_rc) = self.client.upgrade() {
            let mut client = client_rc.borrow_mut();
            if self.pending_to_client.is_empty() {
                if let Err(err) = client.send_raw_to_client(selector, &raw) {
                    if err.kind() == io::ErrorKind::WouldBlock {
                        self.enqueue_pending(raw, &mut client);
                    } else {
                        warn!(target: TAG, "Failed to forward packet to client: {}", err);
                    }
                }
            } else {
                self.enqueue_pending(raw, &mut client);
            }
        }
    }

    fn enqueue_pending(&mut self, raw: Vec<u8>, client: &mut Client) {
        if self.pending_to_client.len() >= MAX_PENDING_TO_CLIENT {
            self.pending_to_client.pop_front();
        }
        self.pending_to_client.push_back(raw);
        if !self.pending_source_registered {
            if let Some(self_rc) = self.self_weak.upgrade() {
                client.register_pending_packet_source(self_rc);
                self.pending_source_registered = true;
            }
        }
    }

    fn send_udp(&mut self, _selector: &mut Selector, data: &[u8]) {
        self.tx_count += 1;
        if self.tx_count <= 15 {
            let hex: Vec<String> = data.iter().take(16).map(|b| format!("{:02x}", b)).collect();
            info!(
                target: TAG,
                "WG TX #{}: {} bytes to {} [{}]",
                self.tx_count,
                data.len(),
                self.endpoint,
                hex.join(" ")
            );
        }
        let res = if let Some(res_bytes) = self.reserved {
            if data.len() >= 4 && data[0] == 4 {
                let mut patched = data.to_vec();
                patched[1] = res_bytes[0];
                patched[2] = res_bytes[1];
                patched[3] = res_bytes[2];
                self.tx_socket.send_to(&patched, &self.endpoint)
            } else {
                self.tx_socket.send_to(data, &self.endpoint)
            }
        } else {
            self.tx_socket.send_to(data, &self.endpoint)
        };
        if let Err(err) = res {
            if err.kind() != io::ErrorKind::WouldBlock {
                warn!(target: TAG, "WireGuard UDP send error: {}", err);
            }
        }
    }
}

impl PacketSource for WgTunnel {
    fn get(&mut self) -> Option<Ipv4Packet> {
        self.pending_to_client
            .front_mut()
            .map(|buf| Ipv4Packet::parse(&mut buf[..]))
    }

    fn next(&mut self, _selector: &mut Selector) {
        self.pending_to_client.pop_front();
        if self.pending_to_client.is_empty() {
            self.pending_source_registered = false;
        }
    }
}

fn compute_mac1_key(peer_public: &[u8; 32]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    Digest::update(&mut hash, b"mac1----");
    Digest::update(&mut hash, peer_public);
    hash.finalize().into()
}

fn compute_mac1(mac1_key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Blake2sMac::new_from_slice(mac1_key).unwrap();
    Update::update(&mut mac, msg);
    mac.finalize_fixed().into()
}

pub fn prepare_outgoing_packet(ipv4_packet: &mut Ipv4Packet, wg_local_ip: u32, max_mss: u16) {
    if ipv4_packet.ipv4_header_data().source() == ANDROID_VPN_IP {
        ipv4_packet.ipv4_header_mut().set_source(wg_local_ip);
    }
    clamp_tcp_syn_mss(ipv4_packet, max_mss);
    ipv4_packet.compute_checksums();
}

pub fn prepare_incoming_packet(ipv4_packet: &mut Ipv4Packet, wg_local_ip: u32, max_mss: u16) {
    if ipv4_packet.ipv4_header_data().destination() == wg_local_ip {
        ipv4_packet
            .ipv4_header_mut()
            .set_destination(ANDROID_VPN_IP);
    }
    clamp_tcp_syn_mss(ipv4_packet, max_mss);
    ipv4_packet.compute_checksums();
}

fn clamp_tcp_syn_mss(ipv4_packet: &mut Ipv4Packet, max_mss: u16) {
    if max_mss == 0 {
        return;
    }
    let (_, mut transport) = ipv4_packet.split_mut();
    if let Some((TransportHeaderMut::Tcp(ref mut tcp_header), _)) = transport {
        if tcp_header.is_syn() {
            let hdr_len = tcp_header.header_length() as usize;
            let raw = tcp_header.raw_mut();
            if hdr_len > 20 && raw.len() >= hdr_len {
                clamp_mss_options(&mut raw[20..hdr_len], max_mss);
            }
        }
    }
}

fn clamp_mss_options(options: &mut [u8], max_mss: u16) {
    let mut idx = 0;
    while idx < options.len() {
        let kind = options[idx];
        match kind {
            0 => break, // End of Option List
            1 => idx += 1, // NOP
            _ => {
                if idx + 1 >= options.len() {
                    break;
                }
                let opt_len = options[idx + 1] as usize;
                if opt_len < 2 || idx + opt_len > options.len() {
                    break;
                }
                if kind == 2 && opt_len == 4 {
                    let current_mss = BigEndian::read_u16(&options[idx + 2..idx + 4]);
                    if current_mss > max_mss {
                        BigEndian::write_u16(&mut options[idx + 2..idx + 4], max_mss);
                    }
                }
                idx += opt_len;
            }
        }
    }
}

fn is_valid_ipv4_slice(raw: &[u8]) -> bool {
    if raw.len() < 20 || (raw[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((raw[0] & 0x0f) << 2) as usize;
    let total_len = BigEndian::read_u16(&raw[2..4]) as usize;
    if ihl < 20 || total_len < ihl || total_len > raw.len() {
        return false;
    }
    match raw[9] {
        6 => total_len >= ihl + 20, // TCP min header
        17 => total_len >= ihl + 8, // UDP min header
        _ => true,
    }
}

pub fn build_icmp_frag_needed(orig_pkt: &[u8], next_hop_mtu: u16) -> Vec<u8> {
    let orig_ihl = if orig_pkt.len() >= 20 {
        ((orig_pkt[0] & 0x0f) << 2) as usize
    } else {
        20
    };
    let orig_copy_len = min(orig_pkt.len(), orig_ihl.saturating_add(8));
    let total_len = 20 + 8 + orig_copy_len;
    let mut pkt = vec![0u8; total_len];

    let src_ip = if orig_pkt.len() >= 20 {
        BigEndian::read_u32(&orig_pkt[16..20])
    } else {
        u32::from(Ipv4Addr::new(10, 0, 0, 1))
    };
    let dst_ip = if orig_pkt.len() >= 20 {
        BigEndian::read_u32(&orig_pkt[12..16])
    } else {
        ANDROID_VPN_IP
    };

    // IPv4 header
    pkt[0] = 0x45;
    BigEndian::write_u16(&mut pkt[2..4], total_len as u16);
    pkt[8] = 64; // TTL
    pkt[9] = 1;  // ICMP
    BigEndian::write_u32(&mut pkt[12..16], src_ip);
    BigEndian::write_u32(&mut pkt[16..20], dst_ip);
    let ip_cksum = internet_checksum(&pkt[..20]);
    BigEndian::write_u16(&mut pkt[10..12], ip_cksum);

    // ICMP Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed)
    pkt[20] = 3;
    pkt[21] = 4;
    BigEndian::write_u16(&mut pkt[26..28], next_hop_mtu);
    pkt[28..28 + orig_copy_len].copy_from_slice(&orig_pkt[..orig_copy_len]);
    let icmp_cksum = internet_checksum(&pkt[20..]);
    BigEndian::write_u16(&mut pkt[22..24], icmp_cksum);

    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(BigEndian::read_u16(chunk));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::tcp_header::FLAG_SYN;

    fn make_tcp_syn_packet(src: u32, dst: u32, mss: u16) -> Vec<u8> {
        let mut raw = vec![0u8; 44]; // 20 IPv4 + 24 TCP (with 4-byte MSS option)
        raw[0] = 0x45;
        BigEndian::write_u16(&mut raw[2..4], 44);
        raw[8] = 64;
        raw[9] = 6; // TCP
        BigEndian::write_u32(&mut raw[12..16], src);
        BigEndian::write_u32(&mut raw[16..20], dst);

        // TCP header
        BigEndian::write_u16(&mut raw[20..22], 50000);
        BigEndian::write_u16(&mut raw[22..24], 443);
        raw[32] = 6 << 4; // 24 bytes TCP header
        raw[33] = FLAG_SYN as u8;
        BigEndian::write_u16(&mut raw[34..36], 65535);
        // MSS option: kind=2, len=4, value=mss
        raw[40] = 2;
        raw[41] = 4;
        BigEndian::write_u16(&mut raw[42..44], mss);
        raw
    }

    #[test]
    fn test_snat_dnat_and_mss_clamping() {
        let wg_ip = 0xac10_0002; // 172.16.0.2
        let remote_ip = 0x0101_0101; // 1.1.1.1
        let mut raw = make_tcp_syn_packet(ANDROID_VPN_IP, remote_ip, 1460);

        {
            let mut pkt = Ipv4Packet::parse(&mut raw[..]);
            prepare_outgoing_packet(&mut pkt, wg_ip, 1240);
            assert_eq!(wg_ip, pkt.ipv4_header().source());
            assert_eq!(remote_ip, pkt.ipv4_header().destination());
        }
        assert_eq!(1240, BigEndian::read_u16(&raw[42..44]));
        assert_eq!(0, internet_checksum(&raw[..20]));

        // Simulate return SYN-ACK from remote_ip -> wg_ip
        BigEndian::write_u32(&mut raw[12..16], remote_ip);
        BigEndian::write_u32(&mut raw[16..20], wg_ip);
        BigEndian::write_u16(&mut raw[42..44], 1460);
        {
            let mut pkt = Ipv4Packet::parse(&mut raw[..]);
            prepare_incoming_packet(&mut pkt, wg_ip, 1240);
            assert_eq!(remote_ip, pkt.ipv4_header().source());
            assert_eq!(ANDROID_VPN_IP, pkt.ipv4_header().destination());
        }
        assert_eq!(1240, BigEndian::read_u16(&raw[42..44]));
        assert_eq!(0, internet_checksum(&raw[..20]));
    }

    #[test]
    fn test_boringtun_handshake_and_data_loopback() {
        let client_priv = StaticSecret::from([1u8; 32]);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::from([2u8; 32]);
        let server_pub = PublicKey::from(&server_priv);

        let mut client_tunn = Tunn::new(client_priv, server_pub, None, None, 0, None);
        let mut server_tunn = Tunn::new(server_priv, client_pub, None, None, 1, None);

        let mut buf_c = [0u8; 2048];
        let mut buf_s = [0u8; 2048];

        let mut raw_ip = make_tcp_syn_packet(0xac10_0002, 0x0101_0101, 1240);
        {
            let mut pkt = Ipv4Packet::parse(&mut raw_ip[..]);
            pkt.compute_checksums();
        }

        // Client triggers handshake initiation (packet queued inside boringtun)
        let init_bytes = match client_tunn.encapsulate(&raw_ip, &mut buf_c) {
            TunnResult::WriteToNetwork(b) => b.to_vec(),
            other => panic!("Expected handshake initiation, got {:?}", other_kind(&other)),
        };

        // Server processes initiation and replies with handshake response
        let resp_bytes = match server_tunn.decapsulate(None, &init_bytes, &mut buf_s) {
            TunnResult::WriteToNetwork(b) => b.to_vec(),
            other => panic!("Expected handshake response, got {:?}", other_kind(&other)),
        };

        // Client processes response and flushes queued packet
        let mut res = client_tunn.decapsulate(None, &resp_bytes, &mut buf_c);
        let mut encrypted_data = Vec::new();
        for _ in 0..4 {
            match res {
                TunnResult::WriteToNetwork(b) => {
                    if b.len() > 32 {
                        encrypted_data = b.to_vec();
                        break;
                    }
                    res = client_tunn.decapsulate(None, &[], &mut buf_c);
                }
                TunnResult::Done => break,
                _ => break,
            }
        }
        assert!(!encrypted_data.is_empty(), "Expected queued encrypted IP packet");

        // Server decrypts IP packet and verifies exact match
        match server_tunn.decapsulate(None, &encrypted_data, &mut buf_s) {
            TunnResult::WriteToTunnelV4(decrypted, _) => {
                assert_eq!(&raw_ip[..], decrypted);
            }
            other => panic!("Expected decrypted IPv4 packet, got {:?}", other_kind(&other)),
        }
    }

    #[test]
    fn test_icmp_frag_needed() {
        let orig = make_tcp_syn_packet(ANDROID_VPN_IP, 0x0101_0101, 1460);
        let icmp = build_icmp_frag_needed(&orig, 1280);
        assert_eq!(56, icmp.len());
        assert_eq!(1, icmp[9]); // ICMP
        assert_eq!(3, icmp[20]); // Dest unreachable
        assert_eq!(4, icmp[21]); // Frag needed
        assert_eq!(1280, BigEndian::read_u16(&icmp[26..28]));
        assert_eq!(0, internet_checksum(&icmp[..20]));
        assert_eq!(0, internet_checksum(&icmp[20..]));
    }

    fn other_kind(res: &TunnResult) -> &'static str {
        match res {
            TunnResult::Done => "Done",
            TunnResult::Err(_) => "Err",
            TunnResult::WriteToNetwork(_) => "WriteToNetwork",
            TunnResult::WriteToTunnelV4(_, _) => "WriteToTunnelV4",
            TunnResult::WriteToTunnelV6(_, _) => "WriteToTunnelV6",
        }
    }
}
