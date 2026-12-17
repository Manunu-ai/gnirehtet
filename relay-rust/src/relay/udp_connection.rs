/*
 * Copyright (C) 2017 Genymobile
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

use log::*;
use mio::net::{TcpStream, UdpSocket};
use mio::{Event, PollOpt, Ready, Token};
use std::cell::RefCell;
use std::cmp;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::rc::{Rc, Weak};
use std::time::Instant;

use super::binary;
use super::client::{Client, ClientChannel};
use super::connection::{Connection, ConnectionId};
use super::datagram::{DatagramReceiver, DatagramSender};
use super::datagram_buffer::DatagramBuffer;
use super::ipv4_header::Ipv4Header;
use super::ipv4_packet::{Ipv4Packet, MAX_PACKET_LENGTH};
use super::packetizer::Packetizer;
use super::selector::Selector;
use super::socks5::{self, SocksReplyParser};
use super::transport_header::TransportHeader;

const TAG: &str = "UdpConnection";

pub const IDLE_TIMEOUT_SECONDS: u64 = 2 * 60;

enum UdpSocksState {
    Disabled,
    SendGreeting {
        proxy_addr: SocketAddr,
        pos: usize,
    },
    RecvMethod {
        proxy_addr: SocketAddr,
        buf: [u8; 2],
        pos: usize,
    },
    SendAssoc {
        proxy_addr: SocketAddr,
        buf: [u8; 10],
        pos: usize,
    },
    RecvAssocReply {
        proxy_addr: SocketAddr,
        parser: SocksReplyParser,
    },
    Ready,
}

impl UdpSocksState {
    fn is_pending(&self) -> bool {
        !matches!(self, UdpSocksState::Disabled | UdpSocksState::Ready)
    }
}

struct Socks5DatagramSender<'a> {
    socket: &'a mut UdpSocket,
    dst: SocketAddrV4,
}

impl<'a> DatagramSender for Socks5DatagramSender<'a> {
    fn send(&mut self, buf: &[u8]) -> io::Result<usize> {
        let hdr = socks5::encode_udp_header(self.dst);
        let mut frame = Vec::with_capacity(hdr.len() + buf.len());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(buf);
        let sent = self.socket.send(&frame)?;
        if sent < hdr.len() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Short SOCKS5 UDP datagram write",
            ));
        }
        Ok(sent - hdr.len())
    }
}

struct Socks5DatagramReceiver<'a> {
    socket: &'a mut UdpSocket,
    rx_buf: &'a mut Vec<u8>,
}

impl<'a> DatagramReceiver for Socks5DatagramReceiver<'a> {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.socket.recv(self.rx_buf)?;
        match socks5::decode_udp_packet(&self.rx_buf[..n]) {
            Some((_, payload)) => {
                let len = cmp::min(payload.len(), buf.len());
                buf[..len].copy_from_slice(&payload[..len]);
                Ok(len)
            }
            None => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Ignoring invalid or fragmented SOCKS5 UDP packet",
            )),
        }
    }
}

pub struct UdpConnection {
    self_weak: Weak<RefCell<UdpConnection>>,
    id: ConnectionId,
    client: Weak<RefCell<Client>>,
    socket: Option<UdpSocket>,
    ctrl_stream: Option<TcpStream>,
    socks_state: UdpSocksState,
    socks_enabled: bool,
    socks_rx_buf: Vec<u8>,
    interests: Ready,
    token: Token,
    client_to_network: DatagramBuffer,
    network_to_client: Packetizer,
    closed: bool,
    idle_since: Instant,
}

impl UdpConnection {
    #[allow(clippy::needless_pass_by_value)] // semantically, headers are consumed
    pub fn create(
        selector: &mut Selector,
        id: ConnectionId,
        client: Weak<RefCell<Client>>,
        ipv4_header: Ipv4Header,
        transport_header: TransportHeader,
        socks_proxy: Option<SocketAddr>,
        dns_udp: Option<SocketAddr>,
    ) -> io::Result<Rc<RefCell<Self>>> {
        cx_info!(target: TAG, id, "Open");
        let dst = id.rewritten_destination();
        let redirect_dns = if dst.port() == 53 { dns_udp } else { None };
        let use_socks = if redirect_dns.is_some() {
            None
        } else {
            socks_proxy.filter(|_| !dst.ip().is_loopback())
        };
        let (socket, ctrl_stream, socks_state, socks_enabled, interests) = match (redirect_dns, use_socks) {
            (Some(dns_addr), _) => {
                let autobind_addr = SocketAddr::new(Ipv4Addr::new(0, 0, 0, 0).into(), 0);
                let udp = UdpSocket::bind(&autobind_addr)?;
                udp.connect(dns_addr)?;
                (
                    Some(udp),
                    None,
                    UdpSocksState::Disabled,
                    false,
                    Ready::readable(),
                )
            }
            (None, Some(proxy_addr)) => {
                let ctrl = TcpStream::connect(&proxy_addr)?;
                (
                    None,
                    Some(ctrl),
                    UdpSocksState::SendGreeting { proxy_addr, pos: 0 },
                    true,
                    Ready::writable(),
                )
            }
            (None, None) => {
                let udp = Self::create_socket(&id)?;
                (
                    Some(udp),
                    None,
                    UdpSocksState::Disabled,
                    false,
                    Ready::readable(),
                )
            }
        };
        let packetizer = Packetizer::new(&ipv4_header, &transport_header);
        let socks_rx_buf = if socks_enabled {
            vec![0u8; MAX_PACKET_LENGTH + 64]
        } else {
            Vec::new()
        };
        let rc = Rc::new(RefCell::new(Self {
            self_weak: Weak::new(),
            id,
            client,
            socket,
            ctrl_stream,
            socks_state,
            socks_enabled,
            socks_rx_buf,
            interests,
            token: Token(0), // default value, will be set afterwards
            client_to_network: DatagramBuffer::new(4 * MAX_PACKET_LENGTH),
            network_to_client: packetizer,
            closed: false,
            idle_since: Instant::now(),
        }));

        {
            let mut self_ref = rc.borrow_mut();
            self_ref.self_weak = Rc::downgrade(&rc);

            let rc2 = rc.clone();
            // must anotate selector type: https://stackoverflow.com/a/44004103/1987178
            let handler =
                move |selector: &mut Selector, event| rc2.borrow_mut().on_ready(selector, event);
            let token = if let Some(ref ctrl) = self_ref.ctrl_stream {
                selector.register(ctrl, handler, interests, PollOpt::level())?
            } else {
                selector.register(
                    self_ref.socket.as_ref().unwrap(),
                    handler,
                    interests,
                    PollOpt::level(),
                )?
            };
            self_ref.token = token;
        }
        Ok(rc)
    }

    fn create_socket(id: &ConnectionId) -> io::Result<UdpSocket> {
        let autobind_addr = SocketAddr::new(Ipv4Addr::new(0, 0, 0, 0).into(), 0);
        let udp_socket = UdpSocket::bind(&autobind_addr)?;
        udp_socket.connect(id.rewritten_destination().into())?;
        Ok(udp_socket)
    }

    fn remove_from_router(&self) {
        // route is embedded in router which is embedded in client: the client necessarily exists
        let client_rc = self.client.upgrade().expect("Expected client not found");
        let mut client = client_rc.borrow_mut();
        client.router().remove(self);
    }

    fn on_ready(&mut self, selector: &mut Selector, event: Event) {
        #[allow(clippy::match_wild_err_arm)]
        match self.process(selector, event) {
            Ok(_) => (),
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                cx_debug!(target: TAG, self.id, "Spurious event, ignoring")
            }
            Err(_) => panic!("Unexpected unhandled error"),
        }
    }

    // return Err(err) with err.kind() == io::ErrorKind::WouldBlock on spurious event
    fn process(&mut self, selector: &mut Selector, event: Event) -> io::Result<()> {
        if !self.closed {
            self.touch();
            let ready = event.readiness();
            if ready.is_readable() || ready.is_writable() {
                if self.socks_state.is_pending() {
                    self.process_socks_handshake(selector);
                } else {
                    if ready.is_writable() {
                        self.process_send(selector)?;
                    }
                    if !self.closed && ready.is_readable() {
                        self.process_receive(selector)?;
                    }
                }
                if !self.closed {
                    self.update_interests(selector);
                }
            } else {
                // error or hup
                self.close(selector);
            }
            if self.closed {
                // on_ready is not called from the router, so the connection must remove itself
                self.remove_from_router();
            }
        }
        Ok(())
    }

    // return Err(err) with err.kind() == io::ErrorKind::WouldBlock on spurious event
    fn process_send(&mut self, selector: &mut Selector) -> io::Result<()> {
        match self.write() {
            Ok(_) => (),
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                cx_debug!(target: TAG, self.id, "Spurious event, ignoring")
            }
            Err(err) => {
                if err.kind() == io::ErrorKind::WouldBlock {
                    // rethrow
                    return Err(err);
                }
                cx_error!(
                    target: TAG,
                    self.id,
                    "Cannot write: [{:?}] {}",
                    err.kind(),
                    err
                );
                self.close(selector);
            }
        }
        Ok(())
    }

    // return Err(err) with err.kind() == io::ErrorKind::WouldBlock on spurious event
    fn process_receive(&mut self, selector: &mut Selector) -> io::Result<()> {
        match self.read(selector) {
            Ok(_) => (),
            Err(err) => {
                if err.kind() == io::ErrorKind::WouldBlock {
                    // rethrow
                    return Err(err);
                }
                cx_error!(
                    target: TAG,
                    self.id,
                    "Cannot read: [{:?}] {}",
                    err.kind(),
                    err
                );
                self.close(selector);
            }
        }
        Ok(())
    }

    fn process_socks_handshake(&mut self, selector: &mut Selector) {
        let mut associated_relay: Option<SocketAddr> = None;
        let result: io::Result<()> = (|| {
            let ctrl = self
                .ctrl_stream
                .as_mut()
                .expect("SOCKS5 control stream missing during UDP handshake");
            loop {
                match &mut self.socks_state {
                    UdpSocksState::Disabled | UdpSocksState::Ready => return Ok(()),
                    UdpSocksState::SendGreeting { proxy_addr, pos } => {
                        let proxy = *proxy_addr;
                        socks5::write_nonblocking(ctrl, &socks5::GREETING, pos)?;
                        self.socks_state = UdpSocksState::RecvMethod {
                            proxy_addr: proxy,
                            buf: [0; 2],
                            pos: 0,
                        };
                    }
                    UdpSocksState::RecvMethod {
                        proxy_addr,
                        buf,
                        pos,
                    } => {
                        let proxy = *proxy_addr;
                        socks5::read_exact_nonblocking(ctrl, buf, pos, 2)?;
                        if buf[0] != socks5::VERSION || buf[1] != socks5::METHOD_NO_AUTH {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "SOCKS5 rejected no-auth greeting: {:02x} {:02x}",
                                    buf[0], buf[1]
                                ),
                            ));
                        }
                        self.socks_state = UdpSocksState::SendAssoc {
                            proxy_addr: proxy,
                            buf: socks5::build_request(
                                socks5::CMD_UDP_ASSOCIATE,
                                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                            ),
                            pos: 0,
                        };
                    }
                    UdpSocksState::SendAssoc {
                        proxy_addr,
                        buf,
                        pos,
                    } => {
                        let proxy = *proxy_addr;
                        socks5::write_nonblocking(ctrl, buf, pos)?;
                        self.socks_state = UdpSocksState::RecvAssocReply {
                            proxy_addr: proxy,
                            parser: SocksReplyParser::new(),
                        };
                    }
                    UdpSocksState::RecvAssocReply { proxy_addr, parser } => {
                        if let Some(bound_addr) = parser.read_reply(ctrl)? {
                            associated_relay =
                                Some(socks5::resolve_udp_relay_addr(*proxy_addr, bound_addr));
                            return Ok(());
                        }
                        return Ok(());
                    }
                }
            }
        })();

        match result {
            Ok(()) => {
                if let Some(relay_addr) = associated_relay {
                    if let Err(err) = self.activate_socks_udp_socket(selector, relay_addr) {
                        cx_error!(
                            target: TAG,
                            self.id,
                            "Cannot bind/register SOCKS5 UDP socket: {}",
                            err
                        );
                        self.close(selector);
                    }
                }
            }
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => (),
            Err(err) => {
                cx_error!(
                    target: TAG,
                    self.id,
                    "SOCKS5 UDP ASSOCIATE failed: [{:?}] {}",
                    err.kind(),
                    err
                );
                self.close(selector);
            }
        }
    }

    fn activate_socks_udp_socket(
        &mut self,
        selector: &mut Selector,
        relay_addr: SocketAddr,
    ) -> io::Result<()> {
        let bind_ip: IpAddr = if relay_addr.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let udp_socket = UdpSocket::bind(&SocketAddr::new(bind_ip, 0))?;
        udp_socket.connect(relay_addr)?;

        if let Some(ref ctrl) = self.ctrl_stream {
            if let Err(err) = selector.deregister(ctrl, self.token) {
                cx_warn!(
                    target: TAG,
                    self.id,
                    "Fail to deregister SOCKS5 UDP control stream: {:?}",
                    err
                );
            }
        }

        let interests = if self.client_to_network.is_empty() {
            Ready::readable()
        } else {
            Ready::readable() | Ready::writable()
        };
        let rc2 = self
            .self_weak
            .upgrade()
            .expect("Expected UdpConnection weak ref");
        let handler =
            move |selector: &mut Selector, event| rc2.borrow_mut().on_ready(selector, event);
        let token = selector.register(&udp_socket, handler, interests, PollOpt::level())?;
        self.socket = Some(udp_socket);
        self.token = token;
        self.interests = interests;
        self.socks_state = UdpSocksState::Ready;
        Ok(())
    }

    fn read(&mut self, selector: &mut Selector) -> io::Result<()> {
        let socket = self.socket.as_mut().expect("UDP socket not initialized");
        let ipv4_packet = if self.socks_enabled {
            let mut receiver = Socks5DatagramReceiver {
                socket,
                rx_buf: &mut self.socks_rx_buf,
            };
            self.network_to_client.packetize(&mut receiver)?
        } else {
            self.network_to_client.packetize(socket)?
        };
        let client_rc = self.client.upgrade().expect("Expected client not found");
        match client_rc
            .borrow_mut()
            .send_to_client(selector, &ipv4_packet)
        {
            Ok(_) => {
                cx_debug!(
                    target: TAG,
                    self.id,
                    "Packet ({} bytes) sent to client",
                    ipv4_packet.length()
                );
                if log_enabled!(target: TAG, Level::Trace) {
                    cx_trace!(
                        target: TAG,
                        self.id,
                        "{}",
                        binary::build_packet_string(ipv4_packet.raw())
                    );
                }
            }
            Err(_) => cx_warn!(target: TAG, self.id, "Cannot send to client, drop packet"),
        }
        Ok(())
    }

    fn write(&mut self) -> io::Result<()> {
        let socket = self.socket.as_mut().expect("UDP socket not initialized");
        if self.socks_enabled {
            let mut sender = Socks5DatagramSender {
                socket,
                dst: self.id.rewritten_destination(),
            };
            self.client_to_network.write_to(&mut sender)?;
        } else {
            self.client_to_network.write_to(socket)?;
        }
        Ok(())
    }

    fn update_interests(&mut self, selector: &mut Selector) {
        if self.socks_state.is_pending() {
            let ready = match self.socks_state {
                UdpSocksState::SendGreeting { .. } | UdpSocksState::SendAssoc { .. } => {
                    Ready::writable()
                }
                UdpSocksState::RecvMethod { .. } | UdpSocksState::RecvAssocReply { .. } => {
                    Ready::readable()
                }
                _ => unreachable!(),
            };
            if self.interests != ready {
                self.interests = ready;
                if let Some(ref ctrl) = self.ctrl_stream {
                    selector
                        .reregister(ctrl, self.token, ready, PollOpt::level())
                        .expect("Cannot register SOCKS5 control stream on poll");
                }
            }
            return;
        }
        let ready = if self.client_to_network.is_empty() {
            Ready::readable()
        } else {
            Ready::readable() | Ready::writable()
        };
        cx_debug!(target: TAG, self.id, "interests: {:?}", ready);
        if self.interests != ready {
            // interests must be changed
            self.interests = ready;
            if let Some(ref socket) = self.socket {
                selector
                    .reregister(socket, self.token, ready, PollOpt::level())
                    .expect("Cannot register on poll");
            }
        }
    }

    fn touch(&mut self) {
        self.idle_since = Instant::now();
    }
}

impl Connection for UdpConnection {
    fn id(&self) -> &ConnectionId {
        &self.id
    }

    fn send_to_network(
        &mut self,
        selector: &mut Selector,
        _: &mut ClientChannel,
        ipv4_packet: &Ipv4Packet,
    ) {
        match self
            .client_to_network
            .read_from(ipv4_packet.payload().expect("No payload"))
        {
            Ok(_) => {
                self.update_interests(selector);
            }
            Err(err) => cx_warn!(
                target: TAG,
                self.id,
                "Cannot send to network, drop packet: {}",
                err
            ),
        }
    }

    fn close(&mut self, selector: &mut Selector) {
        cx_info!(target: TAG, self.id, "Close");
        self.closed = true;
        if let Some(ref socket) = self.socket {
            if let Err(err) = selector.deregister(socket, self.token) {
                // do not panic, this can happen in mio
                // see <https://github.com/Genymobile/gnirehtet/issues/136>
                cx_warn!(
                    target: TAG,
                    self.id,
                    "Fail to deregister UDP stream: {:?}",
                    err
                );
            }
        } else if let Some(ref ctrl) = self.ctrl_stream {
            if let Err(err) = selector.deregister(ctrl, self.token) {
                cx_warn!(
                    target: TAG,
                    self.id,
                    "Fail to deregister SOCKS5 UDP control stream: {:?}",
                    err
                );
            }
        }
        self.ctrl_stream = None;
        // socket will be closed by RAII
    }

    fn is_expired(&self) -> bool {
        self.idle_since.elapsed().as_secs() > IDLE_TIMEOUT_SECONDS
    }

    fn is_closed(&self) -> bool {
        self.closed
    }
}
