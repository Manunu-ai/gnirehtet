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

mod relay;
pub use crate::relay::byte_buffer;
pub use crate::relay::WgConfig;

use crate::relay::Relay;
use std::io;
use std::net::SocketAddr;

pub fn relay(port: u16) -> io::Result<()> {
    Relay::new(port).run()
}

pub fn relay_with_wg(port: u16, wg_config: Option<WgConfig>) -> io::Result<()> {
    Relay::new_with_wg(port, wg_config).run()
}

pub fn relay_with_socks(
    port: u16,
    socks_proxy: Option<SocketAddr>,
    dns_udp: Option<SocketAddr>,
) -> io::Result<()> {
    Relay::new_with_options(port, None, socks_proxy, dns_udp).run()
}
