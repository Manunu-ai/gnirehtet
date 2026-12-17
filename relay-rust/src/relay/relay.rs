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

use chrono::Local;
use log::*;
use mio::Events;
use std::cell::RefCell;
use std::cmp::max;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use super::selector::Selector;
use super::tunnel_server::TunnelServer;
use super::udp_connection::IDLE_TIMEOUT_SECONDS;
use super::wg_config::WgConfig;

const TAG: &str = "Relay";
const CLEANING_INTERVAL_SECONDS: i64 = 60;
const WG_TICK_INTERVAL_MS: u64 = 250;

pub struct Relay {
    port: u16,
    wg_config: Option<WgConfig>,
    socks_proxy: Option<SocketAddr>,
    dns_udp: Option<SocketAddr>,
}

impl Relay {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            wg_config: None,
            socks_proxy: None,
            dns_udp: None,
        }
    }

    pub fn new_with_wg(port: u16, wg_config: Option<WgConfig>) -> Self {
        Self {
            port,
            wg_config,
            socks_proxy: None,
            dns_udp: None,
        }
    }

    pub fn new_with_options(
        port: u16,
        wg_config: Option<WgConfig>,
        socks_proxy: Option<SocketAddr>,
        dns_udp: Option<SocketAddr>,
    ) -> Self {
        Self {
            port,
            wg_config,
            socks_proxy,
            dns_udp,
        }
    }

    pub fn run(&self) -> io::Result<()> {
        let mut selector = Selector::create().unwrap();
        let tunnel_server = TunnelServer::create(
            self.port,
            &mut selector,
            self.wg_config.clone(),
            self.socks_proxy,
            self.dns_udp,
        )?;
        info!(target: TAG, "Relay server started");
        self.poll_loop(&mut selector, &tunnel_server)
    }

    fn poll_loop(
        &self,
        selector: &mut Selector,
        tunnel_server: &Rc<RefCell<TunnelServer>>,
    ) -> io::Result<()> {
        let mut events = Events::with_capacity(1024);
        // no connection may expire before the UDP idle timeout delay
        let mut next_cleaning_deadline = Local::now().timestamp() + IDLE_TIMEOUT_SECONDS as i64;
        let wg_enabled = self.wg_config.is_some();
        loop {
            retry_on_intr!({
                let timeout = if wg_enabled {
                    Some(Duration::from_millis(WG_TICK_INTERVAL_MS))
                } else {
                    let timeout_seconds = max(0, next_cleaning_deadline - Local::now().timestamp());
                    Some(Duration::new(timeout_seconds as u64, 0))
                };
                selector.poll(&mut events, timeout)
            })?;

            let now = Local::now().timestamp();
            if now >= next_cleaning_deadline {
                tunnel_server.borrow_mut().clean_up(selector);
                next_cleaning_deadline = now + CLEANING_INTERVAL_SECONDS;
            }
            if wg_enabled {
                tunnel_server.borrow_mut().tick_tunnels(selector);
            } else if events.is_empty() && now < next_cleaning_deadline {
                debug!(
                    target: TAG,
                    "Spurious wakeup: poll() returned without any event"
                );
                continue;
            }

            if !events.is_empty() {
                selector.run_handlers(&events);
            }
        }
    }
}
