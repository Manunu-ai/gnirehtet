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

pub const PARAM_NONE: u8 = 0;
pub const PARAM_SERIAL: u8 = 1;
pub const PARAM_DNS_SERVERS: u8 = 1 << 1;
pub const PARAM_ROUTES: u8 = 1 << 2;
pub const PARAM_PORT: u8 = 1 << 3;
pub const PARAM_WG_CONFIG: u8 = 1 << 4;
pub const PARAM_SOCKS_PROXY: u8 = 1 << 5;
pub const PARAM_DNS_UDP: u8 = 1 << 6;

pub const DEFAULT_PORT: u16 = 31416;

pub struct CommandLineArguments {
    serial: Option<String>,
    dns_servers: Option<String>,
    routes: Option<String>,
    port: u16,
    wg_config: Option<String>,
    socks_proxy: Option<String>,
    dns_udp: Option<String>,
}

impl CommandLineArguments {
    // simple String as errors is sufficient, we never need to inspect them
    pub fn parse<S: Into<String>>(accepted_parameters: u8, args: Vec<S>) -> Result<Self, String> {
        let mut serial = None;
        let mut dns_servers = None;
        let mut routes = None;
        let mut port = 0;
        let mut wg_config = None;
        let mut socks_proxy = None;
        let mut dns_udp = None;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            let arg = arg.into();
            if (accepted_parameters & PARAM_DNS_SERVERS) != 0 && "-d" == arg {
                if dns_servers.is_some() {
                    return Err(String::from("DNS servers already set"));
                }
                if let Some(value) = iter.next() {
                    dns_servers = Some(value.into());
                } else {
                    return Err(String::from("Missing -d parameter"));
                }
            } else if (accepted_parameters & PARAM_ROUTES) != 0 && "-r" == arg {
                if routes.is_some() {
                    return Err(String::from("Routes already set"));
                }
                if let Some(value) = iter.next() {
                    routes = Some(value.into());
                } else {
                    return Err(String::from("Missing -r parameter"));
                }
            } else if (accepted_parameters & PARAM_PORT) != 0 && "-p" == arg {
                if port != 0 {
                    return Err(String::from("Port already set"));
                }
                if let Some(value) = iter.next() {
                    port = value.into().parse().unwrap();
                    if port == 0 {
                        return Err(String::from("Invalid port: 0"));
                    }
                } else {
                    return Err(String::from("Missing -p parameter"));
                }
            } else if (accepted_parameters & PARAM_WG_CONFIG) != 0
                && ("-w" == arg || "--wg" == arg)
            {
                if wg_config.is_some() {
                    return Err(String::from("WireGuard config already set"));
                }
                if let Some(value) = iter.next() {
                    wg_config = Some(value.into());
                } else {
                    return Err(String::from("Missing -w parameter"));
                }
            } else if (accepted_parameters & PARAM_SOCKS_PROXY) != 0
                && ("-x" == arg || "--socks" == arg)
            {
                if socks_proxy.is_some() {
                    return Err(String::from("SOCKS5 proxy already set"));
                }
                if let Some(value) = iter.next() {
                    socks_proxy = Some(value.into());
                } else {
                    return Err(String::from("Missing -x parameter"));
                }
            } else if (accepted_parameters & PARAM_DNS_UDP) != 0 && "--dns-udp" == arg {
                if dns_udp.is_some() {
                    return Err(String::from("DNS UDP forwarder already set"));
                }
                if let Some(value) = iter.next() {
                    dns_udp = Some(value.into());
                } else {
                    return Err(String::from("Missing --dns-udp parameter"));
                }
            } else if (accepted_parameters & PARAM_SERIAL) != 0 && serial.is_none() {
                serial = Some(arg);
            } else {
                return Err(format!("Unexpected argument: \"{}\"", arg));
            }
        }
        if port == 0 {
            port = DEFAULT_PORT;
        }
        Ok(Self {
            serial,
            dns_servers,
            routes,
            port,
            wg_config,
            socks_proxy,
            dns_udp,
        })
    }

    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    pub fn dns_servers(&self) -> Option<&str> {
        self.dns_servers.as_deref()
    }

    pub fn routes(&self) -> Option<&str> {
        self.routes.as_deref()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn wg_config(&self) -> Option<&str> {
        self.wg_config.as_deref()
    }

    pub fn socks_proxy(&self) -> Option<&str> {
        self.socks_proxy.as_deref()
    }

    pub fn dns_udp(&self) -> Option<&str> {
        self.dns_udp.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCEPT_ALL: u8 = PARAM_SERIAL | PARAM_DNS_SERVERS | PARAM_ROUTES;

    #[test]
    fn test_no_args() {
        let args = CommandLineArguments::parse(ACCEPT_ALL, Vec::<&str>::new()).unwrap();
        assert!(args.serial.is_none());
        assert!(args.dns_servers.is_none());
    }

    #[test]
    fn test_serial_only() {
        let raw_args = vec!["myserial"];
        let args = CommandLineArguments::parse(ACCEPT_ALL, raw_args).unwrap();
        assert_eq!("myserial", args.serial.unwrap());
    }

    #[test]
    fn test_invalid_paramater() {
        let raw_args = vec!["myserial", "other"];
        assert!(CommandLineArguments::parse(ACCEPT_ALL, raw_args).is_err());
    }

    #[test]
    fn test_dns_servers_only() {
        let raw_args = vec!["-d", "8.8.8.8"];
        let args = CommandLineArguments::parse(ACCEPT_ALL, raw_args).unwrap();
        assert!(args.serial.is_none());
        assert_eq!("8.8.8.8", args.dns_servers.unwrap());
    }

    #[test]
    fn test_serial_and_dns_servers() {
        let raw_args = vec!["myserial", "-d", "8.8.8.8"];
        let args = CommandLineArguments::parse(ACCEPT_ALL, raw_args).unwrap();
        assert_eq!("myserial", args.serial.unwrap());
        assert_eq!("8.8.8.8", args.dns_servers.unwrap());
    }

    #[test]
    fn test_dns_servers_and_serial() {
        let raw_args = vec!["-d", "8.8.8.8", "myserial"];
        let args = CommandLineArguments::parse(ACCEPT_ALL, raw_args).unwrap();
        assert_eq!("myserial", args.serial.unwrap());
        assert_eq!("8.8.8.8", args.dns_servers.unwrap());
    }

    #[test]
    fn test_serial_with_no_dns_servers_parameter() {
        let raw_args = vec!["myserial", "-d"];
        assert!(CommandLineArguments::parse(ACCEPT_ALL, raw_args).is_err());
    }

    #[test]
    fn test_no_dns_servers_parameter() {
        let raw_args = vec!["-d"];
        assert!(CommandLineArguments::parse(ACCEPT_ALL, raw_args).is_err());
    }

    #[test]
    fn test_routes_parameter() {
        let raw_args = vec!["-r", "1.2.3.0/24"];
        let args = CommandLineArguments::parse(ACCEPT_ALL, raw_args).unwrap();
        assert_eq!("1.2.3.0/24", args.routes.unwrap());
    }

    #[test]
    fn test_no_routes_parameter() {
        let raw_args = vec!["-r"];
        assert!(CommandLineArguments::parse(ACCEPT_ALL, raw_args).is_err());
    }

    #[test]
    fn test_wg_config_parameter() {
        let raw_args = vec!["-w", "wgcf-profile.conf"];
        let args = CommandLineArguments::parse(ACCEPT_ALL | PARAM_WG_CONFIG, raw_args).unwrap();
        assert_eq!("wgcf-profile.conf", args.wg_config().unwrap());
    }

    #[test]
    fn test_wg_config_long_flag_and_missing_value() {
        let raw_args = vec!["--wg", "my.conf", "myserial"];
        let args = CommandLineArguments::parse(ACCEPT_ALL | PARAM_WG_CONFIG, raw_args).unwrap();
        assert_eq!("my.conf", args.wg_config().unwrap());
        assert_eq!("myserial", args.serial().unwrap());

        assert!(CommandLineArguments::parse(ACCEPT_ALL | PARAM_WG_CONFIG, vec!["-w"]).is_err());
    }

    #[test]
    fn test_socks_proxy_parameter() {
        let raw_args = vec!["-x", "127.0.0.1:1080"];
        let args = CommandLineArguments::parse(ACCEPT_ALL | PARAM_SOCKS_PROXY, raw_args).unwrap();
        assert_eq!("127.0.0.1:1080", args.socks_proxy().unwrap());

        let raw_args_long = vec!["--socks", "127.0.0.1:9050", "myserial"];
        let args_long =
            CommandLineArguments::parse(ACCEPT_ALL | PARAM_SOCKS_PROXY, raw_args_long).unwrap();
        assert_eq!("127.0.0.1:9050", args_long.socks_proxy().unwrap());
        assert_eq!("myserial", args_long.serial().unwrap());

        assert!(CommandLineArguments::parse(ACCEPT_ALL | PARAM_SOCKS_PROXY, vec!["-x"]).is_err());
    }
}
