// Copyright (C) 2024, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Configuration for the h3i client.

use std::io;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use url::Position;
use url::Url;

/// The logical HTTP authority and optional transport address override.
#[derive(Clone)]
pub struct Endpoint {
    url: Url,
    pub connect_to: Option<SocketAddr>,
    pub source_port: u16,
}

impl Endpoint {
    /// Parse a hostname, IPv4 address or bracketed IPv6 address, optionally
    /// followed by a port. HTTPS's default port is 443.
    ///
    /// # Errors
    /// Returns invalid input if the authority is malformed.
    pub fn new(authority: &str) -> io::Result<Self> {
        if authority.is_empty() ||
            authority.chars().any(|character| {
                character.is_control() ||
                    character.is_whitespace() ||
                    matches!(character, '/' | '?' | '#' | '@' | '\\')
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid server authority",
            ));
        }
        let url =
            Url::parse(&format!("https://{authority}")).map_err(|error| {
                io::Error::new(io::ErrorKind::InvalidInput, error)
            })?;
        if url.host().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing server host",
            ));
        }
        Ok(Self {
            url,
            connect_to: None,
            source_port: 0,
        })
    }

    /// Canonical HTTP authority for request construction.
    #[must_use = "the authority identifies the HTTP origin"]
    pub fn authority(&self) -> &str {
        &self.url[Position::BeforeHost..Position::AfterPort]
    }

    /// Hostname without the port or IPv6 brackets.
    #[must_use = "the hostname is used for TLS identity"]
    pub fn host(&self) -> &str {
        self.url
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
    }

    /// Resolve the peer and a compatible wildcard bind address.
    ///
    /// # Errors
    /// Returns address resolution errors or an empty DNS result.
    pub fn socket_addresses(&self) -> io::Result<(SocketAddr, SocketAddr)> {
        let peer = self.connect_to.map_or_else(
            || {
                self.url
                    .socket_addrs(|| None)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "no addresses for server",
                        )
                    })
            },
            Ok,
        )?;
        let ip = if peer.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        Ok((peer, SocketAddr::new(ip, self.source_port)))
    }
}

/// Server details and QUIC connection properties.
#[derive(Clone)]
pub struct Config {
    pub endpoint: Endpoint,
    /// Suppress the TLS server-name extension.
    pub omit_sni: bool,
    /// Shared wire configuration for synchronous and asynchronous clients.
    pub transport: quiche::TransportSettings,
    /// Serialized session for resumption.
    pub session: Option<Vec<u8>>,
}

impl Config {
    /// Construct a configuration for a valid authority using the same defaults
    /// as the command line.
    ///
    /// # Errors
    /// Returns invalid input if the server authority is malformed.
    pub fn new(authority: &str) -> io::Result<Self> {
        Ok(Self {
            endpoint: Endpoint::new(authority)?,
            omit_sni: false,
            transport: quiche::TransportSettings {
                max_idle_timeout_ms: Some(5_000),
                datagrams: None,
                verify_peer: Some(true),
                enable_early_data: Some(false),
                enable_send_streams_blocked: true,
                grease: false,
                ..Default::default()
            },
            session: None,
        })
    }

    /// Validate mutable transport settings before opening a socket.
    ///
    /// # Errors
    /// Returns invalid input for a non-finite or negative capacity factor.
    pub fn validate(&self) -> io::Result<()> {
        if !self.transport.send_capacity_factor.is_finite() ||
            self.transport.send_capacity_factor < 0.0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send capacity factor must be finite and nonnegative",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Config;
    use super::Endpoint;

    #[test]
    fn authority_and_transport_override_are_independent() -> std::io::Result<()> {
        let mut endpoint = Endpoint::new("example.org:8443")?;
        endpoint.connect_to =
            Some("[::1]:4433".parse().map_err(std::io::Error::other)?);
        endpoint.source_port = 12_345;
        let (peer, bind) = endpoint.socket_addresses()?;
        assert_eq!(endpoint.authority(), "example.org:8443");
        assert_eq!(endpoint.host(), "example.org");
        assert_eq!(peer.to_string(), "[::1]:4433");
        assert_eq!(bind.to_string(), "[::]:12345");
        for (authority, host, port) in
            [("127.0.0.1", "127.0.0.1", 443), ("[::1]:8443", "::1", 8443)]
        {
            let endpoint = Endpoint::new(authority)?;
            assert_eq!(endpoint.host(), host);
            assert_eq!(endpoint.socket_addresses()?.0.port(), port);
        }
        Ok(())
    }

    #[test]
    fn invalid_authorities_and_capacity_factors_return_errors()
    -> std::io::Result<()> {
        for authority in [
            "",
            "https://example.org",
            "example.org/path",
            "a@b",
            "example.org:65536",
            "[::1",
            "a b",
        ] {
            assert!(Endpoint::new(authority).is_err(), "{authority}");
        }
        let mut config = Config::new("example.org")?;
        for factor in [f64::NAN, f64::INFINITY, -1.0] {
            config.transport.send_capacity_factor = factor;
            assert!(config.validate().is_err());
        }
        config.transport.send_capacity_factor = 0.0;
        config.validate()?;
        config.session = Some(vec![1, 2, 3]);
        config.transport.datagrams = Some(quiche::DatagramQueueLimits::default());
        let cloned = config.clone();
        assert_eq!(cloned.session, config.session);
        assert_eq!(cloned.transport.datagrams, config.transport.datagrams);
        Ok(())
    }
}
