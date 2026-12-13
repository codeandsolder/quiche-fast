// Copyright (C) 2021, Cloudflare, Inc.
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

use std::time::Duration;

use crate::Config;
use crate::CongestionControlAlgorithm;
use crate::FlowControlLimits;
use crate::Result;

/// Queue limits for an enabled QUIC DATAGRAM extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct DatagramQueueLimits {
    /// Maximum queued incoming datagrams.
    pub receive: usize,
    /// Maximum queued outgoing datagrams.
    pub send: usize,
}

impl Default for DatagramQueueLimits {
    fn default() -> Self {
        Self {
            receive: 65_536,
            send: 65_536,
        }
    }
}

/// Declarative connection policy, independent of the socket runtime.
///
/// This is a ready-to-use HTTP/3 application profile rather than the
/// low-level defaults of a fresh [`Config`]. TLS credentials, logging sinks,
/// session state, socket capabilities and runtime queues belong to callers.
/// TLS overrides are optional so a supplied TLS context can retain its own
/// verification and early-data policy.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent QUIC protocol options may be enabled in any combination"
)]
pub struct TransportSettings {
    /// Application protocol identifiers (ALPN), in preference order.
    pub alpn: Vec<Vec<u8>>,
    /// Initial flow-control credit and receive window ceilings.
    pub flow: FlowControlLimits,
    /// Local idle timeout in milliseconds; `None` disables the local timeout.
    pub max_idle_timeout_ms: Option<u64>,
    /// Enable DATAGRAM support with the specified queues, or disable it.
    pub datagrams: Option<DatagramQueueLimits>,
    /// Override TLS peer verification; `None` retains context policy.
    pub verify_peer: Option<bool>,
    /// Override TLS early data; `None` retains context policy.
    pub enable_early_data: Option<bool>,
    /// Disable active migration (passive NAT rebinding remains supported).
    pub disable_active_migration: bool,
    /// Advertised active connection ID limit (at least two).
    pub active_connection_id_limit: u64,
    /// Maximum received UDP payload in bytes.
    pub max_recv_udp_payload_size: usize,
    /// Maximum sent UDP payload in bytes.
    pub max_send_udp_payload_size: usize,
    /// Congestion control algorithm.
    pub cc_algorithm: CongestionControlAlgorithm,
    /// Initial RTT estimate in milliseconds.
    pub initial_rtt_ms: u64,
    /// Initial congestion window in packets.
    pub initial_congestion_window_packets: usize,
    /// Enable relaxed loss detection on spurious loss.
    pub enable_relaxed_loss_threshold: bool,
    /// Enable path MTU discovery.
    pub discover_path_mtu: bool,
    /// Failed PMTU probes per size before rejection; zero uses the core
    /// default.
    pub pmtud_max_probes: u8,
    /// Enable `HyStart`++ for Reno/CUBIC.
    pub enable_hystart: bool,
    /// Override packet pacing; `None` retains the runtime's default.
    /// The socket runtime must honor release times when pacing is enabled.
    pub enable_pacing: Option<bool>,
    /// Maximum pacing rate in bytes per second.
    pub max_pacing_rate: Option<u64>,
    /// Send advisory `STREAMS_BLOCKED` frames.
    pub enable_send_streams_blocked: bool,
    /// Send GREASE values.
    pub grease: bool,
    /// Anti-amplification limit factor.
    pub max_amplification_factor: usize,
    /// Send capacity multiplier.
    pub send_capacity_factor: f64,
    /// Advertised ACK delay exponent.
    pub ack_delay_exponent: u64,
    /// Advertised maximum ACK delay in milliseconds.
    pub max_ack_delay: u64,
    /// Maximum queued `PATH_CHALLENGE` frames.
    pub max_path_challenge_recv_queue_len: usize,
    /// Initial stateless reset token (server only).
    pub stateless_reset_token: Option<u128>,
    /// Prevent destination connection ID reuse on different paths.
    pub disable_dcid_reuse: bool,
    /// Bytes available to track unknown transport parameters.
    pub track_unknown_transport_parameters: Option<usize>,
}

impl Default for TransportSettings {
    fn default() -> Self {
        let wire = crate::TransportParams::default();
        let recovery = crate::recovery::RecoveryConfig::default();
        let options = crate::ConnectionOptions::default();
        Self {
            alpn: crate::h3::APPLICATION_PROTOCOL
                .iter()
                .map(|value| value.to_vec())
                .collect(),
            flow: FlowControlLimits::default(),
            max_idle_timeout_ms: Some(56_000),
            datagrams: Some(DatagramQueueLimits::default()),
            verify_peer: None,
            enable_early_data: None,
            disable_active_migration: true,
            active_connection_id_limit: wire.active_conn_id_limit,
            max_recv_udp_payload_size: 1350,
            max_send_udp_payload_size: 1350,
            cc_algorithm: recovery.cc_algorithm,
            initial_rtt_ms: crate::DEFAULT_INITIAL_RTT_MS,
            initial_congestion_window_packets: recovery
                .initial_congestion_window_packets,
            enable_relaxed_loss_threshold: recovery.enable_relaxed_loss_threshold,
            discover_path_mtu: false,
            pmtud_max_probes: crate::pmtud::Config::default().max_probes,
            enable_hystart: recovery.hystart,
            enable_pacing: None,
            max_pacing_rate: recovery.max_pacing_rate,
            enable_send_streams_blocked: options.enable_send_streams_blocked,
            grease: options.grease,
            max_amplification_factor: options.max_amplification_factor,
            send_capacity_factor: crate::TX_CAP_FACTOR,
            ack_delay_exponent: wire.ack_delay_exponent,
            max_ack_delay: wire.max_ack_delay,
            max_path_challenge_recv_queue_len: options
                .path_challenge_recv_max_queue_len,
            stateless_reset_token: wire.stateless_reset_token,
            disable_dcid_reuse: options.disable_dcid_reuse,
            track_unknown_transport_parameters: None,
        }
    }
}

impl TransportSettings {
    /// Apply a complete application profile using the core protocol bounds.
    ///
    /// # Errors
    /// Returns an error if ALPN is invalid or rejected by the TLS context.
    pub fn apply(&self, config: &mut Config) -> Result<()> {
        let alpns: Vec<_> = self.alpn.iter().map(Vec::as_slice).collect();
        config.set_application_protos(&alpns)?;
        config.set_flow_control_limits(self.flow);
        config.set_max_idle_timeout(self.max_idle_timeout_ms.unwrap_or_default());
        if let Some(queues) = self.datagrams {
            config.enable_dgram(true, queues.receive, queues.send);
        } else {
            config.enable_dgram(false, 0, 0);
        }
        if let Some(verify) = self.verify_peer {
            config.verify_peer(verify);
        }
        if let Some(early_data) = self.enable_early_data {
            config.tls_ctx.set_early_data_enabled(early_data);
        }
        config.set_disable_active_migration(self.disable_active_migration);
        config.set_active_connection_id_limit(
            self.active_connection_id_limit.max(2),
        );
        config.set_max_recv_udp_payload_size(self.max_recv_udp_payload_size);
        config.set_max_send_udp_payload_size(self.max_send_udp_payload_size);
        config.set_cc_algorithm(self.cc_algorithm);
        config.set_initial_rtt(Duration::from_millis(self.initial_rtt_ms));
        config.set_initial_congestion_window_packets(
            self.initial_congestion_window_packets,
        );
        config.set_enable_relaxed_loss_threshold(
            self.enable_relaxed_loss_threshold,
        );
        config.discover_pmtu(self.discover_path_mtu);
        config.set_pmtud_max_probes(self.pmtud_max_probes);
        config.enable_hystart(self.enable_hystart);
        if let Some(pacing) = self.enable_pacing {
            config.enable_pacing(pacing);
        }
        config.recovery.max_pacing_rate = self.max_pacing_rate;
        config.set_enable_send_streams_blocked(self.enable_send_streams_blocked);
        config.grease(self.grease);
        config.set_max_amplification_factor(self.max_amplification_factor);
        config.set_send_capacity_factor(self.send_capacity_factor);
        config.set_ack_delay_exponent(self.ack_delay_exponent);
        config.set_max_ack_delay(self.max_ack_delay);
        config.set_path_challenge_recv_max_queue_len(
            self.max_path_challenge_recv_queue_len,
        );
        config.set_stateless_reset_token(self.stateless_reset_token);
        config.set_disable_dcid_reuse(self.disable_dcid_reuse);
        config.track_unknown_transport_params =
            self.track_unknown_transport_parameters;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::Pipe;

    #[test]
    fn unspecified_pacing_preserves_runtime_policy() -> Result<()> {
        let mut config = Pipe::default_config("cubic")?;
        let settings = TransportSettings::default();
        for expected in [true, false] {
            config.enable_pacing(expected);
            settings.apply(&mut config)?;
            let mut pipe = Pipe::with_config(&mut config)?;
            pipe.handshake()?;
            assert_eq!(pipe.client.pacing_enabled(), expected);
            assert_eq!(pipe.server.pacing_enabled(), expected);
        }
        Ok(())
    }

    #[test]
    fn transport_profile_negotiates_and_replaces_connection_policy() -> Result<()>
    {
        let mut config = Pipe::default_config("cubic")?;
        let mut settings = TransportSettings {
            max_idle_timeout_ms: Some(12_345),
            max_recv_udp_payload_size: 1450,
            active_connection_id_limit: 7,
            ack_delay_exponent: 5,
            max_ack_delay: 17,
            disable_active_migration: true,
            enable_pacing: Some(true),
            ..Default::default()
        };
        settings.apply(&mut config)?;
        let mut pipe = Pipe::with_config(&mut config)?;
        pipe.handshake()?;
        for conn in [&pipe.client, &pipe.server] {
            let peer = conn
                .peer_transport_params()
                .ok_or(crate::Error::InvalidState)?;
            assert_eq!(peer.max_idle_timeout, 12_345);
            assert_eq!(peer.max_udp_payload_size, 1450);
            assert_eq!(peer.active_conn_id_limit, 7);
            assert_eq!(peer.ack_delay_exponent, 5);
            assert_eq!(peer.max_ack_delay, 17);
            assert!(peer.disable_active_migration);
            assert!(conn.dgram_max_writable_len().is_some());
            assert!(conn.pacing_enabled());
        }
        settings.datagrams = None;
        settings.max_idle_timeout_ms = None;
        settings.active_connection_id_limit = 0;
        settings.disable_active_migration = false;
        settings.enable_pacing = Some(false);
        settings.apply(&mut config)?;
        let mut pipe = Pipe::with_config(&mut config)?;
        pipe.handshake()?;
        for conn in [&pipe.client, &pipe.server] {
            let peer = conn
                .peer_transport_params()
                .ok_or(crate::Error::InvalidState)?;
            assert_eq!(peer.max_idle_timeout, 0);
            assert_eq!(peer.active_conn_id_limit, 2);
            assert!(!peer.disable_active_migration);
            assert!(peer.max_datagram_frame_size.is_none());
            assert!(conn.dgram_max_writable_len().is_none());
            assert!(!conn.pacing_enabled());
        }
        Ok(())
    }
}
