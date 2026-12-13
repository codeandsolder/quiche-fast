// Copyright (C) 2025, Cloudflare, Inc.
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

use serde_with::DurationMilliSeconds;
use serde_with::serde_as;
use std::time::Duration;

pub use qlog::writer::QlogCompression;

/// QUIC configuration parameters.
#[serde_as]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "These are independent protocol and deployment options, not mutually exclusive states"
)]
#[non_exhaustive]
pub struct QuicSettings {
    /// Connection protocol policy shared with synchronous quiche users.
    pub transport: quiche::TransportSettings,

    /// Whether to validate client IPs in QUIC initials.
    ///
    /// If set to `true`, any received QUIC initial will immediately spawn a
    /// connection and start crypto operations for the handshake. Otherwise,
    /// the client is asked to execute a stateless retry first (the default).
    pub disable_client_ip_validation: bool,

    /// Path to a file in which TLS secrets will be logged in
    /// [SSLKEYLOGFILE format](https://tlswg.org/sslkeylogfile/draft-ietf-tls-keylogfile.html).
    pub keylog_file: Option<String>,

    /// Path to a directory where QLOG files will be saved.
    pub qlog_dir: Option<String>,

    /// Compression applied to QLOG output files.
    ///
    /// Defaults to [`QlogCompression::None`], preserving the historical
    /// behavior of emitting raw `.sqlog` files. The `Gzip` and `Zstd`
    /// variants require the `qlog-gzip` and `qlog-zstd` Cargo features
    /// (both enabled by default); builds that disable those features
    /// cannot reference the corresponding variant.
    #[serde(default, deny_unknown_fields)]
    pub qlog_compression: QlogCompression,

    /// Optionally enables expensive versions of the
    /// `accepted_initial_quic_packet_count`
    /// and `rejected_initial_quic_packet_count` metrics.
    ///
    /// The expensive versions add a label for the peer IP subnet (`/24` for
    /// IPv4, `/32` for IPv6). They thus generate many more time series if
    /// peers are arbitrary eyeballs from the global internet.
    pub enable_expensive_packet_count_metrics: bool,

    /// Forwards [`quiche`] log records to the active [`tracing`] subscriber.
    ///
    /// Defaults to `false`.
    ///
    /// # Warning
    /// This should **only be used for local debugging**. `quiche` can emit lots
    /// (and lots, and lots) of logs (the TRACE level emits a log record for
    /// every packet and frame) and you can very easily overwhelm your
    /// logging pipeline.
    pub capture_quiche_logs: bool,

    /// A timeout for the QUIC handshake, in milliseconds.
    ///
    /// For connections that accept 0-RTT early data, the application is
    /// started before the handshake completes, but the timeout still applies
    /// until the handshake completes.
    ///
    /// Disabled by default.
    #[serde(rename = "handshake_timeout_ms")]
    #[serde_as(as = "Option<DurationMilliSeconds>")]
    pub handshake_timeout: Option<Duration>,

    /// The maximum number of newly-created connections that will be queued for
    /// the application to receive. Must be nonzero and within Tokio channel
    /// capacity. The client router also validates this setting.
    ///
    /// Defaults to 1024 connections.
    #[serde(default = "QuicSettings::default_listen_backlog")]
    pub listen_backlog: usize,

    /// Configures whether the IO worker borrows its egress scratch buffer from
    /// a per-worker-thread pool that is shared across connections, instead of
    /// holding a persistent buffer for each connection's entire lifetime.
    ///
    /// Pooling stops idle connections from pinning a large egress buffer, which
    /// reduces steady-state heap usage when many connections are idle. Setting
    /// this to `false` restores the previous behavior of a persistent
    /// per-connection buffer (owned by the IO worker), which is useful as a
    /// runtime fallback.
    ///
    /// Defaults to `true`.
    #[serde(default = "QuicSettings::default_pool_send_buffer")]
    pub pool_send_buffer: bool,
}

impl QuicSettings {
    #[inline]
    const fn default_pool_send_buffer() -> bool {
        true
    }

    #[inline]
    const fn default_listen_backlog() -> usize {
        // With a worst-case one-minute timeout and 4096 concurrent handshakes,
        // at least 70 connections are dequeued per second. A backlog of 1024
        // therefore limits queueing latency to about 15 seconds.
        1024
    }
}

impl Default for QuicSettings {
    fn default() -> Self {
        Self {
            transport: quiche::TransportSettings::default(),
            disable_client_ip_validation: false,
            keylog_file: None,
            qlog_dir: None,
            qlog_compression: QlogCompression::None,
            enable_expensive_packet_count_metrics: false,
            capture_quiche_logs: false,
            handshake_timeout: None,
            listen_backlog: Self::default_listen_backlog(),
            pool_send_buffer: Self::default_pool_send_buffer(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::QuicSettings;
    use std::time::Duration;

    #[test]
    fn omitted_settings_match_programmatic_defaults()
    -> Result<(), serde_json::Error> {
        let decoded: QuicSettings = serde_json::from_str("{}")?;
        let defaults = QuicSettings::default();
        assert_eq!(
            serde_json::to_value(&decoded)?,
            serde_json::to_value(&defaults)?
        );
        assert_eq!(decoded.transport.alpn, defaults.transport.alpn);
        Ok(())
    }

    #[test]
    fn flow_control_fields_share_defaults_and_preserve_explicit_zero()
    -> Result<(), serde_json::Error> {
        let settings: QuicSettings = serde_json::from_str(
            r#"{"transport":{"flow":{"initial_max_data":0,"initial_max_streams_bidi":42,"max_stream_window":9000}}}"#,
        )?;
        let defaults = quiche::FlowControlLimits::default();
        assert_eq!(settings.transport.flow, quiche::FlowControlLimits {
            initial_max_data: 0,
            initial_max_streams_bidi: 42,
            max_stream_window: 9000,
            ..defaults
        });
        let encoded = serde_json::to_value(&settings)?;
        assert_eq!(encoded["transport"]["flow"]["initial_max_data"], 0);
        assert_eq!(encoded["transport"]["flow"]["initial_max_streams_bidi"], 42);
        assert_eq!(encoded["transport"]["flow"]["max_stream_window"], 9000);
        Ok(())
    }

    #[test]
    fn transport_policy_serializes_canonical_values()
    -> Result<(), serde_json::Error> {
        let settings: QuicSettings = serde_json::from_str(
            r#"{"transport":{
            "cc_algorithm":"bbr2", "datagrams":null, "verify_peer":false,
            "enable_early_data":true, "enable_pacing":true,
            "initial_rtt_ms":123, "alpn":[[104,51],[104,113]]
        }}"#,
        )?;
        assert_eq!(
            settings.transport.cc_algorithm,
            quiche::CongestionControlAlgorithm::Bbr2Gcongestion
        );
        assert!(settings.transport.datagrams.is_none());
        assert_eq!(settings.transport.verify_peer, Some(false));
        assert_eq!(settings.transport.enable_early_data, Some(true));
        assert!(settings.transport.enable_pacing);
        assert_eq!(settings.transport.initial_rtt_ms, 123);
        assert_eq!(settings.transport.alpn, [b"h3".to_vec(), b"hq".to_vec()]);
        let encoded = serde_json::to_value(&settings)?;
        assert_eq!(encoded["transport"]["cc_algorithm"], "bbr2_gcongestion");
        assert!(encoded["transport"]["datagrams"].is_null());
        assert_eq!(encoded["transport"]["verify_peer"], false);
        assert_eq!(encoded["transport"]["enable_early_data"], true);
        let roundtrip: QuicSettings = serde_json::from_value(encoded.clone())?;
        assert_eq!(serde_json::to_value(roundtrip)?, encoded);
        Ok(())
    }

    #[test]
    fn obsolete_and_misspelled_settings_are_rejected() {
        for input in [
            r#"{"max_idle_timeout_ms":7000}"#,
            r#"{"transport":{"enable_dgram":true}}"#,
            r#"{"transport":{"flow":{"initial_max_dat":0}}}"#,
        ] {
            assert!(serde_json::from_str::<QuicSettings>(input).is_err());
        }
    }

    #[test]
    fn timeouts_parse_as_milliseconds() -> Result<(), serde_json::Error> {
        let quic = serde_json::from_str::<QuicSettings>(
            r#"{ "handshake_timeout_ms": 5000, "transport": {"max_idle_timeout_ms": 7000} }"#,
        )?;

        assert_eq!(quic.handshake_timeout, Some(Duration::from_secs(5)));
        assert_eq!(quic.transport.max_idle_timeout_ms, Some(7_000));
        Ok(())
    }

    #[test]
    fn idle_timeout_default_and_explicit_null_are_distinct()
    -> Result<(), serde_json::Error> {
        let defaults: QuicSettings = serde_json::from_str("{}")?;
        let disabled: QuicSettings = serde_json::from_str(
            r#"{"transport":{"max_idle_timeout_ms": null}}"#,
        )?;
        assert_eq!(defaults.transport.max_idle_timeout_ms, Some(56_000));
        assert_eq!(disabled.transport.max_idle_timeout_ms, None);
        Ok(())
    }
}
