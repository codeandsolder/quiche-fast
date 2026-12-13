use crate::Result;
use crate::packet;
use crate::recovery::INITIAL_TIME_THRESHOLD_OVERHEAD;
use crate::recovery::OnLossDetectionTimeoutOutcome;
use crate::recovery::TIME_THRESHOLD_OVERHEAD_MULTIPLIER;

use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use smallvec::SmallVec;

#[cfg(feature = "qlog")]
use qlog::events::EventData;

#[cfg(feature = "qlog")]
use crate::recovery::QlogMetrics;

use crate::frame;

use crate::recovery::CongestionControlAlgorithm;
use crate::recovery::HandshakeStatus;
use crate::recovery::INITIAL_PACKET_THRESHOLD;
use crate::recovery::INITIAL_TIME_THRESHOLD;
use crate::recovery::MAX_PACKET_THRESHOLD;
use crate::recovery::OnAckReceivedOutcome;
use crate::recovery::PACKET_REORDER_TIME_THRESHOLD;
use crate::recovery::PacketFlight;
use crate::recovery::RangeSet;
use crate::recovery::RecoveryConfig;
use crate::recovery::RecoveryDeadline;
use crate::recovery::RecoveryOps;
use crate::recovery::RecoveryStats;
use crate::recovery::ReleaseDecision;
use crate::recovery::Sent;
use crate::recovery::StartupExit;
use crate::recovery::gcongestion::Bandwidth;
use crate::recovery::spurious_packet_threshold;
use crate::recovery::state::LossWindow;
use crate::recovery::state::PacketSpace;
use crate::recovery::state::RecoveryState;
use crate::recovery::state::acknowledged_packets;
use crate::recovery::validate_ack_ranges;

use super::Acked;
use super::Lost;
use super::bbr2::BBRv2;
use super::pacer::Pacer;

// Congestion Control
const MAX_WINDOW_PACKETS: usize = 20_000;

#[derive(Debug)]
struct SentPacket {
    pkt_num: u64,
    status: SentStatus,
}

#[derive(Debug)]
enum SentStatus {
    Sent {
        transmitted_at: Instant,
        flight: PacketFlight,
        sent_bytes: usize,
        frames: SmallVec<[frame::Frame; 1]>,
    },
    Acked,
    Lost,
}

impl SentStatus {
    const fn ack(&mut self) -> Self {
        std::mem::replace(self, Self::Acked)
    }

    const fn lose(&mut self) -> Self {
        if matches!(self, Self::Acked) {
            Self::Acked
        } else {
            std::mem::replace(self, Self::Lost)
        }
    }
}

type RecoveryEpoch = PacketSpace<SentPacket, VecDeque<frame::Frame>>;

struct AckedDetectionResult {
    acked_bytes: usize,
    spurious_losses: usize,
    spurious_pkt_thresh: Option<u64>,
    has_ack_eliciting: bool,
}

struct LossDetectionResult {
    lost_bytes: usize,
    lost_packets: usize,

    pmtud_lost_bytes: usize,
    pmtud_lost_packets: SmallVec<[u64; 1]>,
}

impl RecoveryEpoch {
    /// Discard the Epoch state and return the total size of unacked packets
    /// that were discarded
    fn discard(&mut self, cc: &mut Pacer) -> usize {
        let unacked_bytes = self
            .sent_packets
            .drain(..)
            .map(|p| {
                if let SentPacket {
                    status:
                        SentStatus::Sent {
                            flight, sent_bytes, ..
                        },
                    pkt_num,
                } = p
                {
                    cc.on_packet_neutered(pkt_num);
                    if flight.in_flight() {
                        return sent_bytes;
                    }
                }
                0
            })
            .sum();

        std::mem::take(&mut self.sent_packets);
        std::mem::take(&mut self.acked_frames);
        self.discard_obligations();

        unacked_bytes
    }

    // ACK ranges and the largest acknowledged packet have been validated.
    fn detect_and_remove_acked_packets(
        &mut self, peer_sent_ack_ranges: &RangeSet, newly_acked: &mut Vec<Acked>,
        largest_ack_received: u64, trace_id: &str,
    ) -> AckedDetectionResult {
        newly_acked.clear();

        let mut acked_bytes = 0;
        let mut spurious_losses = 0;
        let mut spurious_pkt_thresh = None;
        let mut has_ack_eliciting = false;

        let largest_acked = self.largest_ack(largest_ack_received);

        for peer_sent_range in peer_sent_ack_ranges.iter() {
            for SentPacket { pkt_num, status } in acknowledged_packets(
                &mut self.sent_packets,
                peer_sent_range,
                |p| p.pkt_num,
            ) {
                match status.ack() {
                    SentStatus::Sent {
                        transmitted_at,
                        flight,
                        sent_bytes,
                        frames,
                        ..
                    } => {
                        if flight.in_flight() {
                            self.timing.in_flight_count -= 1;
                            acked_bytes += sent_bytes;
                        }
                        newly_acked.push(Acked {
                            pkt_num: *pkt_num,
                            transmitted_at,
                        });

                        self.acked_frames.extend(frames);

                        has_ack_eliciting |= flight.ack_eliciting();

                        trace!("{trace_id} packet newly acked {pkt_num}");
                    },

                    SentStatus::Acked => {},
                    SentStatus::Lost => {
                        // An acked packet was already declared lost
                        spurious_losses += 1;
                        spurious_pkt_thresh.get_or_insert_with(|| {
                            spurious_packet_threshold(
                                largest_acked,
                                *pkt_num,
                                &self.skipped_packet_numbers,
                            )
                        });
                    },
                }
            }
        }

        self.prune_skipped(largest_ack_received);

        self.drain_acked_and_lost_packets();

        AckedDetectionResult {
            acked_bytes,
            spurious_losses,
            spurious_pkt_thresh,
            has_ack_eliciting,
        }
    }

    fn detect_and_remove_lost_packets(
        &mut self, loss_delay: Duration, pkt_thresh: Option<u64>, now: Instant,
        newly_lost: &mut Vec<Lost>,
    ) -> LossDetectionResult {
        newly_lost.clear();
        let mut lost_bytes = 0;
        self.timing.loss = None;

        let largest_acked = self.largest_acked_packet.unwrap_or(0);
        let mut pmtud_lost_bytes = 0;
        let mut pmtud_lost_packets = SmallVec::new();

        let window = LossWindow::new(
            now,
            loss_delay,
            pkt_thresh,
            largest_acked,
            &self.skipped_packet_numbers,
        );

        for SentPacket { pkt_num, status } in &mut self.sent_packets {
            if *pkt_num > largest_acked {
                break;
            }

            if let SentStatus::Sent { transmitted_at, .. } = status {
                if window.is_lost(*pkt_num, *transmitted_at) {
                    if let SentStatus::Sent {
                        flight,
                        sent_bytes,
                        frames,
                        ..
                    } = status.lose()
                    {
                        self.pending_lost_frames.queue_ack(frames);

                        if flight.in_flight() {
                            self.timing.in_flight_count -= 1;

                            if flight.is_pmtud_probe() {
                                pmtud_lost_bytes += sent_bytes;
                                pmtud_lost_packets.push(*pkt_num);
                                // Do not track PMTUD probes losses
                                continue;
                            }

                            lost_bytes += sent_bytes;
                        }

                        newly_lost.push(Lost {
                            packet_number: *pkt_num,
                            bytes_lost: sent_bytes,
                        });
                    }
                } else {
                    self.timing.loss = transmitted_at.checked_add(loss_delay);
                    break;
                }
            }
        }

        LossDetectionResult {
            lost_bytes,
            lost_packets: newly_lost.len(),

            pmtud_lost_bytes,
            pmtud_lost_packets,
        }
    }

    /// Remove packets that were already handled from the front of the queue,
    /// but avoid removing packets from the middle of the queue to avoid
    /// compaction
    fn drain_acked_and_lost_packets(&mut self) {
        self.drain_handled_packets(|pkt| {
            matches!(pkt.status, SentStatus::Acked | SentStatus::Lost)
        });
    }

    fn least_unacked(&self) -> u64 {
        for pkt in &self.sent_packets {
            if let SentPacket {
                pkt_num,
                status: SentStatus::Sent { .. },
            } = pkt
            {
                return *pkt_num;
            }
        }

        self.largest_acked_packet.unwrap_or(0) + 1
    }
}

enum LossThreshold {
    StandardInitial,
    StandardReordering { packets: u64 },
    RelaxedInitial,
    RelaxedTimeOnly { overhead: f64 },
}

impl LossThreshold {
    const fn new(recovery_config: &RecoveryConfig) -> Self {
        if recovery_config.enable_relaxed_loss_threshold {
            Self::RelaxedInitial
        } else {
            Self::StandardInitial
        }
    }

    const fn pkt_thresh(&self) -> Option<u64> {
        match *self {
            Self::StandardInitial | Self::RelaxedInitial =>
                Some(INITIAL_PACKET_THRESHOLD),
            Self::StandardReordering { packets } => Some(packets),
            Self::RelaxedTimeOnly { .. } => None,
        }
    }

    const fn time_thresh(&self) -> f64 {
        match *self {
            Self::StandardInitial | Self::RelaxedInitial =>
                INITIAL_TIME_THRESHOLD,
            Self::StandardReordering { .. } => PACKET_REORDER_TIME_THRESHOLD,
            Self::RelaxedTimeOnly { overhead } => 1.0 + overhead,
        }
    }

    fn on_spurious_loss(&mut self, new_pkt_thresh: u64) {
        *self = match *self {
            Self::StandardInitial => Self::StandardReordering {
                packets: INITIAL_PACKET_THRESHOLD
                    .max(new_pkt_thresh.min(MAX_PACKET_THRESHOLD)),
            },
            Self::StandardReordering { packets } => Self::StandardReordering {
                packets: packets.max(new_pkt_thresh.min(MAX_PACKET_THRESHOLD)),
            },
            // The first spurious loss disables packet-based loss detection.
            Self::RelaxedInitial => Self::RelaxedTimeOnly {
                overhead: INITIAL_TIME_THRESHOLD_OVERHEAD,
            },
            // Subsequent losses double the time overhead up to one RTT.
            Self::RelaxedTimeOnly { overhead } => Self::RelaxedTimeOnly {
                overhead: (overhead * TIME_THRESHOLD_OVERHEAD_MULTIPLIER)
                    .min(1.0),
            },
        };
    }
}

pub struct GRecovery {
    state: RecoveryState<SentPacket, VecDeque<frame::Frame>>,

    recovery_stats: RecoveryStats,

    pub lost_count: usize,

    pub lost_spurious_count: usize,

    loss_thresh: LossThreshold,

    pub bytes_lost: u64,

    max_datagram_size: usize,
    time_sent_set_to_now: bool,

    /// A resusable list of acks.
    newly_acked: Vec<Acked>,

    /// A [`Vec`] that can be reused for calls of
    /// [`Self::detect_and_remove_lost_packets`] to avoid allocations
    lost_reuse: Vec<Lost>,

    pacer: Pacer,
}

impl GRecovery {
    #[cfg(feature = "qlog")]
    fn send_rate(&self) -> Bandwidth {
        self.pacer.send_rate().unwrap_or(Bandwidth::zero())
    }

    #[cfg(feature = "qlog")]
    fn ack_rate(&self) -> Bandwidth {
        self.pacer.ack_rate().unwrap_or(Bandwidth::zero())
    }

    pub fn new(recovery_config: &RecoveryConfig) -> Option<Self> {
        let cc = match recovery_config.cc_algorithm {
            CongestionControlAlgorithm::Bbr2Gcongestion => BBRv2::new(
                recovery_config.initial_congestion_window_packets,
                MAX_WINDOW_PACKETS,
                recovery_config.max_send_udp_payload_size,
                recovery_config.initial_rtt,
                recovery_config.custom_bbr_params.as_ref(),
            ),
            _ => return None,
        };

        Some(Self {
            state: RecoveryState::new(recovery_config),
            recovery_stats: RecoveryStats::default(),

            lost_count: 0,
            lost_spurious_count: 0,

            loss_thresh: LossThreshold::new(recovery_config),
            bytes_lost: 0,

            max_datagram_size: recovery_config.max_send_udp_payload_size,
            time_sent_set_to_now: cc.time_sent_set_to_now(),

            pacer: Pacer::new(
                recovery_config.pacing,
                cc,
                recovery_config
                    .max_pacing_rate
                    .map(Bandwidth::from_mbits_per_second),
            ),

            newly_acked: Vec::new(),
            lost_reuse: Vec::new(),
        })
    }

    fn detect_and_remove_lost_packets(
        &mut self, epoch: packet::Epoch, now: Instant,
    ) -> (usize, usize) {
        let loss_delay = self
            .state
            .rtt_stats
            .loss_delay(self.loss_thresh.time_thresh());
        let lost = &mut self.lost_reuse;

        let LossDetectionResult {
            lost_bytes,
            lost_packets,
            pmtud_lost_bytes,
            pmtud_lost_packets,
        } = self.state.epochs[epoch].detect_and_remove_lost_packets(
            loss_delay,
            self.loss_thresh.pkt_thresh(),
            now,
            lost,
        );

        self.state
            .bytes_in_flight
            .saturating_subtract(lost_bytes + pmtud_lost_bytes, now);

        for pkt in pmtud_lost_packets {
            self.pacer.on_packet_neutered(pkt);
        }

        (lost_bytes, lost_packets)
    }
}

impl RecoveryOps for GRecovery {
    fn lost_count(&self) -> usize {
        self.lost_count
    }

    fn bytes_lost(&self) -> u64 {
        self.bytes_lost
    }

    fn should_elicit_ack(&self, epoch: packet::Epoch) -> bool {
        self.state.should_elicit_ack(epoch)
    }

    fn next_acked_frame(&mut self, epoch: packet::Epoch) -> Option<frame::Frame> {
        self.state.next_acked_frame(epoch)
    }

    fn next_lost_frame(&mut self, epoch: packet::Epoch) -> Option<frame::Frame> {
        self.state.epochs[epoch]
            .pending_lost_frames
            .next_lost_frame()
    }

    #[cfg(test)]
    fn get_largest_acked_on_epoch(&self, epoch: packet::Epoch) -> Option<u64> {
        self.state.epochs[epoch].largest_acked_packet
    }

    fn has_lost_frames(&self, epoch: packet::Epoch) -> bool {
        self.state.epochs[epoch].pending_lost_frames.has_pending()
    }

    fn loss_probes(&self, epoch: packet::Epoch) -> usize {
        self.state.epochs[epoch].loss_probes
    }

    #[cfg(test)]
    fn inc_loss_probes(&mut self, epoch: packet::Epoch) {
        self.state.epochs[epoch].loss_probes += 1;
    }

    #[cfg(test)]
    fn lost_frames_count(&self, epoch: packet::Epoch) -> usize {
        self.state.epochs[epoch].pending_lost_frames.count()
    }

    fn ping_sent(&mut self, epoch: packet::Epoch) {
        self.state.ping_sent(epoch);
    }

    fn on_packet_sent(
        &mut self, pkt: Sent, epoch: packet::Epoch,
        handshake_status: HandshakeStatus, now: Instant, trace_id: &str,
    ) {
        let transmitted_at = if self.time_sent_set_to_now {
            now
        } else {
            self.get_next_release_time().time(now).unwrap_or(now)
        };

        let space = &mut self.state.epochs[epoch];

        let flight = pkt.flight;
        let pkt_num = pkt.pkt_num;
        let sent_bytes = pkt.size;

        if let Some(SentPacket { pkt_num, .. }) = space.sent_packets.back() {
            assert!(*pkt_num < pkt.pkt_num, "Packet numbers must increase");
        }

        let status = SentStatus::Sent {
            transmitted_at,
            flight,
            sent_bytes,
            frames: pkt.frames,
        };

        space.sent_packets.push_back(SentPacket { pkt_num, status });

        #[cfg(test)]
        self.state.record_largest_sent(epoch, pkt_num);
        self.state
            .record_ack_eliciting_send(epoch, flight, transmitted_at);

        if flight.in_flight() {
            self.pacer.on_packet_sent(
                transmitted_at,
                self.state.bytes_in_flight.get(),
                pkt_num,
                sent_bytes,
                flight.has_data(),
                &self.state.rtt_stats,
            );

            self.state.record_in_flight(epoch, sent_bytes, now);
            self.state
                .set_loss_detection_timer(handshake_status, transmitted_at);
        }

        trace!("{trace_id} {self:?}");
    }

    fn on_packet_number_skipped(&mut self, pkt_num: u64) {
        self.state.record_skipped(pkt_num);
    }

    fn get_packet_send_time(&self, now: Instant) -> Instant {
        self.pacer.get_next_release_time().time(now).unwrap_or(now)
    }

    // peer_sent_ack_ranges has been validated before use.
    fn on_ack_received(
        &mut self, peer_sent_ack_ranges: &RangeSet, ack_delay: u64,
        epoch: packet::Epoch, handshake_status: HandshakeStatus, now: Instant,
        skip_pn: Option<u64>, trace_id: &str,
    ) -> Result<OnAckReceivedOutcome> {
        let largest_ack_received =
            validate_ack_ranges(peer_sent_ack_ranges, skip_pn)?;
        let prior_in_flight = self.state.bytes_in_flight.get();

        let AckedDetectionResult {
            acked_bytes,
            spurious_losses,
            spurious_pkt_thresh,
            has_ack_eliciting,
        } = self.state.epochs[epoch].detect_and_remove_acked_packets(
            peer_sent_ack_ranges,
            &mut self.newly_acked,
            largest_ack_received,
            trace_id,
        );

        self.lost_spurious_count += spurious_losses;
        if let Some(thresh) = spurious_pkt_thresh {
            self.loss_thresh.on_spurious_loss(thresh);
        }

        self.state
            .bytes_in_flight
            .saturating_subtract(acked_bytes, now);

        let largest_acked_pkt_num =
            self.state.epochs[epoch].record_largest_ack(largest_ack_received);

        let mut update_rtt = false;
        if let Some(largest_newly_acked) = self.newly_acked.last() {
            update_rtt = largest_newly_acked.pkt_num == largest_acked_pkt_num &&
                has_ack_eliciting;
            if update_rtt {
                let latest_rtt = now - largest_newly_acked.transmitted_at;
                self.state.rtt_stats.update_rtt(
                    latest_rtt,
                    Duration::from_micros(ack_delay),
                    now,
                    handshake_status.completed,
                );
            }
        }

        let (lost_bytes, lost_packets) =
            self.detect_and_remove_lost_packets(epoch, now);

        if !self.newly_acked.is_empty() || !self.lost_reuse.is_empty() {
            self.pacer.on_congestion_event(
                update_rtt,
                prior_in_flight,
                self.state.bytes_in_flight.get(),
                now,
                &self.newly_acked,
                &self.lost_reuse,
                self.state.epochs[epoch].least_unacked(),
                &self.state.rtt_stats,
                &mut self.recovery_stats,
            );
        }

        if !self.newly_acked.is_empty() && handshake_status.peer_verified_address
        {
            self.state.pto_count = 0;
        }
        self.lost_count += lost_packets;
        self.state.set_loss_detection_timer(handshake_status, now);
        trace!("{trace_id} {self:?}");

        Ok(OnAckReceivedOutcome {
            lost_packets,
            lost_bytes,
            acked_bytes,
            spurious_losses,
        })
    }

    fn on_loss_detection_timeout(
        &mut self, handshake_status: HandshakeStatus, now: Instant,
        trace_id: &str,
    ) -> OnLossDetectionTimeoutOutcome {
        let deadline = self.state.deadline(handshake_status, now);

        if let Some(RecoveryDeadline::Loss(_, epoch)) = deadline {
            let prior_in_flight = self.state.bytes_in_flight.get();

            let (lost_bytes, lost_packets) =
                self.detect_and_remove_lost_packets(epoch, now);

            self.pacer.on_congestion_event(
                false,
                prior_in_flight,
                self.state.bytes_in_flight.get(),
                now,
                &[],
                &self.lost_reuse,
                self.state.epochs[epoch].least_unacked(),
                &self.state.rtt_stats,
                &mut self.recovery_stats,
            );

            self.lost_count += lost_packets;

            self.state.set_loss_detection_timer(handshake_status, now);

            trace!("{trace_id} {self:?}");
            return OnLossDetectionTimeoutOutcome {
                lost_packets,
                lost_bytes,
            };
        }

        let Some(RecoveryDeadline::Probe(_, epoch)) = deadline else {
            self.state.loss_timer.update(None);
            return OnLossDetectionTimeoutOutcome::default();
        };

        let epoch = self.state.begin_probe(epoch, handshake_status);
        epoch.queue_probe_frames(|pkt| {
            if let SentStatus::Sent {
                flight: PacketFlight::Data,
                frames,
                ..
            } = &pkt.status
            {
                Some(frames.as_slice())
            } else {
                None
            }
        });

        self.pacer
            .on_retransmission_timeout(epoch.pending_lost_frames.has_pending());

        self.state.set_loss_detection_timer(handshake_status, now);

        trace!("{trace_id} {self:?}");
        OnLossDetectionTimeoutOutcome {
            lost_packets: 0,
            lost_bytes: 0,
        }
    }

    fn on_pkt_num_space_discarded(
        &mut self, epoch: packet::Epoch, handshake_status: HandshakeStatus,
        now: Instant,
    ) {
        let epoch = &mut self.state.epochs[epoch];
        self.state
            .bytes_in_flight
            .saturating_subtract(epoch.discard(&mut self.pacer), now);
        self.state.set_loss_detection_timer(handshake_status, now);
    }

    fn on_path_change(
        &mut self, epoch: packet::Epoch, now: Instant, _trace_id: &str,
    ) -> (usize, usize) {
        let (lost_bytes, lost_packets) =
            self.detect_and_remove_lost_packets(epoch, now);

        (lost_packets, lost_bytes)
    }

    fn loss_detection_timer(&self) -> Option<Instant> {
        self.state.loss_timer.time
    }

    fn cwnd(&self) -> usize {
        self.pacer.get_congestion_window()
    }

    fn cwnd_available(&self) -> usize {
        self.cwnd().saturating_sub(self.state.bytes_in_flight.get())
    }

    fn rtt(&self) -> Duration {
        self.state.rtt_stats.rtt()
    }

    fn min_rtt(&self) -> Option<Duration> {
        self.state.rtt_stats.min_rtt()
    }

    fn max_rtt(&self) -> Option<Duration> {
        self.state.rtt_stats.max_rtt()
    }

    fn rttvar(&self) -> Duration {
        self.state.rtt_stats.rttvar()
    }

    fn pto(&self) -> Duration {
        self.state.rtt_stats.probe_timeout()
    }

    /// The most recent data delivery rate estimate.
    fn delivery_rate(&self) -> Bandwidth {
        self.pacer.bandwidth_estimate(&self.state.rtt_stats)
    }

    fn max_bandwidth(&self) -> Option<Bandwidth> {
        Some(self.pacer.max_bandwidth())
    }

    fn rtt_persistent_jump_count(&self) -> u64 {
        self.pacer.rtt_persistent_jump_count()
    }

    /// Statistics from when a CCA first exited the startup phase.
    fn startup_exit(&self) -> Option<StartupExit> {
        self.recovery_stats.startup_exit
    }

    fn max_datagram_size(&self) -> usize {
        self.max_datagram_size
    }

    fn pmtud_update_max_datagram_size(&mut self, new_max_datagram_size: usize) {
        self.max_datagram_size = new_max_datagram_size;
        self.pacer.update_mss(self.max_datagram_size);
    }

    fn update_max_datagram_size(&mut self, new_max_datagram_size: usize) {
        self.pmtud_update_max_datagram_size(
            self.max_datagram_size.min(new_max_datagram_size),
        );
    }

    // FIXME only used by gcongestion
    fn on_app_limited(&mut self) {
        self.pacer.on_app_limited(self.state.bytes_in_flight.get());
    }

    #[cfg(test)]
    fn sent_packets_len(&self, epoch: packet::Epoch) -> usize {
        self.state.epochs[epoch].sent_packets.len()
    }

    #[cfg(test)]
    fn in_flight_count(&self, epoch: packet::Epoch) -> usize {
        self.state.epochs[epoch].timing.in_flight_count
    }

    fn bytes_in_flight(&self) -> usize {
        self.state.bytes_in_flight.get()
    }

    fn has_pending_recovery_work(&self) -> bool {
        self.state.epochs.iter().any(|epoch| {
            epoch.has_pending_work(|pkt| {
                matches!(pkt.status, SentStatus::Sent { flight, .. } if flight.ack_eliciting())
            })
        })
    }

    fn bytes_in_flight_duration(&self) -> Duration {
        self.state.bytes_in_flight.get_duration()
    }

    #[cfg(test)]
    fn pacing_rate(&self) -> u64 {
        self.pacer
            .pacing_rate(self.state.bytes_in_flight.get(), &self.state.rtt_stats)
            .to_bytes_per_period(Duration::from_secs(1))
    }

    #[cfg(test)]
    fn pto_count(&self) -> u32 {
        self.state.pto_count
    }

    #[cfg(test)]
    fn pkt_thresh(&self) -> Option<u64> {
        self.loss_thresh.pkt_thresh()
    }

    #[cfg(test)]
    fn time_thresh(&self) -> f64 {
        self.loss_thresh.time_thresh()
    }

    #[cfg(test)]
    fn lost_spurious_count(&self) -> usize {
        self.lost_spurious_count
    }

    #[cfg(test)]
    fn detect_lost_packets_for_test(
        &mut self, epoch: packet::Epoch, now: Instant,
    ) -> (usize, usize) {
        let ret = self.detect_and_remove_lost_packets(epoch, now);
        self.state.epochs[epoch].drain_acked_and_lost_packets();
        ret
    }

    #[cfg(test)]
    fn largest_sent_pkt_num_on_path(&self, epoch: packet::Epoch) -> Option<u64> {
        self.state.epochs[epoch].test_largest_sent_pkt_num_on_path
    }

    #[cfg(any(test, feature = "qlog"))]
    fn app_limited(&self) -> bool {
        self.pacer.is_app_limited(self.state.bytes_in_flight.get())
    }

    // FIXME only used by congestion
    fn update_app_limited(&mut self, _v: bool) {
        // TODO
    }

    // FIXME only used by congestion
    fn delivery_rate_update_app_limited(&mut self, _v: bool) {
        // TODO
    }

    fn update_max_ack_delay(&mut self, max_ack_delay: Duration) {
        self.state.rtt_stats.max_ack_delay = max_ack_delay;
    }

    fn get_next_release_time(&self) -> ReleaseDecision {
        self.pacer.get_next_release_time()
    }

    fn gcongestion_enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "qlog")]
    fn state_str(&self, _now: Instant) -> &'static str {
        self.pacer.state_str()
    }

    #[cfg(feature = "qlog")]
    fn get_updated_qlog_event_data(&mut self) -> Option<EventData> {
        let qlog_metrics = QlogMetrics {
            ssthresh: self.pacer.ssthresh(),

            pacing_rate: Some(
                self.pacer
                    .pacing_rate(
                        self.state.bytes_in_flight.get(),
                        &self.state.rtt_stats,
                    )
                    .to_bits_per_second(),
            ),
            delivery_rate: Some(self.delivery_rate().to_bytes_per_second()),
            send_rate: Some(self.send_rate().to_bytes_per_second()),
            ack_rate: Some(self.ack_rate().to_bytes_per_second()),
            ..self.state.metrics(
                self.cwnd(),
                self.lost_count,
                self.bytes_lost,
                self.app_limited(),
            )
        };

        self.state.qlog_metrics.maybe_update(&qlog_metrics)
    }

    #[cfg(feature = "qlog")]
    fn get_updated_qlog_cc_state(
        &mut self, now: Instant,
    ) -> Option<&'static str> {
        let cc_state = self.state_str(now);
        crate::recovery::changed(&mut self.state.qlog_prev_cc_state, cc_state)
    }

    fn send_quantum(&self) -> usize {
        let pacing_rate = self
            .pacer
            .pacing_rate(self.state.bytes_in_flight.get(), &self.state.rtt_stats);

        let floor = if pacing_rate < Bandwidth::from_kbits_per_second(1200) {
            self.max_datagram_size
        } else {
            self.max_datagram_size.saturating_mul(2)
        };

        pacing_rate
            .to_bytes_per_period(ReleaseDecision::EQUAL_THRESHOLD)
            .min(64 * 1024)
            .max(floor as u64) as usize
    }
}

impl std::fmt::Debug for GRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "timer={:?} ", self.loss_detection_timer())?;
        write!(f, "rtt_stats={:?} ", self.state.rtt_stats)?;
        write!(f, "bytes_in_flight={} ", self.state.bytes_in_flight.get())?;
        write!(f, "{:?} ", self.pacer)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn loss_threshold() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = Config::new(crate::PROTOCOL_VERSION)?;
        let recovery_config = config.recovery;
        assert!(!recovery_config.enable_relaxed_loss_threshold);

        let mut loss_thresh = LossThreshold::new(&recovery_config);
        assert!(matches!(loss_thresh, LossThreshold::StandardInitial));
        assert_eq!(loss_thresh.pkt_thresh(), Some(INITIAL_PACKET_THRESHOLD));
        assert_eq!(loss_thresh.time_thresh(), INITIAL_TIME_THRESHOLD);

        // First spurious loss.
        loss_thresh.on_spurious_loss(INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.pkt_thresh(), Some(INITIAL_PACKET_THRESHOLD));
        assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);

        // Packet gaps < INITIAL_PACKET_THRESHOLD will NOT change packet
        // threshold.
        for packet_gap in 0..INITIAL_PACKET_THRESHOLD {
            loss_thresh.on_spurious_loss(packet_gap);

            // Packet threshold only increases once the packet gap increases.
            assert_eq!(loss_thresh.pkt_thresh(), Some(INITIAL_PACKET_THRESHOLD));
            assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);
        }

        // Subsequent spurious loss with packet_gaps > INITIAL_PACKET_THRESHOLD.
        // Test values much larger than MAX_PACKET_THRESHOLD, i.e.
        // `MAX_PACKET_THRESHOLD * 2`
        for packet_gap in INITIAL_PACKET_THRESHOLD + 1..MAX_PACKET_THRESHOLD * 2 {
            loss_thresh.on_spurious_loss(packet_gap);

            // Packet threshold is equal to packet gap beyond
            // INITIAL_PACKET_THRESHOLD, but capped
            // at MAX_PACKET_THRESHOLD.
            let new_packet_threshold = if packet_gap < MAX_PACKET_THRESHOLD {
                packet_gap
            } else {
                MAX_PACKET_THRESHOLD
            };
            assert_eq!(loss_thresh.pkt_thresh(), Some(new_packet_threshold));
            assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);
        }
        // Packet threshold is capped at MAX_PACKET_THRESHOLD
        assert_eq!(loss_thresh.pkt_thresh(), Some(MAX_PACKET_THRESHOLD));
        assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);

        // Packet threshold is monotonically increasing
        loss_thresh.on_spurious_loss(INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.pkt_thresh(), Some(MAX_PACKET_THRESHOLD));
        assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);
        Ok(())
    }

    #[test]
    fn relaxed_loss_threshold()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        // The max time threshold when operating in relaxed loss mode.
        const MAX_TIME_THRESHOLD: f64 = 2.0;

        let mut config = Config::new(crate::PROTOCOL_VERSION)?;
        config.set_enable_relaxed_loss_threshold(true);
        let recovery_config = config.recovery;
        assert!(recovery_config.enable_relaxed_loss_threshold);

        let mut loss_thresh = LossThreshold::new(&recovery_config);
        assert!(matches!(loss_thresh, LossThreshold::RelaxedInitial));
        assert_eq!(loss_thresh.pkt_thresh(), Some(INITIAL_PACKET_THRESHOLD));
        assert_eq!(loss_thresh.time_thresh(), INITIAL_TIME_THRESHOLD);

        // First spurious loss.
        loss_thresh.on_spurious_loss(INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.pkt_thresh(), None);
        assert_eq!(loss_thresh.time_thresh(), INITIAL_TIME_THRESHOLD);

        // Subsequent spurious loss.
        for subsequent_loss_count in 1..100 {
            // Double the overhead until it caps at `2.0`.
            //
            // The initial time-threshold overhead reaches `1.0` after three
            // rounds of doubling.
            let new_time_threshold = if subsequent_loss_count <= 3 {
                INITIAL_TIME_THRESHOLD_OVERHEAD.mul_add(
                    2_f64.powi(i32::try_from(subsequent_loss_count)?),
                    1.0,
                )
            } else {
                2.0
            };

            loss_thresh.on_spurious_loss(subsequent_loss_count);
            assert_eq!(loss_thresh.pkt_thresh(), None);
            assert_eq!(loss_thresh.time_thresh(), new_time_threshold);
        }
        // Time threshold is capped at 2.0.
        assert_eq!(loss_thresh.pkt_thresh(), None);
        assert_eq!(loss_thresh.time_thresh(), MAX_TIME_THRESHOLD);
        Ok(())
    }

    #[test]
    fn test_high_pto_count_no_panic()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut config = Config::new(crate::PROTOCOL_VERSION)?;
        config.set_cc_algorithm(CongestionControlAlgorithm::Bbr2Gcongestion);
        let recovery_config = config.recovery;
        let mut r = GRecovery::new(&recovery_config)
            .ok_or("expected gcongestion recovery")?;

        r.state.pto_count = 99999;

        #[cfg(feature = "qlog")]
        {
            let Some(EventData::QuicMetricsUpdated(initial)) =
                r.get_updated_qlog_event_data()
            else {
                return Err("expected initial recovery metrics".into());
            };
            assert_eq!(initial.pto_count, Some(u16::MAX));
            assert_eq!(
                initial.pacing_rate,
                Some(
                    r.pacer
                        .pacing_rate(
                            r.state.bytes_in_flight.get(),
                            &r.state.rtt_stats
                        )
                        .to_bits_per_second()
                )
            );
            r.state.pto_count = u32::MAX;
            assert!(r.get_updated_qlog_event_data().is_none());
            r.state.pto_count = 0;
            let Some(EventData::QuicMetricsUpdated(reset)) =
                r.get_updated_qlog_event_data()
            else {
                return Err("expected PTO reset".into());
            };
            assert_eq!(reset.pto_count, Some(0));
            r.state.pto_count = 99999;
        }

        let handshake_status = HandshakeStatus {
            completed: true,
            has_handshake_keys: true,
            peer_verified_address: false,
        };
        let now = Instant::now();

        let _ = r.state.deadline(handshake_status, now);
        Ok(())
    }
}
