// Copyright (C) 2018-2019, Cloudflare, Inc.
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

use std::cmp;

use std::time::Duration;
use std::time::Instant;

use std::collections::BTreeSet;

use super::RecoveryConfig;
use super::Sent;

use crate::Result;
use crate::packet::Epoch;
use crate::ranges::RangeSet;
use crate::recovery::Bandwidth;
use crate::recovery::HandshakeStatus;
use crate::recovery::OnLossDetectionTimeoutOutcome;
use crate::recovery::RecoveryOps;
use crate::recovery::StartupExit;
use crate::recovery::validate_ack_ranges;

#[cfg(feature = "qlog")]
use crate::recovery::QlogMetrics;

use crate::frame;

#[cfg(feature = "qlog")]
use qlog::events::EventData;

use super::Congestion;
use crate::recovery::GRANULARITY;
use crate::recovery::INITIAL_PACKET_THRESHOLD;
use crate::recovery::INITIAL_TIME_THRESHOLD;
use crate::recovery::MAX_PACKET_THRESHOLD;
use crate::recovery::OnAckReceivedOutcome;
use crate::recovery::PACKET_REORDER_TIME_THRESHOLD;
use crate::recovery::PERSISTENT_CONGESTION_THRESHOLD;
use crate::recovery::RecoveryDeadline;
use crate::recovery::ReleaseDecision;
use crate::recovery::ReleaseTime;
use crate::recovery::rtt::RttStats;
use crate::recovery::spurious_packet_threshold;
use crate::recovery::state::LossWindow;
use crate::recovery::state::PacketSpace;
use crate::recovery::state::RecoveryState;
use crate::recovery::state::acknowledged_packets;

type RecoveryEpoch = PacketSpace<Sent, Vec<frame::Frame>>;

#[derive(Default)]
struct NewlyAcked {
    packets: Vec<Acked>,
    /// Includes spurious ACKs, used for cross-space persistent congestion.
    send_times: Vec<Instant>,
}

struct AckedDetectionResult {
    acked_bytes: usize,
    spurious_losses: usize,
    spurious_pkt_thresh: Option<u64>,
    has_ack_eliciting: bool,
    has_in_flight_spurious_loss: bool,
}

struct LossDetectionResult {
    largest_lost_pkt: Option<Sent>,
    lost_packets: usize,
    lost_bytes: usize,
    pmtud_lost_bytes: usize,

    // Send times of the first and last ack-eliciting in-flight packets
    // declared lost, and how many there were, to establish persistent
    // congestion.
    first_lost_ack_eliciting: Option<Instant>,
    last_lost_ack_eliciting: Option<Instant>,
    lost_ack_eliciting: usize,
}

impl RecoveryEpoch {
    // ACK ranges and the largest acknowledged packet have been validated.
    fn detect_and_remove_acked_packets(
        &mut self, now: Instant, peer_sent_ack_ranges: &RangeSet,
        newly_acked: &mut NewlyAcked, rtt_stats: &RttStats,
        largest_ack_received: u64, trace_id: &str,
    ) -> AckedDetectionResult {
        newly_acked.packets.clear();
        newly_acked.send_times.clear();

        let mut acked_bytes = 0;
        let mut spurious_losses = 0;
        let mut spurious_pkt_thresh = None;
        let mut has_ack_eliciting = false;
        let mut has_in_flight_spurious_loss = false;

        let largest_acked = self.largest_ack(largest_ack_received);

        for peer_sent_range in peer_sent_ack_ranges.iter() {
            for unacked in acknowledged_packets(
                &mut self.sent_packets,
                peer_sent_range,
                |p| p.pkt_num,
            ) {
                if unacked.acked_at.is_some() {
                    // Already acked.
                } else if unacked.lost_at.is_some() {
                    // An acked packet was already declared lost.
                    spurious_losses += 1;
                    spurious_pkt_thresh.get_or_insert_with(|| {
                        spurious_packet_threshold(
                            largest_acked,
                            unacked.pkt_num,
                            &self.skipped_packet_numbers,
                        )
                    });
                    unacked.acked_at = Some(now);
                    newly_acked.send_times.push(unacked.transmitted_at);

                    if unacked.flight.in_flight() {
                        has_in_flight_spurious_loss = true;
                    }
                } else {
                    if unacked.flight.in_flight() {
                        self.timing.in_flight_count -= 1;
                        acked_bytes += unacked.size;
                    }

                    newly_acked.packets.push(Acked {
                        pkt_num: unacked.pkt_num,
                        transmitted_at: unacked.transmitted_at,
                        size: unacked.size,
                        in_flight: unacked.flight.in_flight(),

                        rtt: now
                            .saturating_duration_since(unacked.transmitted_at),
                        delivered: unacked.delivered,
                        delivered_time: unacked.delivered_time,
                        first_sent_time: unacked.first_sent_time,
                        is_app_limited: unacked.is_app_limited,
                    });

                    trace!("{trace_id} packet newly acked {}", unacked.pkt_num);

                    self.acked_frames
                        .extend(std::mem::take(&mut unacked.frames));

                    has_ack_eliciting |= unacked.flight.ack_eliciting();
                    unacked.acked_at = Some(now);
                    newly_acked.send_times.push(unacked.transmitted_at);
                }
            }
        }

        self.prune_skipped(largest_ack_received);

        self.drain_acked_and_lost_packets(now.checked_sub(rtt_stats.rtt()));

        AckedDetectionResult {
            acked_bytes,
            spurious_losses,
            spurious_pkt_thresh,
            has_ack_eliciting,
            has_in_flight_spurious_loss,
        }
    }

    fn detect_lost_packets(
        &mut self, loss_delay: Duration, pkt_thresh: u64, now: Instant,
        trace_id: &str, epoch: Epoch, first_rtt_sample_time: Option<Instant>,
    ) -> LossDetectionResult {
        self.timing.loss = None;

        // Minimum time of kGranularity before packets are deemed lost.
        let loss_delay = cmp::max(loss_delay, GRANULARITY);
        let largest_acked = self.largest_acked_packet.unwrap_or(0);

        let mut lost_packets = 0;
        let mut lost_bytes = 0;
        let mut pmtud_lost_bytes = 0;

        let mut largest_lost_pkt = None;

        let mut first_lost_ack_eliciting: Option<Instant> = None;
        let mut last_lost_ack_eliciting: Option<Instant> = None;
        let mut lost_ack_eliciting = 0;

        let window = LossWindow::new(
            now,
            loss_delay,
            Some(pkt_thresh),
            largest_acked,
            &self.skipped_packet_numbers,
        );

        let unacked_iter = self
            .sent_packets
            .iter_mut()
            .take_while(|p| p.pkt_num <= largest_acked)
            .filter(|p| p.acked_at.is_none() && p.lost_at.is_none());

        for unacked in unacked_iter {
            if window.is_lost(unacked.pkt_num, unacked.transmitted_at) {
                self.pending_lost_frames.queue_ack(unacked.frames.drain(..));

                unacked.lost_at = Some(now);

                if unacked.flight.is_pmtud_probe() {
                    pmtud_lost_bytes += unacked.size;
                    self.timing.in_flight_count -= 1;

                    // Do not track PMTUD probes losses.
                    continue;
                }

                if unacked.flight.in_flight() {
                    lost_bytes += unacked.size;

                    if unacked.flight.ack_eliciting() &&
                        first_rtt_sample_time.is_some_and(|first_rtt| {
                            unacked.transmitted_at > first_rtt
                        })
                    {
                        // Packets are visited in packet number order, so this
                        // records the span the lost packets were sent over.
                        first_lost_ack_eliciting
                            .get_or_insert(unacked.transmitted_at);
                        last_lost_ack_eliciting = Some(unacked.transmitted_at);
                        lost_ack_eliciting += 1;
                    }

                    // Frames have already been removed from the packet, so
                    // cloning the whole packet should be relatively cheap.
                    largest_lost_pkt = Some(unacked.clone());

                    self.timing.in_flight_count -= 1;

                    trace!(
                        "{trace_id} packet {} lost on epoch {epoch}",
                        unacked.pkt_num
                    );
                }

                lost_packets += 1;
            } else {
                self.timing.loss = unacked.transmitted_at.checked_add(loss_delay);
                break;
            }
        }

        LossDetectionResult {
            largest_lost_pkt,
            lost_packets,
            lost_bytes,
            pmtud_lost_bytes,
            first_lost_ack_eliciting,
            last_lost_ack_eliciting,
            lost_ack_eliciting,
        }
    }

    fn drain_acked_and_lost_packets(&mut self, loss_thresh: Option<Instant>) {
        self.drain_handled_packets(|pkt| {
            let recent_loss = pkt.lost_at.is_some_and(|lost_at| {
                loss_thresh.is_none_or(|threshold| lost_at > threshold)
            });
            !recent_loss && (pkt.acked_at.is_some() || pkt.lost_at.is_some())
        });
    }
}

pub struct LegacyRecovery {
    state: RecoveryState<Sent, Vec<frame::Frame>>,

    lost_spurious_count: usize,

    pkt_thresh: u64,

    time_thresh: f64,

    bytes_lost: u64,

    pub congestion: Congestion,

    /// A resusable list of acks.
    newly_acked: NewlyAcked,

    /// Send times of acknowledged packets that can still separate future
    /// persistent-congestion endpoints across packet-number spaces.
    acked_packet_send_times: BTreeSet<Instant>,
}

impl LegacyRecovery {
    pub fn new_with_config(recovery_config: &RecoveryConfig) -> Self {
        Self {
            state: RecoveryState::new(recovery_config),

            lost_spurious_count: 0,

            pkt_thresh: INITIAL_PACKET_THRESHOLD,

            time_thresh: INITIAL_TIME_THRESHOLD,

            bytes_lost: 0,

            congestion: Congestion::from_config(recovery_config),

            newly_acked: NewlyAcked::default(),
            acked_packet_send_times: BTreeSet::new(),
        }
    }

    #[cfg(test)]
    pub fn new(config: &crate::Config) -> Self {
        Self::new_with_config(&config.recovery)
    }

    // https://www.rfc-editor.org/rfc/rfc9002.html#section-7.6.2
    fn in_persistent_congestion(&self, first: Instant, last: Instant) -> bool {
        // RFC 9002 only considers packets sent after the first RTT sample was
        // obtained. The loss collector applies the same filter; keep this
        // check here as a defensive invariant at the declaration boundary.
        let Some(first_rtt_sample_time) =
            self.state.rtt_stats.first_rtt_sample_time
        else {
            return false;
        };
        if first <= first_rtt_sample_time {
            return false;
        }

        // https://www.rfc-editor.org/rfc/rfc9002.html#section-7.6.1
        let duration = self
            .state
            .rtt_stats
            .probe_timeout()
            .saturating_add(self.state.rtt_stats.max_ack_delay)
            .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD);

        if last.saturating_duration_since(first) <= duration {
            return false;
        }

        // Across all packet number spaces, none of the packets sent between the
        // two may have been acknowledged. Recovery epochs eagerly drain ACKed
        // packets, so the live packet queues alone are insufficient for this
        // cross-space RFC requirement.
        self.acked_packet_send_times
            .range((
                std::ops::Bound::Excluded(first),
                std::ops::Bound::Excluded(last),
            ))
            .next()
            .is_none()
    }

    fn prune_acked_packet_send_times(&mut self) {
        let oldest_outstanding = self
            .state
            .epochs
            .iter()
            .flat_map(|epoch| epoch.sent_packets.iter())
            .filter(|pkt| pkt.acked_at.is_none() && pkt.lost_at.is_none())
            .map(|pkt| pkt.transmitted_at)
            .min();

        if let Some(oldest_outstanding) = oldest_outstanding {
            self.acked_packet_send_times =
                self.acked_packet_send_times.split_off(&oldest_outstanding);
        } else {
            self.acked_packet_send_times.clear();
        }
    }

    fn detect_lost_packets(
        &mut self, epoch: Epoch, now: Instant, trace_id: &str,
    ) -> (usize, usize) {
        let loss_delay = self.state.rtt_stats.loss_delay(self.time_thresh);

        let loss = self.state.epochs[epoch].detect_lost_packets(
            loss_delay,
            self.pkt_thresh,
            now,
            trace_id,
            epoch,
            self.state.rtt_stats.first_rtt_sample_time,
        );

        if let Some(pkt) = loss.largest_lost_pkt {
            if !self.congestion.in_congestion_recovery(pkt.transmitted_at) {
                (self.congestion.cc_ops.checkpoint)(&mut self.congestion);
            }

            (self.congestion.cc_ops.congestion_event)(
                &mut self.congestion,
                self.state.bytes_in_flight.get(),
                loss.lost_bytes,
                &pkt,
                now,
            );

            self.state
                .bytes_in_flight
                .saturating_subtract(loss.lost_bytes, now);
        }

        // https://www.rfc-editor.org/rfc/rfc9002.html#section-7.6
        // Losing every packet sent over a long enough period means the network
        // is in persistent congestion and the window collapses.
        if loss.lost_ack_eliciting >= 2 &&
            let (Some(first), Some(last)) =
                (loss.first_lost_ack_eliciting, loss.last_lost_ack_eliciting) &&
            self.in_persistent_congestion(first, last)
        {
            self.congestion.on_persistent_congestion();
        }

        self.state
            .bytes_in_flight
            .saturating_subtract(loss.pmtud_lost_bytes, now);

        self.state.epochs[epoch].drain_acked_and_lost_packets(
            now.checked_sub(self.state.rtt_stats.rtt()),
        );

        self.congestion.lost_count += loss.lost_packets;

        (loss.lost_packets, loss.lost_bytes)
    }
}

impl RecoveryOps for LegacyRecovery {
    /// Returns whether or not we should elicit an ACK even if we wouldn't
    /// otherwise have constructed an ACK eliciting packet.
    fn should_elicit_ack(&self, epoch: Epoch) -> bool {
        self.state.should_elicit_ack(epoch)
    }

    fn next_acked_frame(&mut self, epoch: Epoch) -> Option<frame::Frame> {
        self.state.next_acked_frame(epoch)
    }

    fn next_lost_frame(&mut self, epoch: Epoch) -> Option<frame::Frame> {
        self.state.epochs[epoch]
            .pending_lost_frames
            .next_lost_frame()
    }

    #[cfg(test)]
    fn get_largest_acked_on_epoch(&self, epoch: Epoch) -> Option<u64> {
        self.state.epochs[epoch].largest_acked_packet
    }

    fn has_lost_frames(&self, epoch: Epoch) -> bool {
        self.state.epochs[epoch].pending_lost_frames.has_pending()
    }

    fn loss_probes(&self, epoch: Epoch) -> usize {
        self.state.epochs[epoch].loss_probes
    }

    #[cfg(test)]
    fn inc_loss_probes(&mut self, epoch: Epoch) {
        self.state.epochs[epoch].loss_probes += 1;
    }

    #[cfg(test)]
    fn lost_frames_count(&self, epoch: Epoch) -> usize {
        self.state.epochs[epoch].pending_lost_frames.count()
    }

    fn ping_sent(&mut self, epoch: Epoch) {
        self.state.ping_sent(epoch);
    }

    fn on_packet_sent(
        &mut self, mut pkt: Sent, epoch: Epoch,
        handshake_status: HandshakeStatus, now: Instant, trace_id: &str,
    ) {
        let in_flight = pkt.flight.in_flight();
        let sent_bytes = pkt.size;
        self.state.record_ack_eliciting_send(epoch, pkt.flight, now);

        self.congestion.on_packet_sent(
            self.state.bytes_in_flight.get(),
            sent_bytes,
            now,
            &mut pkt,
            self.bytes_lost,
            in_flight,
        );

        if in_flight {
            self.state.record_in_flight(epoch, sent_bytes, now);

            self.state.set_loss_detection_timer(handshake_status, now);
        }

        #[cfg(test)]
        self.state.record_largest_sent(epoch, pkt.pkt_num);

        self.state.epochs[epoch].sent_packets.push_back(pkt);

        trace!("{trace_id} {self:?}");
    }

    fn on_packet_number_skipped(&mut self, pkt_num: u64) {
        self.state.record_skipped(pkt_num);
    }

    fn get_packet_send_time(&self, now: Instant) -> Instant {
        now
    }

    // peer_sent_ack_ranges has been validated before use.
    fn on_ack_received(
        &mut self, peer_sent_ack_ranges: &RangeSet, ack_delay: u64, epoch: Epoch,
        handshake_status: HandshakeStatus, now: Instant, skip_pn: Option<u64>,
        trace_id: &str,
    ) -> Result<OnAckReceivedOutcome> {
        let largest_ack_received =
            validate_ack_ranges(peer_sent_ack_ranges, skip_pn)?;
        let AckedDetectionResult {
            acked_bytes,
            spurious_losses,
            spurious_pkt_thresh,
            has_ack_eliciting,
            has_in_flight_spurious_loss,
        } = self.state.epochs[epoch].detect_and_remove_acked_packets(
            now,
            peer_sent_ack_ranges,
            &mut self.newly_acked,
            &self.state.rtt_stats,
            largest_ack_received,
            trace_id,
        );

        self.acked_packet_send_times
            .extend(self.newly_acked.send_times.iter().copied());

        self.lost_spurious_count += spurious_losses;
        if let Some(thresh) = spurious_pkt_thresh {
            self.pkt_thresh =
                self.pkt_thresh.max(thresh.min(MAX_PACKET_THRESHOLD));
            self.time_thresh = PACKET_REORDER_TIME_THRESHOLD;
        }

        if has_in_flight_spurious_loss {
            (self.congestion.cc_ops.rollback)(&mut self.congestion);
        }

        let largest_acked_pkt_num =
            self.state.epochs[epoch].record_largest_ack(largest_ack_received);

        if let Some(largest_newly_acked) = self.newly_acked.packets.last() &&
            largest_newly_acked.pkt_num == largest_acked_pkt_num &&
            has_ack_eliciting
        {
            let latest_rtt = now - largest_newly_acked.transmitted_at;
            self.state.rtt_stats.update_rtt(
                latest_rtt,
                Duration::from_micros(ack_delay),
                now,
                handshake_status.completed,
            );
        }

        let (lost_packets, lost_bytes) =
            self.detect_lost_packets(epoch, now, trace_id);

        if !self.newly_acked.packets.is_empty() {
            self.congestion.on_packets_acked(
                self.state.bytes_in_flight.get(),
                &mut self.newly_acked.packets,
                &self.state.rtt_stats,
                now,
            );
            self.state
                .bytes_in_flight
                .saturating_subtract(acked_bytes, now);
            if handshake_status.peer_verified_address {
                self.state.pto_count = 0;
            }
        }

        self.state.set_loss_detection_timer(handshake_status, now);
        self.state.epochs[epoch].drain_acked_and_lost_packets(
            now.checked_sub(self.state.rtt_stats.rtt()),
        );
        self.prune_acked_packet_send_times();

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
            // Time threshold loss detection.
            let (lost_packets, lost_bytes) =
                self.detect_lost_packets(epoch, now, trace_id);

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
            (pkt.flight.has_data() &&
                pkt.acked_at.is_none() &&
                pkt.lost_at.is_none())
            .then_some(pkt.frames.as_slice())
        });

        self.state.set_loss_detection_timer(handshake_status, now);

        trace!("{trace_id} {self:?}");

        OnLossDetectionTimeoutOutcome {
            lost_packets: 0,
            lost_bytes: 0,
        }
    }

    fn on_pkt_num_space_discarded(
        &mut self, epoch: Epoch, handshake_status: HandshakeStatus, now: Instant,
    ) {
        let epoch = &mut self.state.epochs[epoch];

        let unacked_bytes = epoch
            .sent_packets
            .iter()
            .filter(|p| {
                p.flight.in_flight() &&
                    p.acked_at.is_none() &&
                    p.lost_at.is_none()
            })
            .fold(0, |acc, p| acc + p.size);

        self.state
            .bytes_in_flight
            .saturating_subtract(unacked_bytes, now);

        epoch.sent_packets.clear();
        epoch.discard_obligations();

        self.state.set_loss_detection_timer(handshake_status, now);
    }

    fn on_path_change(
        &mut self, epoch: Epoch, now: Instant, trace_id: &str,
    ) -> (usize, usize) {
        // Time threshold loss detection.
        self.detect_lost_packets(epoch, now, trace_id)
    }

    fn loss_detection_timer(&self) -> Option<Instant> {
        self.state.loss_timer.time
    }

    fn cwnd(&self) -> usize {
        self.congestion.window()
    }

    fn cwnd_available(&self) -> usize {
        // Open more space (snd_cnt) for PRR when allowed.
        self.cwnd()
            .saturating_sub(self.state.bytes_in_flight.get())
            .saturating_add(self.congestion.prr.snd_cnt)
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
        self.state.rtt_stats.rttvar
    }

    fn pto(&self) -> Duration {
        self.state.rtt_stats.probe_timeout()
    }

    /// The most recent data delivery rate estimate.
    fn delivery_rate(&self) -> Bandwidth {
        self.congestion.delivery_rate()
    }

    fn max_bandwidth(&self) -> Option<Bandwidth> {
        // TODO implement
        None
    }

    fn rtt_persistent_jump_count(&self) -> u64 {
        // Persistent RTT jump counts are produced by the BBR2 RTT jump
        // detector. Legacy Reno/CUBIC recovery does not own a BBR2 network
        // model or run that detector, but it still implements
        // RecoveryOps so PathStats can be populated through one shared
        // interface. Report zero to indicate that no detector is active on
        // this path.
        0
    }

    /// Statistics from when a CCA first exited the startup phase.
    fn startup_exit(&self) -> Option<StartupExit> {
        self.congestion.ssthresh.startup_exit()
    }

    fn max_datagram_size(&self) -> usize {
        self.congestion.max_datagram_size
    }

    fn pmtud_update_max_datagram_size(&mut self, new_max_datagram_size: usize) {
        // Rescale the initial window only until congestion control has
        // made its own decision. A later return to the same byte count
        // is not the initial window.
        if self.congestion.ssthresh.startup_exit().is_none() &&
            self.cwnd() == self.congestion.send_quantum()
        {
            self.congestion.cwnd = new_max_datagram_size.saturating_mul(
                self.congestion.initial_congestion_window_packets,
            );
        }

        self.congestion.max_datagram_size = new_max_datagram_size;
    }

    fn update_max_datagram_size(&mut self, new_max_datagram_size: usize) {
        self.pmtud_update_max_datagram_size(
            self.congestion.max_datagram_size.min(new_max_datagram_size),
        );
    }

    #[cfg(test)]
    fn sent_packets_len(&self, epoch: Epoch) -> usize {
        self.state.epochs[epoch].sent_packets.len()
    }

    #[cfg(test)]
    fn in_flight_count(&self, epoch: Epoch) -> usize {
        self.state.epochs[epoch].timing.in_flight_count
    }

    fn bytes_in_flight(&self) -> usize {
        self.state.bytes_in_flight.get()
    }

    fn has_pending_recovery_work(&self) -> bool {
        self.state.epochs.iter().any(|epoch| {
            // ACK-only packets need no acknowledgment of their own, so they
            // must not prevent an otherwise idle path from being retired.
            epoch.has_pending_work(|pkt| {
                pkt.acked_at.is_none() &&
                    pkt.lost_at.is_none() &&
                    pkt.flight.ack_eliciting()
            })
        })
    }

    fn bytes_in_flight_duration(&self) -> Duration {
        self.state.bytes_in_flight.get_duration()
    }

    #[cfg(test)]
    fn pacing_rate(&self) -> u64 {
        0
    }

    #[cfg(test)]
    fn pto_count(&self) -> u32 {
        self.state.pto_count
    }

    #[cfg(test)]
    fn pkt_thresh(&self) -> Option<u64> {
        Some(self.pkt_thresh)
    }

    #[cfg(test)]
    fn time_thresh(&self) -> f64 {
        self.time_thresh
    }

    #[cfg(test)]
    fn lost_spurious_count(&self) -> usize {
        self.lost_spurious_count
    }

    #[cfg(test)]
    fn detect_lost_packets_for_test(
        &mut self, epoch: Epoch, now: Instant,
    ) -> (usize, usize) {
        self.detect_lost_packets(epoch, now, "")
    }

    // FIXME only used by gcongestion
    fn on_app_limited(&mut self) {
        // Not implemented for legacy recovery, update_app_limited and
        // delivery_rate_update_app_limited used instead.
    }

    #[cfg(test)]
    fn largest_sent_pkt_num_on_path(&self, epoch: Epoch) -> Option<u64> {
        self.state.epochs[epoch].test_largest_sent_pkt_num_on_path
    }

    #[cfg(any(test, feature = "qlog"))]
    fn app_limited(&self) -> bool {
        self.congestion.app_limited
    }

    fn update_app_limited(&mut self, v: bool) {
        self.congestion.update_app_limited(v);
    }

    // FIXME only used by congestion
    fn delivery_rate_update_app_limited(&mut self, v: bool) {
        self.congestion.delivery_rate.update_app_limited(v);
    }

    // FIXME only used by congestion
    fn update_max_ack_delay(&mut self, max_ack_delay: Duration) {
        self.state.rtt_stats.max_ack_delay = max_ack_delay;
    }

    #[cfg(feature = "qlog")]
    fn state_str(&self, now: Instant) -> &'static str {
        (self.congestion.cc_ops.state_str)(&self.congestion, now)
    }

    #[cfg(feature = "qlog")]
    fn get_updated_qlog_event_data(&mut self) -> Option<EventData> {
        let qlog_metrics = QlogMetrics {
            ssthresh: Some(self.congestion.ssthresh.get() as u64),
            ..self.state.metrics(
                self.cwnd(),
                self.congestion.lost_count,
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
        self.congestion.send_quantum()
    }

    fn get_next_release_time(&self) -> ReleaseDecision {
        ReleaseDecision {
            time: ReleaseTime::Immediate,
            allow_burst: false,
        }
    }

    fn gcongestion_enabled(&self) -> bool {
        false
    }

    fn lost_count(&self) -> usize {
        self.congestion.lost_count
    }

    fn bytes_lost(&self) -> u64 {
        self.bytes_lost
    }
}

impl std::fmt::Debug for LegacyRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "timer={:?} ", self.state.loss_timer)?;
        write!(f, "latest_rtt={:?} ", self.state.rtt_stats.latest_rtt)?;
        write!(f, "srtt={:?} ", self.state.rtt_stats.smoothed_rtt)?;
        write!(f, "min_rtt={:?} ", *self.state.rtt_stats.min_rtt)?;
        write!(f, "rttvar={:?} ", self.state.rtt_stats.rttvar)?;
        write!(f, "cwnd={} ", self.cwnd())?;
        write!(f, "ssthresh={} ", self.congestion.ssthresh.get())?;
        write!(f, "bytes_in_flight={} ", self.state.bytes_in_flight.get())?;
        write!(f, "app_limited={} ", self.congestion.app_limited)?;
        write!(
            f,
            "congestion_recovery_start_time={:?} ",
            self.congestion.recovery_started_at
        )?;
        write!(f, "{:?} ", self.congestion.delivery_rate)?;

        if self.congestion.hystart.enabled() {
            write!(f, "hystart={:?} ", self.congestion.hystart)?;
        }

        // CC-specific debug info
        if let Some(debug_fmt) = self.congestion.cc_ops.debug_fmt {
            debug_fmt(&self.congestion, f)?;
        }

        Ok(())
    }
}

#[derive(Clone)]
pub struct Acked {
    pub pkt_num: u64,

    pub transmitted_at: Instant,

    pub size: usize,

    /// Whether the acknowledged packet contributed to bytes in flight.
    pub in_flight: bool,

    pub rtt: Duration,

    pub delivered: u64,

    pub delivered_time: Instant,

    pub first_sent_time: Instant,

    pub is_app_limited: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::HandshakeStatus;
    use std::time::Instant;

    #[rstest::rstest]
    fn legacy_pmtu_uses_live_mss(
        #[values("cubic", "reno")] algorithm: &str,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut config = crate::Config::new(crate::PROTOCOL_VERSION)?;
        config.set_cc_algorithm_name(algorithm)?;
        let mut r = LegacyRecovery::new(&config);
        let initial_packets = r.congestion.initial_congestion_window_packets;

        r.pmtud_update_max_datagram_size(1450);
        assert_eq!(r.max_datagram_size(), 1450);
        assert_eq!(r.cwnd(), 1450 * initial_packets);
        assert_eq!(r.send_quantum(), r.cwnd());

        // A loss can occur even if the window subsequently equals the
        // original initial byte count. Do not rescale that learned window.
        r.congestion.ssthresh.update(r.cwnd(), false);
        let learned = r.cwnd();
        r.pmtud_update_max_datagram_size(1600);
        assert_eq!(r.max_datagram_size(), 1600);
        assert_eq!(r.cwnd(), learned);
        assert_eq!(r.send_quantum(), 1600 * initial_packets);

        r.update_max_datagram_size(1300);
        assert_eq!(r.max_datagram_size(), 1300);
        r.congestion.on_persistent_congestion();
        assert_eq!(r.cwnd(), 1300 * crate::recovery::MINIMUM_WINDOW_PACKETS);
        Ok(())
    }

    #[test]
    fn test_high_pto_count_no_panic()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = crate::Config::new(crate::PROTOCOL_VERSION)?;
        let recovery_config = config.recovery;
        let mut r = LegacyRecovery::new_with_config(&recovery_config);

        r.state.pto_count = 99999;

        #[cfg(feature = "qlog")]
        {
            let Some(EventData::QuicMetricsUpdated(initial)) =
                r.get_updated_qlog_event_data()
            else {
                return Err("expected initial recovery metrics".into());
            };
            assert_eq!(initial.pto_count, Some(u16::MAX));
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
