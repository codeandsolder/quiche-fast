// Copyright (C) 2026, codeandsolder contributors.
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

use std::collections::VecDeque;
use std::ops::Range;
use std::time::Duration;
use std::time::Instant;

use super::EpochTiming;
use super::HandshakeStatus;
use super::LossDetectionTimer;
use super::MAX_OUTSTANDING_NON_ACK_ELICITING;
use super::MAX_PACKET_THRESHOLD;
use super::MAX_PTO_PROBES_COUNT;
use super::PacketFlight;
use super::RecoveryConfig;
use super::RecoveryDeadline;
use super::bytes_in_flight::BytesInFlight;
use super::packet_distance;
use super::pending_lost_frames::LostFrameQueue;
use super::pending_lost_frames::PendingLostFrames;
use super::recovery_deadline;
use super::rtt::RttStats;
use crate::frame;
use crate::packet::Epoch;

#[cfg(feature = "qlog")]
use super::QlogMetrics;

/// Common packet-number-space state. Only the engine's sent-packet
/// representation and frame ordering vary.
pub struct PacketSpace<P, Q: LostFrameQueue> {
    pub timing: EpochTiming,
    pub largest_acked_packet: Option<u64>,
    pub sent_packets: VecDeque<P>,
    pub skipped_packet_numbers: Vec<u64>,
    pub loss_probes: usize,
    pub acked_frames: Q,
    pub pending_lost_frames: PendingLostFrames<Q>,
    #[cfg(test)]
    pub test_largest_sent_pkt_num_on_path: Option<u64>,
}

impl<P, Q: LostFrameQueue> Default for PacketSpace<P, Q> {
    fn default() -> Self {
        Self {
            timing: EpochTiming::default(),
            largest_acked_packet: None,
            sent_packets: VecDeque::new(),
            skipped_packet_numbers: Vec::new(),
            loss_probes: 0,
            acked_frames: Q::default(),
            pending_lost_frames: PendingLostFrames::default(),
            #[cfg(test)]
            test_largest_sent_pkt_num_on_path: None,
        }
    }
}

impl<P, Q: LostFrameQueue> PacketSpace<P, Q> {
    pub fn largest_ack(&self, received: u64) -> u64 {
        self.largest_acked_packet.unwrap_or(0).max(received)
    }

    pub fn record_largest_ack(&mut self, received: u64) -> u64 {
        let largest = self.largest_ack(received);
        self.largest_acked_packet = Some(largest);
        largest
    }

    pub fn prune_skipped(&mut self, received: u64) {
        self.skipped_packet_numbers
            .retain(|&pn| received < pn.saturating_add(MAX_PACKET_THRESHOLD));
    }

    pub fn discard_obligations(&mut self) {
        self.pending_lost_frames.clear();
        self.acked_frames.clear();
        self.timing = EpochTiming::default();
        self.loss_probes = 0;
    }

    pub fn queue_probe_frames(
        &mut self, frames: impl FnMut(&P) -> Option<&[frame::Frame]>,
    ) {
        // Do not schedule more frames while a previous PTO is undrained.
        if !self.pending_lost_frames.pto_is_empty() {
            return;
        }

        // Retransmit data from the oldest outstanding data packets without
        // declaring those packets lost. Unreliable datagrams must not be
        // counted as losses merely because another frame triggered a PTO.
        let frames = self
            .sent_packets
            .iter()
            .filter_map(frames)
            .take(self.loss_probes)
            .flatten()
            .filter(|f| {
                !matches!(
                    f,
                    frame::Frame::DatagramHeader { .. } |
                        frame::Frame::Datagram { .. }
                )
            })
            .cloned();
        self.pending_lost_frames.queue_pto(frames);
    }

    pub fn drain_handled_packets(&mut self, mut handled: impl FnMut(&P) -> bool) {
        // Only remove a contiguous prefix to avoid compacting the queue.
        while self.sent_packets.front().is_some_and(&mut handled) {
            self.sent_packets.pop_front();
        }
    }

    pub fn has_pending_work(
        &self, pending_packet: impl FnMut(&P) -> bool,
    ) -> bool {
        !self.acked_frames.is_empty() ||
            self.pending_lost_frames.has_pending() ||
            self.loss_probes != 0 ||
            self.sent_packets.iter().any(pending_packet)
    }
}

/// Select the live sent packets intersecting a validated ACK range.
/// Sent packet numbers are strictly increasing, including across gaps.
pub fn acknowledged_packets<P>(
    packets: &mut VecDeque<P>, range: Range<u64>, number: impl Fn(&P) -> u64,
) -> impl Iterator<Item = &mut P> {
    let start = if packets.front().is_some_and(|p| number(p) >= range.start) {
        0
    } else {
        packets
            .binary_search_by_key(&range.start, &number)
            .unwrap_or_else(|i| i)
    };

    packets
        .range_mut(start..)
        .take_while(move |p| number(p) < range.end)
}

/// Per-path recovery bookkeeping shared by all congestion controllers.
pub struct RecoveryState<P, Q: LostFrameQueue> {
    pub epochs: [PacketSpace<P, Q>; Epoch::count()],
    pub loss_timer: LossDetectionTimer,
    pub pto_count: u32,
    pub rtt_stats: RttStats,
    pub bytes_in_flight: BytesInFlight,
    pub outstanding_non_ack_eliciting: usize,
    #[cfg(feature = "qlog")]
    pub qlog_metrics: QlogMetrics,
    #[cfg(feature = "qlog")]
    pub qlog_prev_cc_state: &'static str,
}

impl<P, Q: LostFrameQueue> RecoveryState<P, Q> {
    pub fn new(config: &RecoveryConfig) -> Self {
        Self {
            epochs: Default::default(),
            loss_timer: LossDetectionTimer::default(),
            pto_count: 0,
            rtt_stats: RttStats::new(config.initial_rtt, config.max_ack_delay),
            bytes_in_flight: BytesInFlight::default(),
            outstanding_non_ack_eliciting: 0,
            #[cfg(feature = "qlog")]
            qlog_metrics: QlogMetrics::default(),
            #[cfg(feature = "qlog")]
            qlog_prev_cc_state: "",
        }
    }
}

impl<P, Q: LostFrameQueue> RecoveryState<P, Q> {
    pub fn deadline(
        &self, handshake: HandshakeStatus, now: Instant,
    ) -> Option<RecoveryDeadline> {
        recovery_deadline(
            handshake,
            now,
            self.bytes_in_flight.is_zero(),
            &self.rtt_stats,
            self.pto_count,
            |epoch| self.epochs[epoch].timing,
        )
    }

    pub fn set_loss_detection_timer(
        &mut self, handshake: HandshakeStatus, now: Instant,
    ) {
        self.loss_timer.update(self.deadline(handshake, now));
    }

    pub fn should_elicit_ack(&self, epoch: Epoch) -> bool {
        self.epochs[epoch].loss_probes > 0 ||
            self.outstanding_non_ack_eliciting >=
                MAX_OUTSTANDING_NON_ACK_ELICITING
    }

    pub fn record_ack_eliciting_send(
        &mut self, epoch: Epoch, flight: PacketFlight, transmitted_at: Instant,
    ) {
        if flight.ack_eliciting() {
            self.epochs[epoch].timing.last_ack_eliciting = Some(transmitted_at);
            self.outstanding_non_ack_eliciting = 0;
        } else {
            self.outstanding_non_ack_eliciting += 1;
        }
    }

    pub fn record_in_flight(&mut self, epoch: Epoch, bytes: usize, now: Instant) {
        self.epochs[epoch].timing.in_flight_count += 1;
        self.bytes_in_flight.add(bytes, now);
    }

    pub fn record_skipped(&mut self, packet_number: u64) {
        self.epochs[Epoch::Application]
            .skipped_packet_numbers
            .push(packet_number);
    }

    #[cfg(test)]
    pub fn record_largest_sent(&mut self, epoch: Epoch, packet_number: u64) {
        let largest = &mut self.epochs[epoch].test_largest_sent_pkt_num_on_path;
        *largest = (*largest).max(Some(packet_number));
    }

    pub fn next_acked_frame(&mut self, epoch: Epoch) -> Option<frame::Frame> {
        self.epochs[epoch].acked_frames.pop_for_retransmission()
    }

    pub fn ping_sent(&mut self, epoch: Epoch) {
        let probes = &mut self.epochs[epoch].loss_probes;
        *probes = probes.saturating_sub(1);
    }

    /// RFC 9002 section 6.2.4: probe the selected space, and every other
    /// eligible packet-number space with data in flight.
    pub fn begin_probe(
        &mut self, epoch: Epoch, handshake: HandshakeStatus,
    ) -> &mut PacketSpace<P, Q> {
        self.pto_count = self.pto_count.saturating_add(1);
        let count = (self.pto_count as usize).min(MAX_PTO_PROBES_COUNT);

        for other in [Epoch::Initial, Epoch::Handshake, Epoch::Application] {
            if other == epoch ||
                self.epochs[other].timing.in_flight_count == 0 ||
                (other == Epoch::Application && !handshake.completed)
            {
                continue;
            }

            let probes = &mut self.epochs[other].loss_probes;
            *probes = (*probes).max(count);
        }
        let space = &mut self.epochs[epoch];
        space.loss_probes = count;
        space
    }

    #[cfg(feature = "qlog")]
    pub fn metrics(
        &self, cwnd: usize, lost_count: usize, lost_bytes: u64, app_limited: bool,
    ) -> QlogMetrics {
        QlogMetrics {
            min_rtt: *self.rtt_stats.min_rtt,
            smoothed_rtt: self.rtt_stats.rtt(),
            latest_rtt: self.rtt_stats.latest_rtt(),
            rttvar: self.rtt_stats.rttvar,
            cwnd: cwnd as u64,
            bytes_in_flight: self.bytes_in_flight.get() as u64,
            lost_packets: Some(lost_count as u64),
            lost_bytes: Some(lost_bytes),
            pto_count: Some(super::qlog_pto_count(self.pto_count)),
            app_limited: Some(app_limited),
            ..Default::default()
        }
    }
}
/// RFC 9002 packet/time threshold for the current largest acknowledged packet.
/// The caller visits outstanding packets in increasing packet number order.
pub struct LossWindow<'a> {
    lost_send_time: Option<Instant>,
    packet_threshold: Option<u64>,
    largest_acked: u64,
    skipped_packet_numbers: &'a [u64],
}

impl<'a> LossWindow<'a> {
    pub fn new(
        now: Instant, delay: Duration, packet_threshold: Option<u64>,
        largest_acked: u64, skipped_packet_numbers: &'a [u64],
    ) -> Self {
        Self {
            lost_send_time: now.checked_sub(delay),
            packet_threshold,
            largest_acked,
            skipped_packet_numbers,
        }
    }

    pub fn is_lost(&self, packet_number: u64, sent_at: Instant) -> bool {
        self.lost_send_time.is_some_and(|time| sent_at <= time) ||
            self.packet_threshold.is_some_and(|threshold| {
                packet_distance(
                    self.largest_acked,
                    packet_number,
                    self.skipped_packet_numbers,
                ) >= threshold
            })
    }
}
