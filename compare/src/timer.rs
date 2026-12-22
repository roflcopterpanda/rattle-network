// SPDX-License-Identifier: MIT

//! The timers and congestion control, in the scenarios of smoltcp's `src/socket/tcp.rs` and
//! `src/socket/tcp/congestion/reno.rs`, which are under the 0BSD license, and then a sender over a network that loses
//! and reorders segments. A name in brackets is that of smoltcp's test without `test_`. Times are milliseconds there.
//!
//! We differ on purpose:
//! * The user timeout runs only while the peer owes us something, and starts over with its progress. smoltcp's starts
//!   with the last segment that came, also in an idle connection ([established_timeout]).
//! * Keep-alive starts with a whole interval. smoltcp sends the first at once.
//! * The first RTO is 1 s, or the minimum if that is more. smoltcp's can be set.
//! * After a lost SYN, RTO is 3 s (RFC 6298, 5.7), and smoltcp's stays doubled.
//! * RTO keeps SRTT after three timeouts. smoltcp forgets it, as RFC 6298 allows.
//! * After a timeout, SND.NXT stays and the flight is gone through again. smoltcp moves its own back.
//! * The window starts at RFC 6928's ten segments, and smoltcp's at two. Fast recovery is NewReno's: it goes on
//!   until all that was in flight is acknowledged, where smoltcp leaves it with the first new ACK.
//! * In congestion avoidance the window grows by one segment for each window acknowledged. smoltcp adds
//!   MSS * MSS / cwnd for each ACK.

use crate::{Random, rattle_function, time};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::ffi::c_void;
use std::hint::black_box;
use std::mem::transmute;

type Call = unsafe extern "C" fn(*mut [u64; 64], u32, u64, *const [u64; 5], *const [u64; 4], *mut [u64; 16]);
type Run = unsafe extern "C" fn(*mut [u64; 64], u32, u32) -> u64;

const NEVER: u64 = u64::MAX;
const MS: u64 = 1000;

/// Minimum RTO, delay of ACKs, TIME-WAIT, user timeout and keep-alive.
const USUAL: [u64; 5] = [1000 * MS, 10 * MS, 10_000 * MS, NEVER, NEVER];

const NOT_YET: u64 = 0;
const GIVE_UP: u64 = 1;
const RESEND: u64 = 2;
const PROBE: u64 = 3;
const KEEP_ALIVE: u64 = 4;
const CLOSE: u64 = 5;
const SEND_ACK: u64 = 6;
const OVERRIDE: u64 = 7;

const IDLE: u64 = 0;
const FLIGHT: u64 = 1;
const SHUT: u64 = 2;
const LINGER: u64 = 3;
const SMALL: u64 = 4;

const OPEN: u64 = 0;
const GUARDED: u64 = 1;
const RECOVERY: u64 = 2;
const LOSS: u64 = 3;

struct Both {
    call: Call,
    data: [u64; 64],
    settings: [u64; 5],
    out: [u64; 16],
}

impl Both {
    fn new(settings: [u64; 5], is_on: bool, mss: u64) -> Both {
        let call = unsafe { transmute::<*mut c_void, Call>(rattle_function("rattle_timer")) };
        let mut both = Both { call, data: [0; 64], settings, out: [0; 16] };
        both.call(0, 0, [is_on as u64, mss, 0, 0]);
        both
    }
    fn cubic(mss: u64) -> Both {
        let mut both = Both::new(USUAL, true, mss);
        both.call(0, 0, [1, mss, 1, 0]);
        both
    }
    fn call(&mut self, call: u32, now: u64, args: [u64; 4]) -> u64 {
        unsafe { (self.call)(&mut self.data, call, now, &self.settings, &args, &mut self.out) };
        self.out[0]
    }

    fn due(&mut self, now: u64) -> u64 {
        self.call(1, now, [0; 4])
    }
    fn wait_for(&mut self, now: u64, wait: u64) {
        self.call(2, now, [wait, 0, 0, 0]);
    }
    fn start(&mut self, now: u64, wait: u64) {
        self.call(3, now, [wait, 0, 0, 0]);
    }
    fn sent(&mut self, now: u64, end: u32) {
        self.call(4, now, [end as u64, 0, 0, 0]);
    }
    fn acknowledged(&mut self, now: u64, ack: u32, echoed: Option<u64>) {
        self.call(5, now, [ack as u64, echoed.unwrap_or(NEVER), 0, 0]);
    }
    fn heard(&mut self, now: u64) {
        self.call(6, now, [0; 4]);
    }
    fn resent(&mut self, now: u64, is_syn: bool) {
        self.call(7, now, [is_syn as u64, 0, 0, 0]);
    }
    fn resent_early(&mut self, now: u64) {
        self.call(8, now, [0; 4]);
    }
    fn probed(&mut self, now: u64) {
        self.call(9, now, [0; 4]);
    }
    fn kept_alive(&mut self, now: u64) {
        self.call(10, now, [0; 4]);
    }
    fn received(&mut self, now: u64, len: u64, mss: u64) {
        self.call(11, now, [len, mss, 0, 0]);
    }
    fn ack_now(&mut self, now: u64) {
        self.call(12, now, [0; 4]);
    }
    fn ack_sent(&mut self) {
        self.call(13, 0, [0; 4]);
    }
    fn may_challenge(&mut self, now: u64) -> bool {
        self.call(14, now, [0; 4]) == 1
    }
    fn needed(&mut self, lingering: bool, in_flight: bool, waiting: bool, shut: bool) -> u64 {
        self.call(15, 0, [lingering, in_flight, waiting, shut].map(u64::from))
    }
    fn deadline(&self) -> u64 {
        self.out[2]
    }
    fn timeout(&self) -> u64 {
        self.out[3]
    }

    /// All that may go out now is in flight.
    fn settled(&mut self, now: u64, flight: u64) {
        self.call(26, now, [flight, 0, 0, 0]);
    }
    fn progress(&mut self, count: u64, flight: u64) -> bool {
        self.call(20, 0, [count, flight, 0, 0]) == 1
    }
    fn duplicate(&mut self, flight: u64) -> bool {
        self.call(21, 0, [flight, 0, 0, 0]) == 1
    }
    fn timed_out(&mut self, flight: u64) {
        self.call(22, 0, [flight, 0, 0, 0]);
    }
    /// Where to send next, and how much.
    fn place(&mut self, flight: u64, peer: u64) -> (u64, u64) {
        self.call(23, 0, [flight, peer, 0, 0]);
        (self.out[0], self.out[1])
    }
    fn sent_again(&mut self, count: u64) {
        self.call(24, 0, [count, 0, 0, 0]);
    }
    fn cwnd(&self) -> u64 {
        self.out[6]
    }
    fn ssthresh(&self) -> u64 {
        self.out[7]
    }
    fn phase(&self) -> u64 {
        self.out[8]
    }
}

fn round_trips() {
    // [rtt_estimator]
    let mut t = Both::new(USUAL, false, 1024);
    assert_eq!(t.timeout(), 1000 * MS);
    let expected = [
        6000, 5000, 4252, 3692, 3272, 2956, 2720, 2540, 2408, 2308, 2232, 2176, 2132, 2100, 2076, 2060, 2048, 2036, 2028,
        2024, 2020, 2016, 2012, 2012,
    ];
    for rto in expected {
        t.acknowledged(0, 0, Some(2000 * MS));
        // smoltcp rounds both up to milliseconds at each step, and four times one of those errors goes into RTO.
        assert!(t.timeout() <= rto * MS && rto * MS < t.timeout() + 20 * MS, "{} {rto}", t.timeout());
    }
    // [rtt_estimator_min_rto] and [set_min_rto_raises_current_rto]
    let mut t = Both::new([10 * MS, 10 * MS, 0, NEVER, NEVER], false, 1024);
    assert_eq!(t.timeout(), 1000 * MS);
    t.acknowledged(0, 0, Some(0));
    assert_eq!(t.timeout(), 10 * MS);
    let mut t = Both::new(USUAL, false, 1024);
    t.acknowledged(0, 0, Some(0));
    assert_eq!(t.timeout(), 1000 * MS);
    // Never more than a minute.
    t.acknowledged(0, 0, Some(1 << 60));
    assert_eq!(t.timeout(), 60_000 * MS);

    // One segment at a time is timed, and only by an ACK that covers it, also where the numbers wrap.
    for start in [1u32, u32::MAX - 5, i32::MAX as u32 - 5] {
        let mut t = Both::new([1, 10 * MS, 0, NEVER, NEVER], false, 1024);
        t.sent(100, start.wrapping_add(10));
        t.sent(200, start.wrapping_add(20));
        t.acknowledged(500, start.wrapping_add(9), None);
        assert_eq!(t.timeout(), 1000 * MS);
        t.acknowledged(600, start.wrapping_add(10), None);
        assert_eq!(t.timeout(), 500 + 1000);
        // Nothing is timed now, so this changes nothing.
        t.acknowledged(900, start.wrapping_add(20), None);
        assert_eq!(t.timeout(), 1500);
        // Karn: what was sent twice gives no round trip.
        t.sent(1000, start.wrapping_add(30));
        t.resent_early(1001);
        t.acknowledged(1001, start.wrapping_add(30), None);
        assert_eq!(t.timeout(), 1500);
    }
}

fn retransmission() {
    // [retransmit_exponential_backoff] and [timer_retransmit]
    let mut t = Both::new(USUAL, false, 1024);
    t.sent(0, 7);
    t.wait_for(0, FLIGHT);
    let mut at = 0;
    for doubled in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
        at += doubled * 1000 * MS;
        assert_eq!((t.due(at - 1), t.deadline()), (NOT_YET, at));
        // More text doesn't put it off, and it stays due until it is done.
        t.sent(at - 1, 9);
        t.wait_for(at - 1, FLIGHT);
        assert_eq!((t.due(at), t.due(at + 5)), (RESEND, RESEND));
        t.resent(at, false);
    }
    // The back-off lasts until there is a new round trip.
    t.acknowledged(at, 9, None);
    assert_eq!((t.timeout(), t.deadline()), (60_000 * MS, at + 60_000 * MS));
    t.sent(at, 11);
    t.acknowledged(at + 100 * MS, 11, None);
    assert_eq!((t.timeout(), t.deadline()), (1000 * MS, at + 1100 * MS));
    t.wait_for(at + 100 * MS, IDLE);
    assert_eq!((t.due(1 << 62), t.deadline()), (NOT_YET, NEVER));

    // Fast retransmit restarts the RTO, but neither backs it off nor buys more time from the user.
    let mut settings = USUAL;
    settings[3] = 1500 * MS;
    let mut t = Both::new(settings, false, 1024);
    t.sent(0, 7);
    t.wait_for(0, FLIGHT);
    t.resent_early(990 * MS);
    assert_eq!((t.timeout(), t.deadline()), (1000 * MS, 1500 * MS));
    assert_eq!((t.due(1000 * MS), t.due(1500 * MS)), (NOT_YET, GIVE_UP));

    // [retransmit_timer_restart_on_partial_ack]
    let mut t = Both::new(USUAL, false, 1024);
    t.sent(0, 7);
    t.wait_for(0, FLIGHT);
    t.sent(0, 13);
    t.acknowledged(600 * MS, 7, None);
    t.wait_for(600 * MS, FLIGHT);
    assert_eq!((t.due(2399 * MS), t.due(2400 * MS)), (NOT_YET, RESEND));

    // A lost SYN: text starts with 3 s. With a round trip by timestamps, it starts with that.
    for (echoed, rto) in [(None, 3000 * MS), (Some(500 * MS), 1500 * MS)] {
        let mut t = Both::new(USUAL, false, 1024);
        t.sent(0, 1);
        t.wait_for(0, FLIGHT);
        assert_eq!(t.due(1000 * MS), RESEND);
        t.resent(1000 * MS, true);
        t.acknowledged(1500 * MS, 1, echoed);
        assert_eq!(t.timeout(), rto);
        t.acknowledged(1600 * MS, 1, None);
        assert_eq!(t.timeout(), rto);
    }
}

fn probes() {
    // [zero_window_probe_enter_on_win_update], [zero_window_probe_enter_on_send], [zero_window_probe_exit], and what
    // is waited for in general.
    let mut t = Both::new(USUAL, false, 1024);
    for (facts, wait) in [
        ([false, false, false, false], IDLE), ([false, false, true, false], SMALL), ([false, false, true, true], SHUT),
        ([false, false, false, true], IDLE), ([false, true, false, false], FLIGHT), ([false, true, true, false], FLIGHT),
        ([false, true, false, true], SHUT), ([true, false, false, true], LINGER), ([true, true, true, true], LINGER),
    ] {
        assert_eq!(t.needed(facts[0], facts[1], facts[2], facts[3]), wait);
    }
    // Text that waits for a better segment waits for 200 ms, and that starts over only with another cause to wait.
    let mut t = Both::new(USUAL, false, 1024);
    t.wait_for(0, SMALL);
    t.wait_for(150 * MS, SMALL);
    assert_eq!((t.due(200 * MS - 1), t.due(200 * MS)), (NOT_YET, OVERRIDE));
    t.wait_for(200 * MS, FLIGHT);
    assert_eq!(t.deadline(), 1200 * MS);
    // [zero_window_probe_backoff_nack_reply] and [zero_window_probe_backoff_no_reply]
    for replies in [true, false] {
        let mut t = Both::new(USUAL, false, 1024);
        t.wait_for(0, SHUT);
        for at in [1000 * MS, 3000 * MS, 7000 * MS, 15_000 * MS, 31_000 * MS, 63_000 * MS, 123_000 * MS, 183_000 * MS] {
            assert_eq!((t.due(at - 1), t.due(at)), (NOT_YET, PROBE));
            t.probed(at);
            if replies {
                t.heard(at + 100 * MS);
                t.wait_for(at + 100 * MS, SHUT);
            }
        }
        // The RTO itself isn't backed off.
        assert_eq!(t.timeout(), 1000 * MS);
        // [zero_window_reopens_inflight_data]
        t.wait_for(200_000 * MS, FLIGHT);
        assert_eq!(t.deadline(), 201_000 * MS);
    }
    // The connection stays as long as probes are answered (RFC 9293, 3.8.6.1), and no longer.
    let mut settings = USUAL;
    settings[3] = 100_000 * MS;
    let mut t = Both::new(settings, false, 1024);
    t.wait_for(0, SHUT);
    let mut now = 0;
    for _ in 0..50 {
        now = t.deadline();
        assert_eq!(t.due(now), PROBE);
        t.probed(now);
        t.heard(now + MS);
    }
    let heard = now + MS;
    while t.due(t.deadline()) == PROBE {
        now = t.deadline();
        t.probed(now);
    }
    assert_eq!((t.due(t.deadline()), t.deadline()), (GIVE_UP, heard + 100_000 * MS));
}

fn timeouts() {
    // [listen_timeout] and [closed_timeout]: nothing to wait for. [connect_timeout]
    let mut settings = USUAL;
    settings[3] = 100 * MS;
    let mut t = Both::new(settings, false, 1024);
    assert_eq!(t.deadline(), NEVER);
    t.wait_for(150 * MS, FLIGHT);
    assert_eq!((t.deadline(), t.due(249 * MS), t.due(250 * MS)), (250 * MS, NOT_YET, GIVE_UP));
    // [established_timeout], but for the idle time before the text. [fin_wait_1_timeout] and [last_ack_timeout] are alike.
    settings[3] = 2000 * MS;
    let mut t = Both::new(settings, false, 1024);
    t.wait_for(255 * MS, FLIGHT);
    assert_eq!((t.due(1255 * MS), t.deadline()), (RESEND, 1255 * MS));
    t.resent(1255 * MS, false);
    assert_eq!((t.due(2254 * MS), t.due(2255 * MS)), (NOT_YET, GIVE_UP));
    // Progress starts it over.
    t.acknowledged(2000 * MS, 1, None);
    assert_eq!((t.due(3999 * MS), t.due(4000 * MS)), (NOT_YET, GIVE_UP));

    // [sends_keep_alive], but for the first one, and [disable_keep_alive]
    let mut settings = USUAL;
    settings[4] = 100 * MS;
    let mut t = Both::new(settings, false, 1024);
    t.heard(0);
    for at in [100 * MS, 200 * MS] {
        assert_eq!((t.due(at - 1), t.due(at)), (NOT_YET, KEEP_ALIVE));
        t.kept_alive(at);
    }
    t.heard(250 * MS);
    assert_eq!((t.due(345 * MS), t.due(350 * MS)), (NOT_YET, KEEP_ALIVE));
    t.settings[4] = NEVER;
    t.heard(350 * MS);
    assert_eq!(t.deadline(), NEVER);
    // [established_keep_alive_timeout]: the timeout counts from the first keep-alive without an answer.
    let mut settings = USUAL;
    settings[3] = 100 * MS;
    settings[4] = 50 * MS;
    let mut t = Both::new(settings, false, 1024);
    t.heard(105 * MS);
    assert_eq!((t.due(154 * MS), t.due(155 * MS)), (NOT_YET, KEEP_ALIVE));
    t.kept_alive(155 * MS);
    assert_eq!((t.due(204 * MS), t.due(205 * MS)), (NOT_YET, KEEP_ALIVE));
    t.kept_alive(205 * MS);
    assert_eq!((t.due(254 * MS), t.due(255 * MS)), (NOT_YET, GIVE_UP));

    // [time_wait_retransmit] and [time_wait_timeout]
    let mut t = Both::new(USUAL, false, 1024);
    t.start(0, LINGER);
    t.wait_for(3000 * MS, LINGER);
    assert_eq!(t.deadline(), 10_000 * MS);
    t.start(5000 * MS, LINGER);
    assert_eq!((t.due(15_000 * MS - 1), t.due(15_000 * MS)), (NOT_YET, CLOSE));

    // One challenge ACK a second.
    let mut t = Both::new(USUAL, false, 1024);
    assert_eq!([5, 6, 1_000_004, 1_000_005, 1_000_006].map(|now| t.may_challenge(now)), [true, false, false, true, false]);
}

fn delayed_acks() {
    let mss = 536;
    // [delayed_ack], [delayed_ack_win] and [delayed_ack_reply]
    let mut t = Both::new(USUAL, false, 1024);
    t.received(0, 3, mss);
    assert_eq!((t.due(0), t.deadline()), (NOT_YET, 10 * MS));
    // More text doesn't put it off.
    t.received(9 * MS, 3, mss);
    assert_eq!((t.due(10 * MS), t.due(11 * MS)), (SEND_ACK, SEND_ACK));
    t.ack_sent();
    assert_eq!(t.deadline(), NEVER);
    // [delayed_ack_every_rmss]
    t.received(0, mss - 1, mss);
    assert_eq!(t.due(0), NOT_YET);
    t.received(0, 1, mss);
    assert_eq!(t.due(0), NOT_YET);
    t.received(0, 1, mss);
    assert_eq!(t.due(0), SEND_ACK);
    t.ack_sent();
    // [delayed_ack_every_rmss_or_more], and full segments that are a little shorter than the MSS, as with timestamps.
    for len in [mss, mss - 12] {
        t.received(0, len, mss);
        assert_eq!(t.due(0), NOT_YET);
        t.received(0, len, mss);
        assert_eq!(t.due(0), SEND_ACK);
        t.ack_sent();
    }
    t.received(5, 1, mss);
    t.ack_now(7);
    assert_eq!((t.due(6), t.due(7)), (NOT_YET, SEND_ACK));
}

fn congestion() {
    const MSS: u64 = 1024;
    let mut c = Both::new(USUAL, true, MSS);
    // RFC 6928.
    assert_eq!(c.cwnd(), 10 * MSS);
    for (mss, window) in [(536, 5360), (1460, 14600), (1500, 14600), (8960, 17920), (65535, 131070)] {
        assert_eq!(Both::new(USUAL, true, mss).cwnd(), window);
    }
    // RFC 9438, 5.8: cwnd grows only if it is used, up to less than a segment.
    for flight in [0, 9 * MSS] {
        c.settled(0, flight);
        c.progress(MSS, flight);
        assert_eq!(c.cwnd(), 10 * MSS);
    }
    c.settled(0, 9 * MSS + 1);
    // [progress_to_ca_via_rto] and [slow_start_works]
    for i in 1..=30 {
        c.progress(MSS, 0);
        assert_eq!(c.cwnd(), (10 + i) * MSS);
    }
    let flight = c.cwnd();
    c.timed_out(flight);
    assert_eq!((c.cwnd(), c.ssthresh(), c.phase()), (MSS, flight / 2, LOSS));
    // [repeated_rto_holds_ssthresh]
    c.timed_out(MSS);
    assert_eq!((c.cwnd(), c.ssthresh()), (MSS, flight / 2));
    c.timed_out(flight);
    let mut left = flight;
    while c.cwnd() < c.ssthresh() {
        let before = c.cwnd();
        left -= MSS;
        assert!(!c.progress(MSS, left));
        assert_eq!(c.cwnd(), before + MSS);
    }
    assert_eq!(c.cwnd(), c.ssthresh());
    // [congestion_avoidance_works]: one segment for each window that is acknowledged.
    let before = c.cwnd();
    for _ in 0..19 {
        c.progress(MSS, flight);
        assert_eq!(c.cwnd(), before);
    }
    c.progress(MSS, flight);
    assert_eq!(c.cwnd(), before + MSS);

    // [fast_recovery_works], [progress_to_ca_via_loss] and [fast_retransmit_dup_acks_counter]
    let mut c = Both::new(USUAL, true, MSS);
    c.settled(0, 10 * MSS);
    (0..22).for_each(|_| { c.progress(MSS, 0); });
    let flight = 32 * MSS;
    assert_eq!([c.duplicate(flight), c.duplicate(flight)], [false, false]);
    assert_eq!((c.cwnd(), c.phase()), (32 * MSS, OPEN));
    assert!(c.duplicate(flight));
    assert_eq!((c.cwnd(), c.ssthresh(), c.phase()), (19 * MSS, 16 * MSS, RECOVERY));
    for i in 1..=9 {
        assert!(!c.duplicate(flight));
        assert_eq!((c.cwnd(), c.ssthresh()), ((19 + i) * MSS, 16 * MSS));
    }
    // NewReno: a partial ACK sends the next segment again, and the last one ends it.
    assert!(c.progress(2 * MSS, 30 * MSS));
    assert_eq!((c.cwnd(), c.phase()), (27 * MSS, RECOVERY));
    assert!(!c.progress(30 * MSS, 20 * MSS));
    assert_eq!((c.cwnd(), c.phase()), (16 * MSS, GUARDED));
    // [fast_retransmit_duplicate_detection]: duplicates that what was sent twice brings about don't count.
    assert!((0..10).all(|_| !c.duplicate(20 * MSS)));
    c.progress(1, 20 * MSS);
    assert_eq!([(); 3].map(|_| c.duplicate(20 * MSS)), [false, false, true]);

    // [congestion_window_limits_data_in_flight], [zero_window_probe_not_capped_by_cwnd] and going through it again.
    let mut c = Both::new(USUAL, true, 1000);
    assert_eq!(c.place(0, 65535), (0, 10_000));
    assert_eq!(c.place(9_500, 65535), (9_500, 500));
    assert_eq!(c.place(9_500, 9_600), (9_500, 100));
    c.settled(0, 10_000);
    assert_eq!(c.place(10_001, 65535), (10_001, 0));
    c.timed_out(5_500);
    assert_eq!(c.place(5_500, 65535), (0, 1000));
    c.sent_again(1000);
    assert_eq!(c.place(5_500, 65535), (1000, 0));
    c.progress(1000, 4_500);
    assert_eq!(c.place(4_500, 65535), (0, 2000));
    assert_eq!(c.place(4_500, 300), (0, 300));
    c.sent_again(2000);
    c.progress(2000, 2_500);
    assert_eq!(c.place(2_500, 65535), (0, 2_500));
    c.sent_again(2_500);
    assert_eq!(c.place(2_500, 65535), (2_500, 500));
    // What is in flight behind a gap may be more than cwnd ever let out at once, so it doesn't count then.
    let mut c = Both::new(USUAL, true, 1000);
    c.timed_out(400_000);
    assert_eq!((c.cwnd(), c.ssthresh()), (1000, 5000));
    // Without congestion control, only the peer's window counts, and lost segments go out again all the same.
    let mut c = Both::new(USUAL, false, 1000);
    assert_eq!(c.place(20_000, 65535), (20_000, 45_535));
    assert_eq!([(); 3].map(|_| c.duplicate(20_000)), [false, false, true]);
    c.timed_out(20_000);
    assert_eq!(c.place(20_000, 65535), (0, 20_000));
}

/// CUBIC beside RFC 9438 in floating point. The window is W_cubic(t) after each reduction, or Reno's estimate where that
/// is more, and every ACK is of one segment.
fn cubic() {
    const MSS: f64 = 1460.0;
    let mut worst = 0.0f64;
    for (round_trip, most) in [(1.0f64, 200.0f64), (10.0, 100.0), (10.0, 1000.0), (50.0, 500.0), (100.0, 100.0), (100.0, 5000.0), (300.0, 30_000.0)] {
        let mut c = Both::cubic(MSS as u64);
        let mut now = 1e6;
        c.settled(now as u64, c.cwnd());
        let trip = (round_trip * 1000.0) as u64;
        // Slow start until the first loss.
        while (c.cwnd() as f64) < most * MSS {
            c.call(20, now as u64, [MSS as u64, 0, trip, 0]);
        }
        let mut before = 0.0;
        for epoch in 0..6 {
            let top = c.cwnd() as f64 / MSS;
            // Fast convergence: "if cwnd < W_max: W_max = cwnd * (1 + beta) / 2".
            let peak = if top < before { top * 0.85 } else { top };
            before = peak;
            (0..3).for_each(|_| { c.duplicate((top * MSS) as u64); });
            // A full acknowledgment ends fast recovery, with cwnd at ssthresh.
            c.call(20, now as u64, [(top * MSS) as u64, (top * MSS) as u64, trip, 0]);
            let start = c.cwnd() as f64 / MSS;
            assert!((start - top * 0.7).abs() < 0.01, "{start} after {top}");
            let k = ((peak - start) / 0.4).cbrt();
            let (mut window, mut estimate, began) = (start, start, now);
            let time = [0.5, 1.6, 0.8, 1.2, 1.4, 1.0][epoch] * k * 1e6;
            while now - began < time {
                now += round_trip * 1000.0 / window;
                let t = (now - began) / 1e6;
                let curve = |t: f64| 0.4 * (t - k).powi(3) + peak;
                // Both in segments: "alpha = 3 * (1 - beta) / (1 + beta)", and 1 once W_est >= cwnd_prior.
                estimate += if estimate < top { 9.0 / 17.0 } else { 1.0 } / window;
                window = if curve(t) < estimate {
                    estimate
                } else {
                    let target = curve(t + round_trip / 1000.0).clamp(window, window * 1.5);
                    window + (target - window) / window
                };
                c.call(20, now as u64, [MSS as u64, 0, trip, 0]);
                worst = worst.max((c.cwnd() as f64 / MSS - window).abs() / window);
            }
        }
    }
    println!("CUBIC: at most {:.3}% from the RFC's formula in floating point", worst * 100.0);
    assert!(worst < 0.02);
}

/// A sender with these timers and this congestion control sends `total` bytes to a receiver over a network that loses
/// some of the segments and ACKs, and holds one in fifty up. Returns when all was acknowledged.
fn transfer(random: &mut Random, is_on: bool, has_stamps: bool, loss: usize, total: u64, mss: u64, window: u64) -> u64 {
    let base = random.next() as u32;
    let number = |at: u64| base.wrapping_add(at as u32);
    let mut settings = USUAL;
    settings[0] = 200 * MS;
    let mut s = Both::new(settings, is_on, mss);
    // When it arrives, a number to tell them apart, whether it is an ACK, from where, how long, and its timestamp.
    let mut network = BinaryHeap::new();
    let (mut una, mut nxt, mut now, mut count) = (0u64, 0u64, 0u64, 0u64);
    let mut received = BTreeMap::<u64, u64>::new();
    let (mut expected, mut echo) = (0, 0);
    let mut put = |random: &mut Random, now: u64, is_ack: bool, at: u64, len: u64, stamp: u64| {
        count += 1;
        let delay = 10 * MS + if random.below(50) == 0 { 5 * MS } else { 0 };
        (random.below(1000) >= loss).then_some(Reverse((now + delay, count, is_ack, at, len, stamp)))
    };
    while una < total {
        // First what is due, then what there is room for, and then the wait.
        match s.due(now) {
            NOT_YET => {}
            RESEND => {
                s.timed_out(nxt - una);
                s.resent(now, false);
            }
            other => panic!("{other}"),
        }
        loop {
            let (at, room) = s.place(nxt - una, window);
            let len = room.min(mss).min(total - una - at);
            if len == 0 {
                break;
            }
            assert!(at + len <= window && at <= nxt - una);
            if at < nxt - una {
                assert!(una + at + len <= nxt);
                s.sent_again(len);
            } else {
                nxt += len;
                s.sent(now, number(nxt));
            }
            network.extend(put(random, now, false, una + at, len, now));
        }
        s.settled(now, nxt - una);
        let wait = s.needed(false, nxt > una, nxt < total, false);
        s.wait_for(now, wait);
        // P9.
        assert!(nxt == una || (s.deadline() > now && s.deadline() <= now + 60_000 * MS));
        let next = network.peek().map_or(NEVER, |Reverse(it)| it.0);
        now = next.min(s.deadline());
        assert!(now < NEVER);
        if next > now {
            continue;
        }
        let Reverse((_, _, is_ack, at, len, stamp)) = network.pop().unwrap();
        if !is_ack {
            // RFC 7323, 4.3
            if at <= expected {
                echo = stamp;
            }
            let end = received.entry(at).or_insert(0);
            *end = (*end).max(at + len);
            while let Some((_, &end)) = received.range(..=expected).next_back().filter(|it| *it.1 > expected) {
                expected = end;
            }
            // Ranges may overlap, so an earlier one can reach farther.
            while let Some(end) = received.range(..=expected).map(|it| *it.1).max().filter(|end| *end > expected) {
                expected = end;
            }
            received.retain(|_, end| *end > expected);
            network.extend(put(random, now, true, expected, 0, echo));
            continue;
        }
        let again = if at > una {
            let acked = at - una;
            una = at;
            s.acknowledged(now, number(at), has_stamps.then(|| now - stamp));
            s.progress(acked, nxt - una)
        } else {
            at == una && nxt > una && s.duplicate(nxt - una)
        };
        if again {
            s.resent_early(now);
            network.extend(put(random, now, false, una, mss.min(nxt - una), now));
        }
    }
    assert_eq!(expected, total);
    now
}

fn transfers() {
    let mut random = Random(0x1234_5678_9abc);
    let total = 3_000_000;
    for (is_on, has_stamps) in [(true, false), (true, true), (false, false), (false, true)] {
        for loss in [0, 10, 100, 300] {
            let runs = 20;
            let took = (0..runs).map(|_| transfer(&mut random, is_on, has_stamps, loss, total, 1460, 65535)).sum::<u64>();
            println!(
                "a sender with {}{} and {:4.1}% loss: {:7.2} s for 3 MB with a round trip of 20 ms",
                if is_on { "NewReno" } else { "no cwnd" }, if has_stamps { " and timestamps" } else { "" },
                loss as f64 / 10.0, took as f64 / runs as f64 / 1e6,
            );
        }
    }
    for _ in 0..3000 {
        let (total, mss) = (1 + random.below(60_000) as u64, 48 + random.below(3000) as u64);
        let (window, loss) = (1 + random.below(65535) as u64, random.below(500));
        let (is_on, has_stamps) = (random.below(2) == 0, random.below(2) == 0);
        transfer(&mut random, is_on, has_stamps, loss, total, mss, window);
    }
}

pub fn test() {
    let scenarios = [round_trips, retransmission, probes, timeouts, delayed_acks, congestion, cubic, transfers];
    scenarios.iter().for_each(|scenario| scenario());
    println!("timers and congestion control: {} groups of scenarios", scenarios.len());
}

pub fn bench() {
    let run = unsafe { transmute::<*mut c_void, Run>(rattle_function("rattle_timer_run")) };
    for (name, is_sender) in [("a segment sent and ACKed", 1), ("a segment received", 0)] {
        let mut both = Both::new(USUAL, true, 1460);
        let took = time(20, || { black_box(unsafe { run(&mut both.data, is_sender, 10_000) }); });
        println!("{:24} {:8.1}   without entering Rattle for each", format!("timers, {name}"), took / 10_000.0);
    }
}
