// SPDX-License-Identifier: MIT

//! Whole TCP connections: scenarios of smoltcp's `src/socket/tcp.rs`, which is under the 0BSD license, and then ours
//! against ours and against smoltcp over a network that loses, doubles, reorders and corrupts packets.
//! A name in brackets is that of smoltcp's test without `test_`.
//!
//! All headers here are read and written by smoltcp, so this also checks that both mean the same by them.
//!
//! We differ on purpose, besides what `state.rs` and `timer.rs` say:
//! * A zero-window probe has the first byte that isn't acknowledged. So do smoltcp's.
//! * After a zero window opens, or after a timeout, text that may be lost is sent again from SND.UNA on without moving
//!   SND.NXT back.
//! * The offered window grows only by half of the ring or a whole segment, also on a segment that is sent
//!   anyway. An update goes out by itself only if the peer has at most half of the ring left.

pub mod attacks;
pub mod backoff;
mod cookies;
mod sack;

use crate::transport::{Pair, addresses};
use crate::{Random, rattle_function};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::*;
use std::collections::{BinaryHeap, VecDeque};
use std::ffi::c_void;
use std::mem::transmute;

type Settings = [u64; 13];
type Host = [u64; 128];

#[derive(Clone, Copy)]
struct Calls {
    connect: unsafe extern "C" fn(*mut Host, *const Settings, u64, usize, u32, u32),
    #[allow(clippy::type_complexity)]
    accept: unsafe extern "C" fn(
        *mut Host, *const Settings, u64, usize, u32, u32, bool, *const Pair, *const u8, usize, *mut u8, usize,
    ) -> usize,
    #[allow(clippy::type_complexity)]
    arrives: unsafe extern "C" fn(
        *mut Host, u64, usize, *mut u8, usize, bool, *const Pair, *const u8, usize, *mut [u32; 7],
    ) -> bool,
    #[allow(clippy::type_complexity)]
    next: unsafe extern "C" fn(
        *mut Host, u64, usize, *const u8, usize, bool, *const Pair, u32, *mut u8, usize,
    ) -> usize,
    write: unsafe extern "C" fn(*mut Host, *mut u8, usize, *const u8, usize) -> usize,
    read: unsafe extern "C" fn(*mut Host, *const u8, usize, *mut u8, usize) -> usize,
    call: unsafe extern "C" fn(*mut Host, u32),
    look: unsafe extern "C" fn(*const Host, *mut [u64; 12]),
    congestion: unsafe extern "C" fn(*const Host, *mut [u64; 6]),
    timing: unsafe extern "C" fn(*const Host, *mut [u64; 6]),
}

impl Calls {
    fn load() -> Calls {
        unsafe {
            let size: unsafe extern "C" fn() -> usize =
                transmute::<*mut c_void, unsafe extern "C" fn() -> usize>(rattle_function("rattle_end_size"));
            assert!(size() <= size_of::<Host>(), "a host has {} bytes", size());
            Calls {
                connect: transmute(rattle_function("rattle_end_connect")),
                accept: transmute(rattle_function("rattle_end_accept")),
                arrives: transmute(rattle_function("rattle_end_arrives")),
                next: transmute(rattle_function("rattle_end_next")),
                write: transmute(rattle_function("rattle_end_write")),
                read: transmute(rattle_function("rattle_end_read")),
                call: transmute(rattle_function("rattle_end_call")),
                look: transmute(rattle_function("rattle_end_look")),
                congestion: transmute(rattle_function("rattle_end_congestion")),
                timing: transmute(rattle_function("rattle_end_timing")),
            }
        }
    }
}

const NEVER: u64 = u64::MAX;
const MS: u64 = 1000;
/// Minimum RTO, delay of ACKs, TIME-WAIT, user timeout, keep-alive, MSS, usual MSS, timestamps, congestion, Nagle,
/// selective acknowledgments, CUBIC, and what a probe of the tail allows for a late ACK.
const PLAIN: Settings = [1000 * MS, 10 * MS, 10_000 * MS, NEVER, NEVER, 1460, 536, 0, 0, 1, 0, 0, 50 * MS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, Closed,
}
use State::*;
const STATES: [State; 10] =
    [SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, Closed];

/// One of our connections with its rings, or a listener.
struct End {
    calls: Calls,
    host: Host,
    is_open: bool,
    settings: Settings,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    is_v6: bool,
    /// Its own address first.
    pair: Pair,
    ports: (u16, u16),
    iss: u32,
    /// What it sends when it refuses.
    refusals: VecDeque<Vec<u8>>,
    /// The notices since the last look: connected, peer_closed, reset, closed.
    notices: [u32; 4],
}

impl End {
    fn listen(calls: Calls, settings: Settings, incoming: usize, outgoing: usize, is_v6: bool, pair: Pair, iss: u32) -> End {
        End {
            calls, host: [0; 128], is_open: false, settings, incoming: vec![0; incoming], outgoing: vec![0; outgoing],
            is_v6, pair, ports: (80, 49500), iss, refusals: VecDeque::new(), notices: [0; 4],
        }
    }
    fn connect(calls: Calls, settings: Settings, incoming: usize, outgoing: usize, is_v6: bool, pair: Pair, iss: u32, now: u64) -> End {
        let mut end = End::listen(calls, settings, incoming, outgoing, is_v6, pair, iss);
        end.ports = (49500, 80);
        unsafe { (calls.connect)(&mut end.host, &end.settings, now, incoming, iss, 77) };
        end.is_open = true;
        end
    }
    fn arrives(&mut self, now: u64, segment: &[u8]) -> bool {
        let from = [self.pair[1], self.pair[0]];
        if !self.is_open {
            let mut packet = vec![0; 100];
            let len = unsafe {
                (self.calls.accept)(
                    &mut self.host, &self.settings, now, self.incoming.len(), self.iss, 99, self.is_v6, &from,
                    segment.as_ptr(), segment.len(), packet.as_mut_ptr(), 100,
                )
            };
            if len == usize::MAX {
                self.is_open = true;
            } else if len != 0 {
                packet.truncate(len);
                self.refusals.push_back(packet);
            }
            return true;
        }
        let mut n = [0; 7];
        let read = unsafe {
            (self.calls.arrives)(
                &mut self.host, now, self.outgoing.len(), self.incoming.as_mut_ptr(), self.incoming.len(), self.is_v6,
                &from, segment.as_ptr(), segment.len(), &mut n,
            )
        };
        (0..4).for_each(|i| self.notices[i] += n[2 + i]);
        read
    }
    fn next(&mut self, now: u64) -> Option<Vec<u8>> {
        if let Some(packet) = self.refusals.pop_front() {
            return Some(packet);
        }
        if !self.is_open {
            return None;
        }
        let mut packet = vec![0; 60 + self.settings[5] as usize];
        let ports = self.ports.0 as u32 * 65536 + self.ports.1 as u32;
        let len = unsafe {
            (self.calls.next)(
                &mut self.host, now, self.incoming.len(), self.outgoing.as_ptr(), self.outgoing.len(), self.is_v6,
                &self.pair, ports, packet.as_mut_ptr(), packet.len(),
            )
        };
        packet.truncate(len);
        (len != 0).then_some(packet)
    }
    fn write(&mut self, text: &[u8]) -> usize {
        unsafe {
            (self.calls.write)(&mut self.host, self.outgoing.as_mut_ptr(), self.outgoing.len(), text.as_ptr(), text.len())
        }
    }
    fn read(&mut self, most: usize) -> Vec<u8> {
        let mut out = vec![0; most];
        let count = unsafe {
            (self.calls.read)(&mut self.host, self.incoming.as_ptr(), self.incoming.len(), out.as_mut_ptr(), most)
        };
        out.truncate(count);
        out
    }
    fn close(&mut self) {
        unsafe { (self.calls.call)(&mut self.host, 0) }
    }
    fn abort(&mut self) {
        unsafe { (self.calls.call)(&mut self.host, 1) }
    }
    fn look(&self) -> [u64; 12] {
        let mut out = [0; 12];
        unsafe { (self.calls.look)(&self.host, &mut out) };
        out
    }
    /// cwnd, ssthresh, the phase (2 is fast recovery, and 3 follows a timeout), HighRxt, what is lost, and the ranges.
    fn congestion(&self) -> [u64; 6] {
        let mut out = [0; 6];
        unsafe { (self.calls.congestion)(&self.host, &mut out) };
        out
    }
    fn timing(&self) -> [u64; 6] {
        let mut out = [0; 6];
        unsafe { (self.calls.timing)(&self.host, &mut out) };
        out
    }
    fn state(&self) -> State {
        STATES[self.look()[1] as usize]
    }
    fn deadline(&self) -> u64 {
        if self.is_open { self.look()[0] } else { NEVER }
    }
}

/// A segment as smoltcp reads and writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seg {
    /// Some of S, F, R, P and A.
    flags: String,
    seq: u32,
    ack: u32,
    window: u16,
    mss: Option<u16>,
    scale: Option<u8>,
    times: Option<(u32, u32)>,
    permitted: bool,
    sack: Vec<(u32, u32)>,
    text: Vec<u8>,
}

fn seg(flags: &str, seq: u32, ack: u32, window: u16, text: &[u8]) -> Seg {
    Seg { flags: flags.into(), seq, ack, window, mss: None, scale: None, times: None, permitted: false, sack: vec![], text: text.to_vec() }
}

fn write_seg(s: &Seg, is_v6: bool, pair: &Pair, ports: (u16, u16)) -> Vec<u8> {
    let mut options = vec![];
    if let Some(mss) = s.mss {
        options.extend([2, 4, (mss >> 8) as u8, mss as u8]);
    }
    if let Some(scale) = s.scale {
        options.extend([1, 3, 3, scale]);
    }
    if let Some((value, echo)) = s.times {
        options.extend([1, 1, 8, 10]);
        options.extend(value.to_be_bytes());
        options.extend(echo.to_be_bytes());
    }
    if s.permitted {
        options.extend([1, 1, 4, 2]);
    }
    if !s.sack.is_empty() {
        options.extend([1, 1, 5, 2 + 8 * s.sack.len() as u8]);
        s.sack.iter().for_each(|&(from, to)| options.extend([from, to].map(u32::to_be_bytes).concat()));
    }
    let at = 20 + options.len();
    let mut bytes = vec![0; at + s.text.len()];
    let mut p = TcpPacket::new_unchecked(&mut bytes);
    p.set_src_port(ports.0);
    p.set_dst_port(ports.1);
    p.set_seq_number(TcpSeqNumber(s.seq as i32));
    p.set_ack_number(TcpSeqNumber(s.ack as i32));
    p.set_header_len(at as u8);
    p.set_window_len(s.window);
    p.set_syn(s.flags.contains('S'));
    p.set_fin(s.flags.contains('F'));
    p.set_rst(s.flags.contains('R'));
    p.set_psh(s.flags.contains('P'));
    p.set_ack(s.flags.contains('A'));
    p.options_mut().copy_from_slice(&options);
    p.payload_mut().copy_from_slice(&s.text);
    let [source, destination] = addresses(is_v6, pair);
    p.fill_checksum(&source, &destination);
    bytes
}

fn read_seg(bytes: &[u8], is_v6: bool, pair: &Pair) -> Seg {
    let [source, destination] = addresses(is_v6, pair);
    let p = TcpPacket::new_checked(bytes).unwrap();
    assert!(p.verify_checksum(&source, &destination));
    let flags = [(p.syn(), 'S'), (p.fin(), 'F'), (p.rst(), 'R'), (p.psh(), 'P'), (p.ack(), 'A')];
    let mut s = seg("", p.seq_number().0 as u32, p.ack_number().0 as u32, p.window_len(), p.payload());
    s.flags = flags.iter().filter(|f| f.0).map(|f| f.1).collect();
    let mut options = p.options();
    while !options.is_empty() {
        let (next, option) = TcpOption::parse(options).unwrap();
        match option {
            TcpOption::MaxSegmentSize(n) => s.mss = Some(n),
            TcpOption::WindowScale(n) => s.scale = Some(n),
            TcpOption::TimeStamp { tsval, tsecr } => s.times = Some((tsval, tsecr)),
            TcpOption::SackPermitted => s.permitted = true,
            // smoltcp's parser takes only three.
            TcpOption::SackRange(_) => {
                let end = options.len() - next.len();
                s.sack = options[2..end].chunks(8).map(|b| {
                    let edge = |at| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
                    (edge(0), edge(4))
                }).collect();
            }
            _ => {}
        }
        options = next;
    }
    s
}

const PAIR: Pair = [
    [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
];
/// Our initial sequence number and the peer's, as in smoltcp's tests.
const LOCAL: u32 = 10000;
const REMOTE: u32 = -10001i32 as u32;

/// One end with a peer that the test plays.
struct Play {
    end: End,
    now: u64,
}

impl Play {
    fn new(settings: Settings, incoming: usize, outgoing: usize, is_client: bool) -> Play {
        let calls = Calls::load();
        let end = if is_client {
            End::connect(calls, settings, incoming, outgoing, false, PAIR, LOCAL, 0)
        } else {
            End::listen(calls, settings, incoming, outgoing, false, PAIR, LOCAL)
        };
        Play { end, now: 0 }
    }
    /// Established by a SYN from the peer with a window of 256, rings of 64 bytes and an MSS of 256.
    fn open_with(settings: Settings, incoming: usize, outgoing: usize, syn: Seg) -> Play {
        let mut play = Play::new(settings, incoming, outgoing, false);
        let window = syn.window;
        let times = syn.times;
        play.put(syn);
        let reply = play.get();
        assert_eq!((reply.flags.as_str(), reply.seq, reply.ack), ("SA", LOCAL, REMOTE.wrapping_add(1)));
        play.quiet();
        let mut ack = seg("A", REMOTE.wrapping_add(1), LOCAL + 1, window, b"");
        ack.times = times;
        play.put(ack);
        assert_eq!(play.end.state(), Established);
        assert_eq!(play.end.notices, [1, 0, 0, 0]);
        play.quiet();
        play
    }
    fn open() -> Play {
        Play::open_with(PLAIN, 64, 64, syn())
    }
    /// The peer sends this.
    fn put(&mut self, s: Seg) {
        let bytes = write_seg(&s, false, &[PAIR[1], PAIR[0]], (self.end.ports.1, self.end.ports.0));
        assert!(self.end.arrives(self.now, &bytes));
    }
    fn maybe(&mut self) -> Option<Seg> {
        self.end.next(self.now).map(|bytes| read_seg(&bytes, false, &PAIR))
    }
    #[track_caller]
    fn get(&mut self) -> Seg {
        self.maybe().expect("a segment")
    }
    #[track_caller]
    fn quiet(&mut self) {
        assert_eq!(self.maybe(), None);
        assert!(self.end.deadline() > self.now, "a deadline that is over");
    }
    #[track_caller]
    fn expect(&mut self, flags: &str, seq: u32, ack: u32, text: &[u8]) -> Seg {
        let s = self.get();
        assert_eq!((s.flags.as_str(), s.seq, s.ack, s.text.as_slice()), (flags, seq, ack, text));
        s
    }
    fn wait(&mut self, ms: u64) {
        self.now += ms * MS;
    }
    /// Waits for the deadline.
    #[track_caller]
    fn alarm(&mut self) -> u64 {
        let at = self.end.deadline();
        assert!(at != NEVER, "no deadline");
        let took = at.saturating_sub(self.now);
        self.now += took;
        took / MS
    }
}

fn syn() -> Seg {
    Seg { mss: Some(256), ..seg("S", REMOTE, 0, 256, b"") }
}

const L: u32 = LOCAL + 1;
const R: u32 = REMOTE.wrapping_add(1);

fn test_opening() {
    // [closed_reject, listen_syn_reject_ack, listen_rst]
    let mut p = Play::new(PLAIN, 64, 64, false);
    p.put(seg("A", REMOTE, LOCAL, 256, b""));
    let s = p.get();
    assert_eq!((s.flags.as_str(), s.seq, s.ack), ("R", LOCAL, 0));
    p.put(seg("R", REMOTE, 0, 256, b""));
    p.quiet();
    // [listen_syn, syn_received_ack, syn_received_no_window_scaling]
    let p = Play::open();
    assert_eq!(p.end.look()[11], 0);
    // [syn_received_window_scaling]
    for (size, scale) in [(64, 0), (65535, 0), (65536, 1), (131071, 1), (131072, 2), (1 << 30, 14)] {
        let mut p = Play::new(PLAIN, size, 64, false);
        p.put(Seg { scale: Some(3), ..syn() });
        let s = p.get();
        assert_eq!((s.scale, s.window as usize, s.mss), (Some(scale), size.min(65535), Some(1460)));
        // [syn_sent_win_scale_buffers]
        let mut p = Play::new(PLAIN, size, 64, true);
        let s = p.expect("S", LOCAL, 0, b"");
        assert_eq!((s.scale, s.window as usize, s.mss), (Some(scale), size.min(65535), Some(1460)));
    }
    // [syn_sent_syn_ack, connect]
    let mut p = Play::new(PLAIN, 64, 64, true);
    p.expect("S", LOCAL, 0, b"");
    p.quiet();
    p.end.write(b"early");
    p.quiet();
    p.put(Seg { mss: Some(1000), scale: Some(0), ..seg("SA", REMOTE, L, 256, b"") });
    assert_eq!((p.end.state(), p.end.notices), (Established, [1, 0, 0, 0]));
    p.expect("PA", L, R, b"early");
    p.quiet();
    // [syn_sent_rst, syn_sent_bad_ack]
    let mut p = Play::new(PLAIN, 64, 64, true);
    p.get();
    p.put(seg("A", REMOTE, LOCAL, 256, b""));
    let s = p.get();
    assert_eq!((s.flags.as_str(), s.seq), ("R", LOCAL));
    assert_eq!(p.end.state(), SynSent);
    p.put(seg("RA", REMOTE, L, 0, b""));
    assert_eq!((p.end.state(), p.end.notices), (Closed, [0, 0, 1, 1]));
    p.quiet();
    assert_eq!(p.end.deadline(), NEVER);
    // [syn_sent_syn_received_ack]: both open at once.
    let mut p = Play::new(PLAIN, 64, 64, true);
    p.get();
    p.put(syn());
    assert_eq!(p.end.state(), SynReceived);
    let s = p.get();
    assert_eq!((s.flags.as_str(), s.seq, s.ack), ("SA", LOCAL, R));
    p.put(seg("A", R, L, 256, b"hello"));
    assert_eq!(p.end.state(), Established);
    assert_eq!(p.end.read(9), b"hello");
    // The SYN is sent again, and a doubled SYN, which is below the window by then, gets an ACK.
    let mut p = Play::new(PLAIN, 64, 64, true);
    p.get();
    p.quiet();
    assert_eq!(p.alarm(), 1000);
    p.expect("S", LOCAL, 0, b"");
    p.quiet();
    assert_eq!(p.alarm(), 2000);
    p.expect("S", LOCAL, 0, b"");
    let mut p = Play::new(PLAIN, 64, 64, false);
    p.put(syn());
    p.get();
    assert_eq!(p.alarm(), 1000);
    p.expect("SA", LOCAL, R, b"");
    p.quiet();
    p.put(syn());
    p.expect("A", L, R, b"");
    p.quiet();
    // [connect_timeout, listen_timeout]: with a user timeout, a handshake has that or 3 minutes (RFC 9293, MUST-23),
    // whichever is longer. Without one ours goes on, and the SYN is sent again every minute in the end. A stranger's has the
    // 3 minutes also then, or else one packet of his would draw answers for ever.
    for connects in [true, false] {
        let without = if connects { (NEVER, 65, 3_600_000) } else { (NEVER, 8, 180_000) };
        for (user_timeout, sent, end) in [(5_000, 8, 180_000), without, (200_000, 9, 200_000)] {
            let timeout = if user_timeout == NEVER { NEVER } else { user_timeout * MS };
            let mut p = Play::new([1000 * MS, 10 * MS, 10_000 * MS, timeout, NEVER, 1460, 536, 0, 0, 1, 0, 0, NEVER], 64, 64, connects);
            if !connects {
                p.put(syn());
            }
            let mut syns = 0;
            let mut ended = 0;
            while p.end.state() != Closed {
                while let Some(s) = p.maybe() {
                    syns += s.flags.contains('S') as usize;
                }
                ended = p.now;
                if p.end.state() != Closed {
                    if p.end.deadline() > 3_600_000 * MS {
                        ended = 3_600_000 * MS;
                        break;
                    }
                    p.alarm();
                }
            }
            assert_eq!((syns, ended), (sent, end * MS), "{connects} {user_timeout}");
            assert_eq!(p.end.state() == Closed, user_timeout != NEVER || !connects);
        }
    }
}

fn test_text() {
    // [established_recv, delayed_ack]
    let mut p = Play::open();
    p.put(seg("PA", R, L, 256, b"abcdef"));
    p.quiet();
    assert_eq!(p.alarm(), 10);
    let s = p.expect("A", L, R.wrapping_add(6), b"");
    assert_eq!(s.window, 58);
    p.quiet();
    assert_eq!(p.end.read(99), b"abcdef");
    p.quiet();
    // [delayed_ack_reply]
    p.put(seg("PA", R.wrapping_add(6), L, 256, b"xyz"));
    assert_eq!(p.end.write(b"reply"), 5);
    let s = p.expect("PA", L, R.wrapping_add(9), b"reply");
    assert_eq!(s.window, 55);
    p.quiet();
    // [established_send, nagle]
    p.end.write(b"tail");
    p.quiet();
    p.put(seg("A", R.wrapping_add(9), L + 5, 256, b""));
    p.expect("PA", L + 5, R.wrapping_add(9), b"tail");
    p.quiet();
    // [data_retransmit, retransmit_exponential_backoff]
    p.wait(1);
    p.alarm();
    p.expect("PA", L + 5, R.wrapping_add(9), b"tail");
    p.quiet();
    assert_eq!(p.alarm(), 2000);
    p.expect("PA", L + 5, R.wrapping_add(9), b"tail");
    p.put(seg("A", R.wrapping_add(9), L + 9, 256, b""));
    p.quiet();
    assert_eq!(p.end.deadline(), NEVER);
    // [established_send_wrap]: the bytes go around the ring.
    let mut at = L + 9;
    for round in 0..20u32 {
        let text: Vec<u8> = (0..50).map(|i| (round * 50 + i) as u8).collect();
        assert_eq!(p.end.write(&text), 50);
        p.expect("PA", at, R.wrapping_add(9), &text);
        at += 50;
        p.put(seg("A", R.wrapping_add(9), at, 256, b""));
    }
    // [established_send_buf_gt_win, established_send_window_shrink, zero_window_probe...]
    let mut p = Play::open_with(PLAIN, 64, 64, Seg { window: 6, ..syn() });
    p.end.write(b"abcdefghij");
    p.expect("PA", L, R, b"abcdef");
    p.quiet();
    p.put(seg("A", R, L + 6, 0, b""));
    p.quiet();
    let delay = p.alarm();
    p.expect("PA", L + 6, R, b"g");
    p.quiet();
    let again = p.alarm();
    assert!(delay >= 1000 && again == 2 * delay, "{delay} {again}");
    p.expect("PA", L + 6, R, b"g");
    p.put(seg("A", R, L + 7, 100, b""));
    p.expect("PA", L + 7, R, b"hij");
    p.quiet();
    // [zero_window_reopens_inflight_data]
    let mut p = Play::open_with(PLAIN, 64, 64, Seg { window: 6, ..syn() });
    p.end.write(b"abcdef");
    p.expect("PA", L, R, b"abcdef");
    p.put(seg("A", R, L, 0, b""));
    p.quiet();
    p.alarm();
    p.expect("PA", L, R, b"a");
    p.put(seg("A", R, L + 1, 100, b""));
    p.quiet();
    p.alarm();
    p.expect("PA", L + 1, R, b"bcdef");
    // [zero_window_ack]
    let mut p = Play::open_with(PLAIN, 6, 64, syn());
    p.put(seg("PA", R, L, 256, b"abcdef"));
    p.alarm();
    assert_eq!(p.expect("A", L, R.wrapping_add(6), b"").window, 0);
    p.quiet();
    p.put(seg("PA", R.wrapping_add(6), L, 256, b"123456"));
    assert_eq!(p.expect("A", L, R.wrapping_add(6), b"").window, 0);
    p.quiet();
    // [announce_window_after_read, window_update_with_delay_ack]: not for one byte, but for three.
    assert_eq!(p.end.read(1), b"a");
    p.quiet();
    assert_eq!(p.end.read(2), b"bc");
    assert_eq!(p.expect("A", L, R.wrapping_add(6), b"").window, 3);
    p.quiet();
    // [maximum_segment_size, final_packet_in_stream_doesnt_wait_for_nagle]
    let mut p = Play::open_with(PLAIN, 64, 4096, Seg { window: 4000, ..syn() });
    p.end.write(&[7; 600]);
    p.expect("PA", L, R, &[7; 256]);
    p.expect("PA", L + 256, R, &[7; 256]);
    p.quiet();
    p.end.close();
    p.expect("FPA", L + 512, R, &[7; 88]);
    p.quiet();
    assert_eq!(p.end.state(), FinWait1);
}

fn test_gaps() {
    // [out_of_order, established_fin_after_missing]
    let mut p = Play::open();
    p.put(seg("PA", R.wrapping_add(3), L, 256, b"def"));
    p.expect("A", L, R, b"");
    p.quiet();
    assert_eq!(p.end.read(9), b"");
    p.put(seg("PA", R, L, 256, b"abc"));
    assert_eq!(p.end.read(9), b"abcdef");
    p.expect("A", L, R.wrapping_add(6), b"");
    p.quiet();
    // A FIN behind a gap waits, or comes again.
    p.put(seg("FPA", R.wrapping_add(9), L, 256, b"jkl"));
    p.expect("A", L, R.wrapping_add(6), b"");
    p.put(seg("PA", R.wrapping_add(6), L, 256, b"ghi"));
    p.expect("A", L, R.wrapping_add(12), b"");
    p.put(seg("FPA", R.wrapping_add(9), L, 256, b"jkl"));
    p.expect("A", L, R.wrapping_add(13), b"");
    assert_eq!((p.end.state(), p.end.read(9)), (CloseWait, b"ghijkl".to_vec()));
    // Text behind the FIN is never read.
    let mut p = Play::open();
    p.put(seg("PA", R.wrapping_add(3), L, 256, b"bad"));
    p.put(seg("FPA", R, L, 256, b"abc"));
    p.expect("A", L, R.wrapping_add(4), b"");
    assert_eq!((p.end.state(), p.end.read(9)), (CloseWait, b"abc".to_vec()));
    p.quiet();
    // [established_receive_partially_outside_window]
    let mut p = Play::open_with(PLAIN, 6, 64, syn());
    p.put(seg("PA", R, L, 256, b"abc"));
    p.put(seg("PA", R.wrapping_add(3), L, 256, b"defgh"));
    p.expect("A", L, R.wrapping_add(6), b"");
    assert_eq!(p.end.read(9), b"abcdef");
    // RFC 9293's test refuses one that begins before the window and ends behind it. smoltcp takes what fits.
    p.put(seg("PA", R.wrapping_add(3), L, 256, b"defghijklmn"));
    p.expect("A", L, R.wrapping_add(6), b"");
}

fn test_fast_retransmit() {
    let start = || {
        let mut p = Play::open_with([1000 * MS, 10 * MS, 10_000 * MS, NEVER, NEVER, 6, 536, 0, 0, 1, 0, 0, NEVER], 64, 64, syn());
        p.end.write(b"xxxxxxyyyyyywwwwwwzzzzzz");
        for (i, c) in [b'x', b'y', b'w', b'z'].into_iter().enumerate() {
            p.expect("PA", L + 6 * i as u32, R, &[c; 6]);
        }
        p.quiet();
        p
    };
    let same = || seg("A", R, L, 256, b"");
    // [fast_retransmit_after_triple_duplicate_ack]
    let mut p = start();
    p.put(same());
    p.quiet();
    p.put(same());
    p.quiet();
    p.put(same());
    p.expect("PA", L, R, b"xxxxxx");
    p.quiet();
    p.put(same());
    p.quiet();
    p.put(seg("A", R, L + 24, 256, b""));
    p.quiet();
    // A fast retransmit just before the old deadline gets a full RTO of its own.
    let mut p = start();
    p.wait(990);
    for _ in 0..3 {
        p.put(same());
    }
    p.expect("PA", L, R, b"xxxxxx");
    p.quiet();
    p.wait(10);
    p.quiet();
    assert_eq!(p.alarm(), 990);
    p.expect("PA", L, R, b"xxxxxx");
    // [fast_retransmit_duplicate_detection_with_data, ..._with_window_update]
    let mut p = start();
    p.put(same());
    p.put(same());
    p.put(seg("A", R, L, 256, b"abc"));
    p.put(seg("A", R.wrapping_add(3), L, 200, b""));
    p.quiet();
    // [fast_retransmit_zero_window_does_not_loop]
    let mut p = start();
    p.put(seg("A", R, L, 0, b""));
    for _ in 0..5 {
        p.put(seg("A", R, L, 0, b""));
        p.quiet();
    }
    // [data_retransmit_bursts]: all of the flight goes out again, and new text behind it.
    let mut p = start();
    p.alarm();
    for (i, c) in [b'x', b'y', b'w', b'z'].into_iter().enumerate() {
        p.expect("PA", L + 6 * i as u32, R, &[c; 6]);
    }
    p.quiet();
    // [data_retransmit_bursts_half_ack]
    p.put(seg("A", R, L + 12, 256, b""));
    p.quiet();
    p.alarm();
    p.expect("PA", L + 12, R, b"wwwwww");
}

fn test_closing() {
    // [remote_close, established_fin]
    let mut p = Play::open();
    p.put(seg("FA", R, L, 256, b""));
    p.expect("A", L, R.wrapping_add(1), b"");
    assert_eq!((p.end.state(), p.end.notices), (CloseWait, [1, 1, 0, 0]));
    p.end.write(b"bye");
    p.expect("PA", L, R.wrapping_add(1), b"bye");
    p.end.close();
    assert_eq!(p.end.write(b"late"), 0);
    p.expect("FA", L + 3, R.wrapping_add(1), b"");
    p.quiet();
    assert_eq!(p.end.state(), LastAck);
    // [retransmit_fin]
    p.alarm();
    p.expect("FPA", L, R.wrapping_add(1), b"bye");
    p.put(seg("A", R.wrapping_add(1), L + 3, 256, b""));
    p.quiet();
    p.alarm();
    p.expect("FA", L + 3, R.wrapping_add(1), b"");
    p.put(seg("A", R.wrapping_add(1), L + 4, 256, b""));
    assert_eq!((p.end.state(), p.end.notices), (Closed, [1, 1, 0, 1]));
    p.quiet();
    // [local_close, time_wait_retransmit, time_wait_timeout]
    let mut p = Play::open();
    p.end.close();
    p.expect("FA", L, R, b"");
    p.put(seg("A", R, L + 1, 256, b""));
    assert_eq!(p.end.state(), FinWait2);
    // [fin_wait_2_recv]
    p.put(seg("PA", R, L + 1, 256, b"abc"));
    p.alarm();
    p.expect("A", L + 1, R.wrapping_add(3), b"");
    assert_eq!(p.end.read(9), b"abc");
    p.put(seg("FA", R.wrapping_add(3), L + 1, 256, b""));
    assert_eq!(p.end.state(), TimeWait);
    p.expect("A", L + 1, R.wrapping_add(4), b"");
    p.quiet();
    p.wait(5000);
    p.put(seg("FA", R.wrapping_add(3), L + 1, 256, b""));
    p.expect("A", L + 1, R.wrapping_add(4), b"");
    p.quiet();
    assert_eq!(p.alarm(), 10_000);
    assert_eq!(p.maybe(), None);
    assert_eq!((p.end.state(), p.end.deadline()), (Closed, NEVER));
    // [simultaneous_close]
    let mut p = Play::open();
    p.end.close();
    p.expect("FA", L, R, b"");
    p.put(seg("FA", R, L, 256, b""));
    assert_eq!(p.end.state(), Closing);
    p.expect("A", L + 1, R.wrapping_add(1), b"");
    p.put(seg("A", R.wrapping_add(1), L + 1, 256, b""));
    assert_eq!(p.end.state(), TimeWait);
    // [established_abort]
    let mut p = Play::open();
    p.end.abort();
    let s = p.get();
    assert_eq!((s.flags.contains('R'), s.seq, p.end.state()), (true, L, Closed));
    assert_eq!(p.maybe(), None);
    // [established_rst]
    let mut p = Play::open();
    p.put(seg("R", R, 0, 0, b""));
    assert_eq!((p.end.state(), p.end.notices), (Closed, [1, 0, 1, 1]));
    assert_eq!(p.maybe(), None);
    // [established_rst_bad_seq]: a challenge, and then none for a second.
    let mut p = Play::open();
    p.put(seg("R", R.wrapping_add(1), 0, 0, b""));
    p.expect("A", L, R, b"");
    p.put(seg("R", R.wrapping_add(1), 0, 0, b""));
    p.quiet();
    p.wait(1000);
    p.put(seg("R", R.wrapping_add(1), 0, 0, b""));
    p.expect("A", L, R, b"");
    assert_eq!(p.end.state(), Established);
    // [established_timeout, fin_wait_1_timeout]: the peer owes us an ACK.
    let mut settings = PLAIN;
    settings[3] = 4000 * MS;
    let mut p = Play::open_with(settings, 64, 64, syn());
    p.end.write(b"abc");
    p.get();
    p.quiet();
    while p.end.state() != Closed {
        p.alarm();
        let s = p.get();
        assert_eq!(s.flags.contains('R'), p.end.state() == Closed);
    }
    assert_eq!(p.now, 4000 * MS);
    // [sends_keep_alive, responds_to_keep_alive]
    let mut settings = PLAIN;
    settings[4] = 2000 * MS;
    let mut p = Play::open_with(settings, 64, 64, syn());
    for _ in 0..3 {
        assert_eq!(p.alarm(), 2000);
        p.expect("A", LOCAL, R, b"");
        p.quiet();
        p.put(seg("A", R, L, 256, b""));
        p.quiet();
    }
    p.put(seg("A", REMOTE, L, 256, b""));
    p.expect("A", L, R, b"");
    p.quiet();
}

fn test_timestamps() {
    let mut settings = PLAIN;
    settings[7] = 1;
    // [tsval_established_connection]
    let timed = |s: Seg, value| Seg { times: Some((value, 0)), ..s };
    let mut p = Play::open_with(settings, 64, 1024, timed(syn(), 500));
    p.end.write(&[1; 300]);
    let s = p.get();
    // 12 bytes fewer for the option.
    assert_eq!((s.text.len(), s.times.unwrap().1), (244, 500));
    p.put(timed(seg("PA", R, L + 244, 256, b"abc"), 600));
    let s = p.get();
    assert_eq!((s.text.len(), s.times.unwrap().1), (56, 600));
    // PAWS: an old segment gets an ACK, and one without timestamps nothing.
    p.put(timed(seg("PA", R.wrapping_add(3), L + 300, 256, b"old"), 599));
    let s = p.expect("A", L + 300, R.wrapping_add(3), b"");
    assert_eq!(s.times.unwrap().1, 600);
    p.put(seg("PA", R.wrapping_add(3), L + 300, 256, b"old"));
    p.quiet();
    assert_eq!(p.end.read(9), b"abc");
    // A RST needs none.
    p.put(seg("R", R.wrapping_add(3), 0, 0, b""));
    assert_eq!(p.end.state(), Closed);
    // [tsval_disabled_in_remote_client]
    let p = Play::open_with(settings, 64, 1024, syn());
    assert_eq!(p.end.look()[11], 0);
    // [tsval_disabled_in_remote_server]
    let mut p = Play::new(settings, 64, 64, true);
    assert!(p.get().times.is_some());
    p.put(Seg { mss: Some(256), ..seg("SA", REMOTE, L, 256, b"") });
    assert_eq!(p.expect("A", L, R, b"").times, None);
}

// ---- Two ends and a network

/// Either end of a connection over IP packets.
enum Peer {
    Ours(Box<End>),
    Smoltcp { iface: Interface, sockets: SocketSet<'static>, handle: SocketHandle, port: Port, is_client: bool },
}

#[derive(Default)]
struct Port {
    from: VecDeque<Vec<u8>>,
    to: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = vec![0; len];
        let result = write(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Port {
    type RxToken<'b> = Rx;
    type TxToken<'b> = Tx<'b>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        self.from.pop_front().map(|packet| (Rx(packet), Tx(&mut self.to)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.to))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

fn at(now: u64) -> Instant {
    Instant::from_micros(now as i64)
}

fn in_ip(segment: &[u8], is_v6: bool, pair: &Pair) -> Vec<u8> {
    let [source, destination] = addresses(is_v6, pair);
    let repr = IpRepr::new(source, destination, IpProtocol::Tcp, segment.len(), 64);
    let mut packet = vec![0; repr.buffer_len()];
    repr.emit(&mut packet, &ChecksumCapabilities::default());
    packet[repr.header_len()..].copy_from_slice(segment);
    packet
}

/// The segment in an IP packet, if that isn't damaged.
fn out_of_ip(packet: &[u8], is_v6: bool, pair: &Pair) -> Option<Vec<u8>> {
    if is_v6 {
        let p = Ipv6Packet::new_checked(packet).ok()?;
        let good = p.src_addr().octets() == pair[1] && p.dst_addr().octets() == pair[0] && p.next_header() == IpProtocol::Tcp;
        (p.version() == 6 && good).then(|| p.payload().to_vec())
    } else {
        let p = Ipv4Packet::new_checked(packet).ok()?;
        (p.version() == 4 && p.verify_checksum() && p.next_header() == IpProtocol::Tcp).then(|| p.payload().to_vec())
    }
}

struct Plan {
    is_v6: bool,
    mtu: usize,
    rings: [usize; 4],
    settings: Settings,
    /// Whether an application sometimes doesn't read for many seconds.
    is_lazy: bool,
    /// Whether someone who knows the addresses and ports sends segments of their own, and old ones again.
    is_attacked: bool,
}

/// What an attacker who sees nothing can send: any numbers and flags, with addresses, ports and checksums that are right.
fn forged(packet: &[u8], is_v6: bool, random: &mut Random) -> Vec<u8> {
    let mut packet = packet.to_vec();
    let (at, pair) = if is_v6 {
        let ip = Ipv6Packet::new_unchecked(&packet[..]);
        (40, (IpAddress::Ipv6(ip.src_addr()), IpAddress::Ipv6(ip.dst_addr())))
    } else {
        let ip = Ipv4Packet::new_unchecked(&packet[..]);
        (20, (IpAddress::Ipv4(ip.src_addr()), IpAddress::Ipv4(ip.dst_addr())))
    };
    let segment = &mut packet[at..];
    segment[4..8].copy_from_slice(&(random.next() as u32).to_be_bytes());
    if random.below(2) == 0 {
        segment[8..12].copy_from_slice(&(random.next() as u32).to_be_bytes());
    }
    segment[13] = random.next() as u8 & 0x3f;
    segment[14..16].copy_from_slice(&(random.next() as u16).to_be_bytes());
    TcpPacket::new_unchecked(segment).fill_checksum(&pair.0, &pair.1);
    packet
}

impl Peer {
    fn new(is_ours: bool, is_client: bool, plan: &Plan, random: &mut Random) -> Peer {
        let pair = if is_client { PAIR } else { [PAIR[1], PAIR[0]] };
        let [incoming, outgoing] = if is_client { [plan.rings[0], plan.rings[1]] } else { [plan.rings[2], plan.rings[3]] };
        // Close to where sequence numbers start over, half of the time.
        let iss = if random.below(2) == 0 { random.next() as u32 } else { (random.below(20_000) as u32).wrapping_neg() };
        if is_ours {
            let mut settings = plan.settings;
            settings[5] = (plan.mtu - if plan.is_v6 { 60 } else { 40 }) as u64;
            // RFC 9293, MUST-15 and MUST-16: what the peer takes if it says nothing.
            settings[6] = if plan.is_v6 { 1220 } else { 536 };
            let calls = Calls::load();
            return Peer::Ours(Box::new(if is_client {
                End::connect(calls, settings, incoming, outgoing, plan.is_v6, pair, iss, 0)
            } else {
                End::listen(calls, settings, incoming, outgoing, plan.is_v6, pair, iss)
            }));
        }
        let [own, other] = addresses(plan.is_v6, &pair);
        let mut port = Port { mtu: plan.mtu, ..Port::default() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = random.next();
        let mut iface = Interface::new(config, &mut port, Instant::ZERO);
        iface.update_ip_addrs(|all| all.push(IpCidr::new(own, 8)).unwrap());
        // Any address of the network is reached without a router.
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; incoming]), tcp::SocketBuffer::new(vec![0; outgoing]),
        );
        socket.set_nagle_enabled(plan.settings[9] != 0);
        socket.set_ack_delay(Some(Duration::from_millis(10)));
        // With both of its features on, smoltcp would take CUBIC.
        socket.set_congestion_control(match (plan.settings[8], plan.settings[11]) {
            (0, _) => tcp::CongestionControl::None,
            (_, 0) => tcp::CongestionControl::Reno,
            _ => tcp::CongestionControl::Cubic,
        });
        if plan.settings[7] != 0 {
            socket.set_tsval_generator(Some(|| 12345));
        }
        if is_client {
            socket.connect(iface.context(), (other, 80), 49500).unwrap();
        } else {
            socket.listen(80).unwrap();
        }
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Peer::Smoltcp { iface, sockets, handle, port, is_client }
    }

    fn arrives(&mut self, now: u64, packet: Vec<u8>) {
        match self {
            Peer::Ours(end) => {
                if let Some(segment) = out_of_ip(&packet, end.is_v6, &end.pair) {
                    end.arrives(now, &segment);
                }
            }
            Peer::Smoltcp { port, .. } => port.from.push_back(packet),
        }
    }
    fn sends(&mut self, now: u64) -> Vec<Vec<u8>> {
        match self {
            Peer::Ours(end) => {
                let mut all = vec![];
                while let Some(segment) = end.next(now) {
                    all.push(in_ip(&segment, end.is_v6, &end.pair));
                    assert!(all.len() < 100_000, "it never stops sending");
                }
                assert!(end.deadline() > now, "a deadline that is over");
                all
            }
            Peer::Smoltcp { iface, sockets, port, .. } => {
                iface.poll(at(now), port, sockets);
                port.to.drain(..).collect()
            }
        }
    }
    fn deadline(&mut self, now: u64) -> u64 {
        match self {
            Peer::Ours(end) => end.deadline(),
            Peer::Smoltcp { iface, sockets, .. } => {
                iface.poll_at(at(now), sockets).map_or(NEVER, |t| (t.total_micros() as u64).max(now + 1))
            }
        }
    }
    fn write(&mut self, text: &[u8]) -> usize {
        match self {
            Peer::Ours(end) => if end.is_open { end.write(text) } else { 0 },
            Peer::Smoltcp { sockets, handle, .. } => {
                let socket = sockets.get_mut::<tcp::Socket>(*handle);
                if socket.can_send() { socket.send_slice(text).unwrap() } else { 0 }
            }
        }
    }
    fn read(&mut self, most: usize) -> Vec<u8> {
        match self {
            Peer::Ours(end) => if end.is_open { end.read(most) } else { vec![] },
            Peer::Smoltcp { sockets, handle, .. } => {
                let socket = sockets.get_mut::<tcp::Socket>(*handle);
                let mut out = vec![0; most];
                let count = if socket.can_recv() { socket.recv_slice(&mut out).unwrap() } else { 0 };
                out.truncate(count);
                out
            }
        }
    }
    fn close(&mut self) {
        match self {
            Peer::Ours(end) => end.close(),
            Peer::Smoltcp { sockets, handle, .. } => sockets.get_mut::<tcp::Socket>(*handle).close(),
        }
    }
    fn is_connected(&mut self) -> bool {
        match self {
            Peer::Ours(end) => end.is_open && end.state() != SynSent,
            Peer::Smoltcp { sockets, handle, .. } => {
                let state = sockets.get_mut::<tcp::Socket>(*handle).state();
                !matches!(state, tcp::State::SynSent | tcp::State::Listen | tcp::State::Closed)
            }
        }
    }
    /// Whether it needs nothing more from the peer.
    fn is_done(&mut self) -> bool {
        match self {
            Peer::Ours(end) => end.is_open && matches!(end.state(), Closed | TimeWait),
            Peer::Smoltcp { sockets, handle, is_client, .. } => {
                let state = sockets.get_mut::<tcp::Socket>(*handle).state();
                matches!(state, tcp::State::Closed | tcp::State::TimeWait) || !*is_client && state == tcp::State::Listen
            }
        }
    }
    /// Whether this is a smoltcp that has something to send and waits for nothing.
    ///
    /// Its fast retransmit takes a whole segment from its buffer, also if that is more than the peer's window or was
    /// never sent, and puts the FIN behind it. If the peer then acknowledges what was in its window, smoltcp has no
    /// timer for the rest. In CLOSING only the FIN may be left, which doesn't count towards send_queue().
    fn is_stalled(&mut self, now: u64) -> bool {
        self.deadline(now) == NEVER
            && match self {
                Peer::Ours(_) => false,
                Peer::Smoltcp { sockets, handle, .. } => {
                    let socket = sockets.get_mut::<tcp::Socket>(*handle);
                    socket.send_queue() != 0 || socket.state() == tcp::State::Closing
                }
            }
    }
    /// Whether this is ours, with a window for the peer and nothing in flight, and thus no timer but for keep-alive.
    fn is_innocent(&self, now: u64) -> bool {
        matches!(self, Peer::Ours(end) if {
            let [deadline, _, unacked, next, expected, _, waiting, .., edge, _] = end.look();
            deadline > now + 100 * MS && unacked == next && waiting == 0 && edge != expected
        })
    }
    fn describe(&mut self) -> String {
        match self {
            Peer::Ours(end) => format!("ours {:?} {:?}", end.state(), end.look()),
            Peer::Smoltcp { sockets, handle, .. } => format!("smoltcp {}", sockets.get_mut::<tcp::Socket>(*handle).state()),
        }
    }
}

/// In percent: lost, doubled, damaged; and how much the delay varies in microseconds.
#[derive(Clone, Copy, Debug)]
struct Weather {
    lost: usize,
    doubled: usize,
    damaged: usize,
    jitter: usize,
}

/// Both sides send `total` bytes and close. Gives how many packets there were, or `None` if smoltcp stalled.
fn talk(ours: [bool; 2], plan: &Plan, weather: Weather, total: [usize; 2], random: &mut Random) -> Option<usize> {
    let mut peers = [Peer::new(ours[0], true, plan, random), Peer::new(ours[1], false, plan, random)];
    let texts = total.map(|n| (0..n).map(|_| random.next() as u8).collect::<Vec<u8>>());
    let (mut written, mut closed) = ([0, 0], [false, false]);
    let mut got = [vec![], vec![]];
    // When it arrives, for the order the other way round, at which side, and the packet.
    let mut network: BinaryHeap<(std::cmp::Reverse<(u64, u64)>, usize, Vec<u8>)> = BinaryHeap::new();
    let (mut now, mut packets, mut steps) = (0u64, 0u64, 0);
    let mut asleep = [0u64; 2];
    let mut seen: Vec<(usize, Vec<u8>)> = vec![];
    let pause = if plan.is_lazy { 5 * MS } else { 200 };
    loop {
        steps += 1;
        if steps > 30_000_000 || now > 20_000_000 * MS {
            let is = [peers[0].describe(), peers[1].describe()];
            panic!("stuck at {now} with {weather:?}: {written:?} {:?} of {total:?}, {is:#?}", got.each_ref().map(Vec::len));
        }
        while network.peek().is_some_and(|(at, ..)| at.0.0 <= now) {
            let (_, side, packet) = network.pop().unwrap();
            peers[side].arrives(now, packet);
        }
        let mut acted = false;
        for side in 0..2 {
            if written[side] < total[side] {
                let most = (total[side] - written[side]).min(1 + random.below(10_000));
                written[side] += peers[side].write(&texts[side][written[side]..][..most]);
            }
            for packet in peers[side].sends(now) {
                packets += 1;
                let copies = if random.below(100) < weather.lost { 0 } else { 1 + (random.below(100) < weather.doubled) as usize };
                for _ in 0..copies {
                    let mut packet = packet.clone();
                    if random.below(100) < weather.damaged {
                        // One bit, which every checksum finds.
                        let at = random.below(packet.len());
                        packet[at] ^= 1 << random.below(8);
                    }
                    let arrival = now + 500 + random.below(weather.jitter + 1) as u64;
                    network.push((std::cmp::Reverse((arrival, packets)), 1 - side, packet));
                }
                if plan.is_attacked {
                    seen.push((1 - side, packet));
                }
            }
            // Sometimes the application is slow.
            // smoltcp loses what isn't read before TIME-WAIT ends.
            if plan.is_lazy && ours[side] && asleep[side] <= now && random.below(100) == 0 {
                asleep[side] = now + random.below(20_000) as u64 * MS;
            }
            if asleep[side] <= now && random.below(4) != 0 {
                let bytes = peers[side].read(1 + random.below(20_000));
                got[side].extend(bytes);
                assert!(texts[1 - side].starts_with(&got[side]), "wrong bytes");
            }
            // In SYN-SENT, `close` drops the connection.
            if written[side] == total[side] && !closed[side] && peers[side].is_connected() && (side == 0 || got[1].len() == total[0]) {
                peers[side].close();
                closed[side] = true;
                acted = true;
            }
        }
        if !seen.is_empty() && peers.iter_mut().all(|p| p.is_connected()) && random.below(3) == 0 {
            let (side, packet) = &seen[random.below(seen.len())];
            let packet = if random.below(4) == 0 { packet.clone() } else { forged(packet, plan.is_v6, random) };
            network.push((std::cmp::Reverse((now + 1, packets)), *side, packet));
        }
        if closed == [true, true] && peers.iter_mut().all(|p| p.is_done()) && got[0].len() == total[1] && got[1].len() == total[0] {
            return Some(packets as usize);
        }
        for side in 0..2 {
            if network.is_empty() && !acted && peers[side].is_stalled(now) && peers[1 - side].is_innocent(now) {
                return None;
            }
        }
        let reading = got[0].len() < total[1] || got[1].len() < total[0];
        let next = [
            peers[0].deadline(now), peers[1].deadline(now), network.peek().map_or(NEVER, |(at, ..)| at.0.0),
            if acted || reading || closed != [true, true] { now + pause } else { NEVER },
        ];
        now = next.into_iter().min().unwrap().max(now + 1);
        assert!(now != NEVER, "nothing would ever happen: {} {}", peers[0].describe(), peers[1].describe());
    }
}

fn test_network() {
    let mut random = Random(4711);
    let calm = Weather { lost: 0, doubled: 0, damaged: 0, jitter: 0 };
    let bad = [
        calm,
        Weather { lost: 5, ..calm },
        Weather { doubled: 20, ..calm },
        Weather { jitter: 3000, ..calm },
        Weather { damaged: 5, ..calm },
        Weather { lost: 10, doubled: 10, damaged: 5, jitter: 5000 },
        Weather { lost: 15, doubled: 20, damaged: 5, jitter: 20_000 },
    ];
    for (name, ours) in [("ours", [true, true]), ("ours and smoltcp", [true, false]), ("smoltcp and ours", [false, true])] {
        let (mut runs, mut packets, mut stalls) = (0, 0, 0);
        for weather in bad {
            for round in 0..24 {
                let is_ours = ours == [true, true];
                let sizes = if is_ours { [1, 64, 1000, 65536, 200_000, 1 << 24] } else { [64, 1000, 4096, 65535, 65536, 200_000] };
                let is_attacked = is_ours && round % 3 == 0;
                let plan = Plan {
                    is_v6: round % 2 == 1,
                    mtu: [1280, 1500, 9000, 65535][random.below(4)],
                    // A guess for a window of 16 MiB is too often right.
                    rings: [0; 4].map(|_| sizes[random.below(if is_attacked { 5 } else { 6 })]),
                    settings: [200 * MS, 10 * MS, 1000 * MS, [NEVER, 300_000 * MS][round / 3 % 2], [NEVER, 1000 * MS][round / 5 % 2], 0,
                        0, (round / 2 % 2) as u64, (round / 4 % 2) as u64, (round / 8 % 2) as u64,
                        (round / 3 % 2) as u64, (round / 6 % 2) as u64, [50 * MS, NEVER][round / 12 % 2]],
                    is_lazy: round % 5 == 4,
                    is_attacked,
                };
                let smallest = *plan.rings.iter().min().unwrap();
                let most = if smallest == 1 { 100 } else if smallest < 1000 { 3_000 } else { 100_000 };
                let total = [random.below(most), random.below(most)];
                runs += 1;
                match talk(ours, &plan, weather, total, &mut random) {
                    Some(count) => packets += count,
                    None => stalls += 1,
                }
            }
        }
        println!("connections, {name}: {runs} runs, {packets} packets, {stalls} stalls of smoltcp");
        assert!(stalls * 20 <= runs, "too many stalls to be smoltcp's bug alone");
    }
}

pub fn test() {
    test_opening();
    test_text();
    test_gaps();
    test_fast_retransmit();
    test_closing();
    test_timestamps();
    println!("connections: smoltcp's scenarios pass");
    test_acks_of_a_small_ring();
    test_acks_of_a_large_ring();
    test_both_windows_shut();
    test_reset_with_text_at_zero_window();
    test_junk_is_not_heard();
    test_old_timestamps();
    test_timestamp_of_what_comes_again();
    test_time_wait_restarts();
    test_close_before_established();
    test_silly_window_of_the_peer();
    test_timeout_closes();
    test_network();
    sack::test();
    attacks::test();
    backoff::test();
    cookies::test();
}

pub use sack::loss;

// ---- What RFC 9293 and others ask for where smoltcp has no test

/// How many segments there are to send at once, up to 1000.
fn count_next(p: &mut Play) -> usize {
    (0..1000).take_while(|_| p.end.next(p.now).is_some()).count()
}

/// `next` has to come to an end, since the caller calls it until it gives `None`.
fn test_acks_of_a_small_ring() {
    let mut p = Play::open_with(PLAIN, 1, 64, syn());
    p.put(seg("PA", R, L, 256, b"x"));
    let sent = count_next(&mut p);
    assert!(sent < 10, "{sent} ACKs for one byte in a ring of one byte");
}

/// The unit of the window, 2^11, is more than the MSS here.
fn test_acks_of_a_large_ring() {
    let mut p = Play::new(PLAIN, 1 << 26, 64, false);
    p.put(Seg { scale: Some(0), ..syn() });
    p.get();
    p.put(seg("A", R, L, 256, b""));
    assert_eq!(count_next(&mut p), 1);
    let text = vec![7; 32768];
    let mut at = R;
    for _ in 0..1025 {
        p.put(seg("PA", at, L, 256, &text));
        at = at.wrapping_add(32768);
        assert!(count_next(&mut p) < 10);
    }
    assert_eq!(p.end.read(1500).len(), 1500);
    let sent = count_next(&mut p);
    assert!(sent < 10, "{sent} equal ACKs after the application read 1500 bytes");
}

/// RFC 9293, 3.10.7.4: "If the RCV.WND is zero, no segments will be acceptable, but special allowance should be made to
/// accept valid ACKs". Our probe moves SND.NXT, so that all later ACKs of the prober are behind the window.
fn test_both_windows_shut() {
    let calls = Calls::load();
    let mut a = End::connect(calls, PLAIN, 64, 64, false, PAIR, LOCAL, 0);
    let mut b = End::listen(calls, PLAIN, 64, 256, false, [PAIR[1], PAIR[0]], REMOTE);
    let mut now = 0;
    let mut pass = |a: &mut End, b: &mut End, until: u64| {
        while now < until {
            loop {
                let mut quiet = true;
                while let Some(s) = a.next(now) {
                    b.arrives(now, &s);
                    quiet = false;
                }
                while let Some(s) = b.next(now) {
                    a.arrives(now, &s);
                    quiet = false;
                }
                if quiet {
                    break;
                }
            }
            now = a.deadline().min(b.deadline()).min(until);
        }
    };
    pass(&mut a, &mut b, 1000 * MS);
    assert_eq!((a.state(), b.state()), (Established, Established));
    // The application at A doesn't read until all that it writes is gone.
    assert_eq!(b.write(&[1; 200]), 200);
    pass(&mut a, &mut b, 10_000 * MS);
    let mut arrived = 0;
    let mut written = 0;
    for second in 11..600u64 {
        written += a.write(&vec![2; 300 - written]);
        arrived += b.read(1000).len();
        pass(&mut a, &mut b, second * 1000 * MS);
    }
    assert_eq!((written, arrived), (300, 300), "the peer reads and acknowledges all, and none of its ACKs count");
}

/// RFC 9293, 3.4: "A TCP receiver MUST process the RST and URG fields of all incoming segments, even when the receive
/// window is zero (MUST-66)", and a RST may have text (SHLD-2).
fn test_reset_with_text_at_zero_window() {
    let mut p = Play::open_with(PLAIN, 6, 64, syn());
    p.put(seg("PA", R, L, 256, b"abcdef"));
    p.alarm();
    p.expect("A", L, R.wrapping_add(6), b"");
    p.put(seg("RA", R.wrapping_add(6), L, 0, b"why"));
    assert_eq!(p.end.state(), Closed);
}

/// The timers say that they hear of acceptable segments. Anyone can send others.
fn test_junk_is_not_heard() {
    let mut settings = PLAIN;
    (settings[3], settings[4]) = (4000 * MS, 2000 * MS);
    let mut p = Play::open_with(settings, 64, 64, syn());
    for _ in 0..100 {
        p.wait(1000);
        p.put(seg("A", R.wrapping_add(1 << 30), L, 256, b""));
        count_next(&mut p);
    }
    assert_eq!(p.end.state(), Closed, "the peer has been silent for 100 s, with a user timeout of 4 s and keep-alive of 2 s");
}

/// RFC 7323, 5.3: R2 rejects a segment outside of the window before R3 records its timestamp.
fn test_old_timestamps() {
    let mut settings = PLAIN;
    settings[7] = 1;
    let timed = |s: Seg, value| Seg { times: Some((value, 0)), ..s };
    let mut p = Play::open_with(settings, 64, 64, timed(syn(), 500));
    p.put(timed(seg("PA", R, L, 256, b"abcdef"), 501));
    p.alarm();
    p.get();
    assert_eq!(p.end.read(9), b"abcdef");
    // Old text, and thus not acceptable, from anyone whose guess of a number is at most its length away.
    p.put(timed(seg("A", R.wrapping_sub(994), 12345, 256, &[0; 1000]), 500 + (1 << 30)));
    count_next(&mut p);
    p.wait(2000);
    p.put(timed(seg("PA", R.wrapping_add(6), L, 256, b"ghi"), 502));
    assert_eq!(p.end.read(9), b"ghi", "PAWS drops what the peer sends from now on");
}

/// RFC 7323, 4.3: "If SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent, then SEG.TSval is copied to TS.Recent". If the
/// peer sends old text again, our ACK for it was lost, and the next one must not have it take its timeout for a round trip.
fn test_timestamp_of_what_comes_again() {
    let mut settings = PLAIN;
    settings[7] = 1;
    let timed = |s: Seg, value| Seg { times: Some((value, 0)), ..s };
    let mut p = Play::open_with(settings, 64, 64, timed(syn(), 500));
    p.put(timed(seg("PA", R, L, 256, b"abcdef"), 501));
    p.put(timed(seg("PA", R.wrapping_add(6), L, 256, b"ghijkl"), 501));
    p.alarm();
    assert_eq!(p.expect("A", L, R.wrapping_add(12), b"").times.unwrap().1, 501);
    // It is lost, and the first of the two comes again.
    p.put(timed(seg("PA", R, L, 256, b"abcdef"), 900));
    assert_eq!(p.expect("A", L, R.wrapping_add(12), b"").times.unwrap().1, 900);
    // What the peer can't have under way tells nothing, and the ring has 64 bytes.
    p.put(timed(seg("PA", R.wrapping_sub(53), L, 256, b"x"), 1000));
    assert_eq!(p.expect("A", L, R.wrapping_add(12), b"").times.unwrap().1, 900);
    p.put(timed(seg("PA", R.wrapping_sub(52), L, 256, b"x"), 1000));
    assert_eq!(p.expect("A", L, R.wrapping_add(12), b"").times.unwrap().1, 1000);
}

/// RFC 9293, 3.10.7.4 restarts the timeout for "a retransmission of the remote FIN", which has a certain number.
fn test_time_wait_restarts() {
    let mut p = Play::open();
    p.end.close();
    p.expect("FA", L, R, b"");
    p.put(seg("FA", R, L + 1, 256, b""));
    p.expect("A", L + 1, R.wrapping_add(1), b"");
    assert_eq!(p.end.state(), TimeWait);
    let before = p.end.deadline();
    p.wait(5000);
    p.put(seg("FA", R.wrapping_add(1 << 30), 12345, 256, b""));
    count_next(&mut p);
    assert_eq!(p.end.deadline(), before);
}

/// RFC 9293, 3.10.7.4: in SYN-RECEIVED, an ACK that isn't SND.UNA < SEG.ACK =< SND.NXT gets a RST. A `close` before that
/// must not make a guess of our initial number good enough.
fn test_close_before_established() {
    let mut p = Play::new(PLAIN, 64, 64, false);
    p.put(Seg { window: 65535, ..syn() });
    p.expect("SA", LOCAL, R, b"");
    p.end.close();
    p.put(seg("PA", R, LOCAL.wrapping_sub(40_000), 65535, b"evil"));
    assert_eq!(p.end.read(9), b"", "an ACK of what we never sent, 40000 before our SYN");
}

/// RFC 9293, 3.8.6.2.1, MUST-38: with D > U and U less than half of the largest window, text waits for the override
/// timeout.
fn test_silly_window_of_the_peer() {
    let mut p = Play::open();
    p.end.write(&[7; 60]);
    p.expect("PA", L, R, &[7; 60]);
    p.put(seg("A", R, L + 60, 1, b""));
    p.end.write(b"0123456789");
    let tiny = p.maybe();
    assert_eq!(tiny.map(|s| s.text.len()), None, "one byte of ten goes out at once, for a window of one of 256");
}

/// RFC 9293, MUST-20 and 3.8.3: the user timeout ends a connection within `next`, with a RST, and nothing comes after that.
/// The caller sees the state, and `net` tells the application why it ended.
fn test_timeout_closes() {
    let mut settings = PLAIN;
    settings[3] = 4000 * MS;
    let mut p = Play::open_with(settings, 64, 64, syn());
    p.end.write(b"abc");
    let mut last = String::new();
    while p.end.state() != Closed {
        match p.maybe() {
            Some(s) => last = s.flags,
            None => _ = p.alarm(),
        }
    }
    assert_eq!((last.as_str(), p.now, p.end.deadline()), ("R", 4000 * MS, NEVER));
    p.quiet();
}
