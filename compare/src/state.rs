// SPDX-License-Identifier: MIT

//! The TCP state machine in the scenarios of smoltcp's `src/socket/tcp.rs`, which is under the 0BSD license.
//! A name in brackets is that of smoltcp's test without `test_`. Each runs with several initial sequence numbers.
//!
//! Buffers, timers and when to send aren't the state machine's, so what those tests say of them isn't here.
//! We differ on purpose:
//! * [zero_window_fin] A FIN outside of the window waits, by the table of RFC 9293, 3.10.7.4. smoltcp takes it.
//! * [last_ack_ack_not_of_fin] An old ACK in LAST-ACK gets no challenge ACK.
//! * [established_send_window_shrink] A smaller window doesn't count if the segment has the numbers of the one before, for then
//!   it came later than it was sent (as in Linux). smoltcp takes it.
//! * [established_bad_ack] An ACK that is older than the largest window gets a challenge ACK (RFC 5961, 5). smoltcp
//!   drops any old ACK, and all that comes with it.
//! * [syn_received_rst] A listener is no connection, so there is none that goes back to LISTEN: ours is closed.
//! * [syn_received_ack_too_low] and others: `Reset` has no window, and smoltcp's has 0.
//! * [established_abort] A RST has no ACK, by 3.10.5. We also send it in CLOSING and LAST-ACK, where our FIN may still wait.
//! * A segment with a hole before it gets an ACK whatever it has, and so does text that lies outside of the window.
//! * smoltcp has no challenge ACK for a RST inside of the window that isn't exact: it resets the connection.
//! * A segment without an ACK that is outside of the window gets an ACK. smoltcp drops it.
//! * Malformed options reset the connection. smoltcp drops such a segment before its state machine.

use crate::{rattle_function, time};
use std::ffi::c_void;
use std::hint::black_box;
use std::mem::transmute;

type Fields = [u32; 26];
type Call = unsafe extern "C" fn(*mut [u64; 16], u32, u32, u32, *const Fields, *mut [u32; 32]);
type Run = unsafe extern "C" fn(*mut [u64; 16], *const Fields, u32, u32) -> u32;

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}
use State::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reply {
    Nothing,
    Syn,
    Later,
    Ack,
    Challenge,
    SynAck,
    /// The sequence number, and then the acknowledgment.
    Reset(u32),
    ResetAck(u32),
}
use Reply::*;

/// A segment. Its numbers are those that the test counts from the initial ones.
#[derive(Clone, Copy)]
struct Segment {
    seq: u32,
    ack: Option<u32>,
    len: u32,
    flags: u32,
    window: u32,
    well_formed: bool,
    mss: Option<u32>,
    scale: Option<u32>,
    sack: bool,
    timestamps: bool,
}

const FIN: u32 = 1;
const SYN: u32 = 2;
const RST: u32 = 4;

/// smoltcp's `SEND_TEMPL`.
const PLAIN: Segment = Segment {
    seq: 1, ack: Some(1), len: 0, flags: 0, window: 256, well_formed: true, mss: None, scale: None, sack: false,
    timestamps: false,
};

#[derive(Clone, Copy)]
struct Machine {
    call: Call,
    run: Run,
    /// The initial sequence numbers.
    local: u32,
    remote: u32,
}

#[derive(Clone, Copy)]
struct Socket {
    machine: Machine,
    connection: [u64; 16],
    out: [u32; 32],
}

/// smoltcp's sockets of these tests have 64 bytes for each direction.
const ROOM: u32 = 64;
const OFFERS_SACK: u32 = 256;
const OFFERS_TIME: u32 = 512;

impl Machine {
    fn fields(&self, s: &Segment) -> Fields {
        let mut f = [0; 26];
        f[2] = self.remote.wrapping_add(s.seq);
        f[3] = s.ack.map_or(0, |ack| self.local.wrapping_add(ack));
        f[4] = 20;
        f[5] = s.flags + s.ack.is_some() as u32 * 16;
        f[6] = s.window;
        f[8] = s.well_formed as u32;
        f[9] = s.mss.is_some() as u32;
        f[10] = s.mss.unwrap_or(0);
        f[11] = s.scale.is_some() as u32;
        f[12] = s.scale.unwrap_or(0);
        f[13] = s.sack as u32;
        f[23] = s.timestamps as u32;
        f
    }

    fn start(&self, call: u32, window: u32, offer: u32, segment: &Segment) -> Result<Socket, Reply> {
        let mut socket = Socket { machine: *self, connection: [0; 16], out: [0; 32] };
        let mut fields = self.fields(segment);
        fields[0] = self.local;
        fields[1] = segment.len;
        unsafe { (self.call)(&mut socket.connection, call, window, offer, &fields, &mut socket.out) };
        if socket.out[31] == 1 { Ok(socket) } else { Err(socket.reply()) }
    }
    fn open(&self) -> Socket {
        self.start(0, ROOM, OFFERS_SACK, &PLAIN).unwrap()
    }
    fn listen(&self, segment: Segment) -> Result<Socket, Reply> {
        self.start(1, ROOM, OFFERS_SACK, &segment)
    }

    fn syn_received(&self) -> Socket {
        let s = self.listen(Segment { seq: 0, ack: None, flags: SYN, ..PLAIN }).unwrap();
        s.is(SynReceived, 0, 1, 1);
        assert_eq!(s.reply(), SynAck);
        s
    }
    fn established(&self) -> Socket {
        let mut s = self.syn_received();
        assert_eq!(s.gets(PLAIN), Nothing);
        assert!(s.connected());
        s.is(Established, 1, 1, 1)
    }
    /// As in smoltcp, our FIN has been sent.
    fn fin_wait_1(&self) -> Socket {
        let mut s = self.established();
        s.close();
        s.sent(0, true);
        s.is(FinWait1, 1, 2, 1)
    }
    fn fin_wait_2(&self) -> Socket {
        let mut s = self.fin_wait_1();
        assert_eq!(s.gets(Segment { ack: Some(2), ..PLAIN }), Nothing);
        s.is(FinWait2, 2, 2, 1)
    }
    fn closing(&self) -> Socket {
        let mut s = self.fin_wait_1();
        assert_eq!(s.gets(Segment { flags: FIN, ..PLAIN }), Ack);
        s.is(Closing, 1, 2, 2)
    }
    fn time_wait(&self) -> Socket {
        let mut s = self.fin_wait_2();
        assert_eq!(s.gets(Segment { flags: FIN, ack: Some(2), ..PLAIN }), Ack);
        assert!(s.starts_waiting() && s.peer_closed());
        s.is(TimeWait, 2, 2, 2)
    }
    fn close_wait(&self) -> Socket {
        let mut s = self.established();
        assert_eq!(s.gets(Segment { flags: FIN, ..PLAIN }), Ack);
        assert!(s.peer_closed());
        s.is(CloseWait, 1, 1, 2)
    }
    fn last_ack(&self) -> Socket {
        let mut s = self.close_wait();
        s.close();
        s.sent(0, true);
        s.is(LastAck, 1, 2, 2)
    }
}

impl Socket {
    fn call(&mut self, call: u32, a: u32, b: u32, fields: &Fields) {
        unsafe { (self.machine.call)(&mut self.connection, call, a, b, fields, &mut self.out) };
    }
    fn reply(&self) -> Reply {
        match self.out[0] {
            0 => Nothing,
            1 => Syn,
            2 => Later,
            3 => Ack,
            4 => Challenge,
            5 => SynAck,
            6 => Reset(self.out[1].wrapping_sub(self.machine.local)),
            _ => ResetAck(self.out[1].wrapping_sub(self.machine.remote)),
        }
    }
    fn gets(&mut self, segment: Segment) -> Reply {
        let fields = self.machine.fields(&segment);
        self.call(2, segment.len, 0, &fields);
        self.reply()
    }
    fn close(&mut self) {
        self.call(3, 0, 0, &[0; 26]);
    }
    fn abort(&mut self) -> Reply {
        self.call(4, 0, 0, &[0; 26]);
        self.reply()
    }
    fn wait_is_over(&mut self) {
        self.call(5, 0, 0, &[0; 26]);
    }
    fn sent(&mut self, count: u32, fin: bool) {
        self.call(6, count, fin as u32, &[0; 26]);
    }
    fn filled(&mut self, count: u32) {
        self.call(7, count, 0, &[0; 26]);
    }
    fn freed(&mut self, count: u32) {
        self.call(8, count, 0, &[0; 26]);
    }

    fn acked(&self) -> u32 {
        self.out[2]
    }
    /// How much to skip of the text, how far behind the next byte it goes, and how much to keep.
    fn part(&self) -> (u32, u32, u32) {
        (self.out[3], self.out[4], self.out[5])
    }
    fn connected(&self) -> bool {
        self.out[6] == 1
    }
    fn peer_closed(&self) -> bool {
        self.out[7] == 1
    }
    fn is_reset(&self) -> bool {
        self.out[8] == 1
    }
    fn is_closed(&self) -> bool {
        self.out[9] == 1
    }
    fn starts_waiting(&self) -> bool {
        self.out[10] == 1
    }
    fn state(&self) -> State {
        [SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, Closed]
            [self.out[11] as usize]
    }
    fn send_window(&self) -> u32 {
        self.out[14]
    }
    fn receive_window(&self) -> u32 {
        self.out[16]
    }
    /// MSS, both scales, SACK and timestamps.
    fn terms(&self) -> [u32; 5] {
        self.out[17..22].try_into().unwrap()
    }
    fn send_room(&self) -> u32 {
        self.out[22]
    }
    /// SEG.SEQ, SEG.ACK and SYN, ACK, RST of the last reply.
    fn control(&self) -> (u32, u32, u32) {
        (self.out[25].wrapping_sub(self.machine.local), self.out[26].wrapping_sub(self.machine.remote), self.out[27])
    }
    /// SND.UNA, SND.NXT and RCV.NXT, counted from the initial numbers.
    #[track_caller]
    fn is(self, state: State, unacked: u32, next: u32, expected: u32) -> Socket {
        let m = &self.machine;
        let (local, remote) = (|n: u32| n.wrapping_sub(m.local), |n: u32| n.wrapping_sub(m.remote));
        let now = (self.state(), local(self.out[12]), local(self.out[13]), remote(self.out[15]));
        assert_eq!(now, (state, unacked, next, expected));
        self
    }
}

/// `$socket` gets a segment like `PLAIN` with these fields, and gives this reply.
macro_rules! gets {
    ($socket:expr, { $($field:ident : $value:expr),* }, $reply:expr) => {{
        #[allow(clippy::needless_update)]
        let segment = Segment { $($field: $value,)* ..PLAIN };
        assert_eq!($socket.gets(segment), $reply);
    }};
}

fn listening(m: &Machine) {
    // [listen_syn] and [three_way_handshake]
    let mut s = m.syn_received();
    assert_eq!(s.control(), (0, 1, 0b110));
    gets!(s, {}, Nothing);
    assert!(s.connected());
    s.is(Established, 1, 1, 1);
    // [listen_syn_reject_ack]: ours answers, by RFC 9293, 3.10.7.2.
    assert_eq!(m.listen(Segment { seq: 0, ack: Some(0), flags: SYN, ..PLAIN }).err(), Some(Reset(0)));
    // [listen_rst]
    assert_eq!(m.listen(Segment { seq: 0, ack: None, flags: RST, ..PLAIN }).err(), Some(Nothing));
    assert_eq!(m.listen(Segment { seq: 0, ack: None, ..PLAIN }).err(), Some(Nothing));
    let malformed = Segment { seq: 0, ack: None, flags: SYN, well_formed: false, ..PLAIN };
    assert_eq!(m.listen(malformed).err(), Some(ResetAck(1)));
    // Text and a FIN on a SYN wait for their retransmission.
    m.listen(Segment { seq: 0, ack: None, flags: SYN + FIN, len: 5, ..PLAIN }).unwrap().is(SynReceived, 0, 1, 1);
}

fn options(m: &Machine) {
    let syn = Segment { seq: 0, ack: None, flags: SYN, ..PLAIN };
    let terms = |scale: u32, segment: Segment| m.start(1, 1 << 20, scale, &segment).unwrap().terms();
    // [listen_sack_option], [syn_received_no_window_scaling] and [syn_received_window_scaling]
    assert_eq!(terms(5, syn), [536, 0, 0, 0, 0]);
    assert_eq!(terms(5, Segment { scale: Some(0), ..syn }), [536, 0, 5, 0, 0]);
    assert_eq!(terms(OFFERS_SACK, Segment { sack: true, ..syn }), [536, 0, 0, 1, 0]);
    assert_eq!(terms(0, Segment { sack: true, ..syn }), [536, 0, 0, 0, 0]);
    // [tsval_established_connection], [tsval_disabled_in_remote_client] and [tsval_disabled_in_local_server]
    assert_eq!(terms(OFFERS_TIME, Segment { timestamps: true, ..syn }), [536, 0, 0, 0, 1]);
    assert_eq!(terms(OFFERS_TIME, syn), [536, 0, 0, 0, 0]);
    assert_eq!(terms(0, Segment { timestamps: true, ..syn }), [536, 0, 0, 0, 0]);
    // RFC 7323, 2.3: more than 14 counts as 14.
    assert_eq!(terms(200, Segment { scale: Some(255), ..syn }), [536, 14, 14, 0, 0]);
    // [listen_syn_tiny_mss_is_clamped] and [listen_syn_zero_mss_is_ignored]
    for (mss, expected) in [(0, 536), (1, 48), (47, 48), (48, 48), (1460, 1460), (65535, 65535)] {
        assert_eq!(terms(0, Segment { mss: Some(mss), ..syn })[0], expected);
    }
    // [syn_received_window_scaling]: the SYN's own window isn't scaled, and later ones are.
    for scale in 0..15 {
        let mut s = m.start(1, 1 << 20, 3, &Segment { scale: Some(scale), window: 42, ..syn }).unwrap();
        assert_eq!((s.send_window(), s.out[23], s.out[24]), (42, 65535, 65535));
        gets!(s, { window: 42 }, Nothing);
        assert_eq!(s.send_window(), 42 << scale);
        gets!(s, { len: 1 << 19 }, Later);
        assert_eq!(s.out[23], 65535);
        gets!(s, { len: 1 << 18, seq: 1 + (1 << 19) }, Later);
        assert_eq!((s.out[23], s.receive_window()), (1 << 15, 1 << 18));
    }
}

fn syn_received(m: &Machine) {
    // [syn_received_ack]
    m.established();
    // [syn_received_ack_too_low] and [syn_received_ack_too_high]
    let mut s = m.syn_received();
    gets!(s, { ack: Some(0) }, Reset(0));
    assert_eq!(s.control().2, 0b001);
    gets!(s, { ack: Some(2) }, Reset(2));
    s.is(SynReceived, 0, 1, 1);
    // [syn_received_fin]
    gets!(s, { flags: FIN, len: 6 }, Ack);
    assert_eq!((s.part(), s.connected(), s.peer_closed()), ((0, 0, 6), true, true));
    assert_eq!((s.control(), s.receive_window()), ((1, 8, 0b010), ROOM - 7));
    s.is(CloseWait, 1, 1, 8);
    // [syn_received_rst]
    let mut s = m.syn_received();
    gets!(s, { flags: RST, ack: Some(0) }, Nothing);
    assert!(s.is_reset() && s.is_closed());
    s.is(Closed, 0, 1, 1);
    // [syn_received_close]: the SYN may still be unacknowledged then.
    let mut s = m.syn_received();
    s.close();
    let mut early = s.is(FinWait1, 0, 1, 1);
    assert_eq!(early.send_room(), 0);
    // It has to be acknowledged as exactly as in SYN-RECEIVED, since nothing else shows that the peer got it. smoltcp
    // takes any acceptable ACK here.
    gets!(early, { flags: FIN, ack: Some(0) }, Reset(0));
    gets!(early, { len: 3, ack: Some(1u32.wrapping_sub(200)) }, Reset(1u32.wrapping_sub(200)));
    gets!(early, { ack: Some(2) }, Reset(2));
    early.is(FinWait1, 0, 1, 1);
    gets!(early, { flags: FIN }, Ack);
    early.is(Closing, 1, 1, 2);
    gets!(s, {}, Nothing);
    assert_eq!(s.acked(), 0);
    s.sent(3, true);
    s.is(FinWait1, 1, 5, 1);
    gets!(s, { ack: Some(5) }, Nothing);
    assert_eq!(s.acked(), 3);
    s.is(FinWait2, 5, 5, 1);
    // The peer repeats its SYN, or sends another.
    let mut s = m.syn_received();
    gets!(s, { seq: 0, ack: None, flags: SYN }, Challenge);
    gets!(s, { seq: 5, ack: None, flags: SYN }, Challenge);
    s.is(SynReceived, 0, 1, 1);
}

fn syn_sent(m: &Machine) {
    // [syn_sent_syn_ack] and [connect]
    let mut s = m.open();
    assert_eq!((s.reply(), s.control().0, s.control().2), (Syn, 0, 0b100));
    let connect = Segment { seq: 0, flags: SYN, mss: Some(1400), scale: Some(0), ..PLAIN };
    assert_eq!(s.gets(connect), Ack);
    assert!(s.connected());
    assert_eq!((s.control(), s.terms()[0]), ((1, 1, 0b010), 1400));
    s.is(Established, 1, 1, 1);
    // [syn_sent_syn_received_ack], a simultaneous open
    let mut s = m.open();
    gets!(s, { seq: 0, flags: SYN, ack: None }, SynAck);
    assert_eq!(s.control(), (0, 1, 0b110));
    let mut both = s.is(SynReceived, 0, 1, 1);
    gets!(s, {}, Nothing);
    assert!(s.connected());
    s.is(Established, 1, 1, 1);
    // The peer's SYN,ACK is outside of the window by then. Our ACK for it is what establishes the other side.
    gets!(both, { seq: 0, flags: SYN }, Challenge);
    assert_eq!(both.control(), (1, 1, 0b010));
    gets!(both, {}, Nothing);
    both.is(Established, 1, 1, 1);
    // [syn_sent_syn_received_rst]
    let mut s = m.open();
    gets!(s, { seq: 0, flags: SYN, ack: None }, SynAck);
    gets!(s, { flags: RST, ack: Some(0) }, Nothing);
    s.is(Closed, 0, 1, 1);
    // [syn_sent_syn_ack_not_incremented], [syn_sent_bad_ack_seq_1] and [syn_sent_bad_ack_seq_2]
    let mut s = m.open();
    gets!(s, { seq: 0, flags: SYN, ack: Some(0) }, Reset(0));
    gets!(s, { seq: 0, ack: Some(0) }, Reset(0));
    gets!(s, { seq: 0, ack: Some(123456) }, Reset(123456));
    // [syn_sent_bad_ack]
    gets!(s, { seq: 0 }, Nothing);
    // [syn_sent_rst_no_ack] and [syn_sent_rst_bad_ack]
    gets!(s, { seq: 0, flags: RST, ack: None }, Nothing);
    gets!(s, { seq: 0, flags: RST, ack: Some(1234) }, Nothing);
    assert_eq!((s.state(), s.is_closed()), (SynSent, false));
    // [syn_sent_rst]
    let mut malformed = s;
    gets!(s, { seq: 0, flags: RST }, Nothing);
    assert!(s.state() == Closed && s.is_reset());
    // Malformed options: only the peer that has seen our SYN can end it.
    gets!(malformed, { seq: 0, flags: SYN, ack: None, well_formed: false }, ResetAck(1));
    assert_eq!(malformed.state(), SynSent);
    gets!(malformed, { seq: 0, flags: SYN, well_formed: false }, Reset(1));
    assert!(malformed.state() == Closed && malformed.is_reset());
    // [syn_sent_close]
    let mut s = m.open();
    s.close();
    assert_eq!(s.state(), Closed);
    // Text and a FIN with the SYN,ACK wait.
    let mut s = m.open();
    gets!(s, { seq: 0, flags: SYN + FIN, len: 9 }, Ack);
    s.is(Established, 1, 1, 1);
}

fn established(m: &Machine) {
    // [established_recv]
    let mut s = m.established();
    gets!(s, { len: 6 }, Later);
    assert_eq!((s.part(), s.control(), s.receive_window()), ((0, 0, 6), (1, 7, 0b010), ROOM - 6));
    s.freed(6);
    // [old_data_ack_not_rate_limited]
    gets!(s, { len: 6 }, Ack);
    gets!(s, { len: 6 }, Ack);
    s.is(Established, 1, 1, 7);
    // [established_receive_partially_outside_window] and the same with a FIN
    let mut s = m.established();
    gets!(s, { len: 3 }, Later);
    s.freed(3);
    let mut fin = s;
    gets!(s, { len: 6 }, Later);
    assert_eq!(s.part(), (3, 0, 3));
    s.is(Established, 1, 1, 7);
    gets!(fin, { len: 6, flags: FIN }, Ack);
    assert_eq!((fin.part(), fin.peer_closed()), ((3, 0, 3), true));
    fin.is(CloseWait, 1, 1, 8);
    // [established_sliding_window_recv]: more than there is room for
    let mut s = m.established();
    gets!(s, { len: 100, flags: FIN }, Ack);
    assert_eq!((s.part(), s.peer_closed()), ((0, 0, ROOM), false));
    s.is(Established, 1, 1, 1 + ROOM);
    // [established_send] and [established_send_window_shrink]
    let mut s = m.established();
    assert_eq!(s.send_room(), 256);
    s.sent(6, false);
    assert_eq!(s.send_room(), 250);
    gets!(s, { ack: Some(7) }, Nothing);
    assert_eq!((s.acked(), s.send_room()), (6, 256));
    s.sent(6, false);
    // The same numbers with less room are those of an older segment, unless all is taken back.
    gets!(s, { ack: Some(7), window: 3 }, Nothing);
    assert_eq!((s.acked(), s.send_room()), (0, 250));
    gets!(s, { ack: Some(7), window: 0 }, Nothing);
    assert_eq!((s.acked(), s.send_room()), (0, 0));
    // [data_retransmit_bursts_half_ack]
    gets!(s, { ack: Some(10), window: 8 }, Nothing);
    assert_eq!((s.acked(), s.send_room()), (3, 5));
    s.is(Established, 10, 13, 1);
    // [established_no_ack]
    gets!(s, { ack: None, len: 4 }, Nothing);
    s.is(Established, 10, 13, 1);
    // [established_bad_ack]
    let mut s = m.established();
    gets!(s, { ack: Some(0) }, Nothing);
    gets!(s, { ack: Some(0), len: 1 }, Later);
    gets!(s, { ack: Some(10), len: 1, seq: 2 }, Challenge);
    gets!(s, { ack: Some(1u32.wrapping_sub(256)), len: 1, seq: 2 }, Later);
    gets!(s, { ack: Some(1u32.wrapping_sub(257)), len: 1, seq: 3 }, Challenge);
    s.is(Established, 1, 1, 3);
    // [established_bad_seq], [responds_to_keep_alive] and [bad_seq_syn_with_data_rate_limited]
    let mut s = m.established();
    gets!(s, { seq: 257 }, Challenge);
    gets!(s, { seq: 3 + ROOM }, Challenge);
    // An ACK from a sender that has filled our window, or probes it, is only that (3.10.7.4). smoltcp takes no ACK there.
    gets!(s, { seq: 1 + ROOM }, Nothing);
    gets!(s, { seq: 2 + ROOM }, Nothing);
    // A keep-alive always has its answer, unless its ACK is none of the peer's.
    gets!(s, { seq: 0 }, Ack);
    gets!(s, { seq: 0, ack: Some(1000) }, Challenge);
    gets!(s, { seq: 0, ack: Some(1000), len: 1 }, Challenge);
    gets!(s, { seq: 257, len: 6, flags: SYN }, Challenge);
    gets!(s, { seq: 5, flags: SYN }, Challenge);
    assert_eq!(s.control(), (1, 1, 0b010));
    // [bad_seq_rst_dropped_silently] and [established_rst_bad_seq]
    gets!(s, { seq: 257, flags: RST }, Nothing);
    gets!(s, { seq: 257, flags: RST, len: 6 }, Nothing);
    gets!(s, { seq: 0, flags: RST, ack: None }, Nothing);
    // RFC 5961, 3.2
    gets!(s, { seq: 2, flags: RST }, Challenge);
    gets!(s, { seq: ROOM, flags: RST }, Challenge);
    gets!(s, { seq: 2, well_formed: false }, Challenge);
    let mut malformed = s.is(Established, 1, 1, 1);
    // [established_rst] and [established_rst_no_ack]
    let mut without = s;
    gets!(s, { flags: RST }, Nothing);
    gets!(without, { flags: RST, ack: None }, Nothing);
    assert!(s.is_reset() && s.is_closed() && without.is_reset());
    assert_eq!((s.state(), without.state()), (Closed, Closed));
    gets!(malformed, { well_formed: false }, Reset(1));
    assert!(malformed.is_reset() && malformed.state() == Closed);
    // [established_bad_seq_challenge_ack_updated]
    let mut s = m.established();
    gets!(s, { len: 1 }, Later);
    gets!(s, { seq: 0 }, Challenge);
    assert_eq!(s.control(), (1, 2, 0b010));
    // [established_fin_after_missing] and [out_of_order]
    let mut s = m.established();
    gets!(s, { seq: 7, len: 6, flags: FIN }, Ack);
    assert_eq!((s.part(), s.peer_closed()), ((0, 6, 6), false));
    gets!(s, { len: 6 }, Later);
    s.filled(6);
    assert_eq!((s.receive_window(), s.control()), (ROOM - 12, (1, 13, 0b010)));
    s.is(Established, 1, 1, 13);
    // [established_abort]
    assert_eq!(s.abort(), Reset(1));
    assert_eq!(s.state(), Closed);
}

/// From just before the window, a bare ACK counts, and nothing else does.
fn late(m: &Machine) {
    let sent = || {
        let mut s = m.established();
        s.sent(6, false);
        s
    };
    // With a new ACK, and as a mere keep-alive that brings more room. Both are answered.
    let mut s = sent();
    gets!(s, { seq: 0, ack: Some(7), window: 300 }, Ack);
    assert_eq!((s.acked(), s.send_room()), (6, 300));
    s.is(Established, 7, 7, 1);
    let mut s = sent();
    gets!(s, { seq: 1, ack: Some(1), window: 0 }, Nothing);
    gets!(s, { seq: 0, ack: Some(1), window: 0 }, Ack);
    assert_eq!((s.acked(), s.send_window()), (0, 0));
    s.is(Established, 1, 7, 1);
    // Two before, with text, or with a FIN: only an answer.
    for (seq, len, flags) in [(-1i32 as u32, 0, 0), (0, 1, 0), (0, 0, FIN), (-1i32 as u32, 0, FIN)] {
        let mut s = sent();
        gets!(s, { seq: seq, len: len, flags: flags, ack: Some(7), window: 300 }, if len != 0 || flags != 0 { Ack } else { Challenge });
        assert_eq!((s.acked(), s.send_window()), (0, 256));
        s.is(Established, 1, 7, 1);
    }
    // From further before, one counts that acknowledges all, while we have sent beyond the window: it may be all that such a
    // peer can say. smoltcp goes back with SND.NXT when it sends again.
    let probing = || {
        let mut s = m.established();
        gets!(s, { window: 0 }, Nothing);
        s.sent(1, false);
        s
    };
    let mut s = probing();
    gets!(s, { seq: 1u32.wrapping_sub(1160), ack: Some(2), window: 300 }, Ack);
    assert_eq!((s.acked(), s.send_window()), (1, 300));
    s.is(Established, 2, 2, 1);
    for (ack, len, flags) in [(1, 0, 0), (3, 0, 0), (2, 1, 0), (2, 0, FIN)] {
        let mut s = probing();
        let reply = if len != 0 || flags != 0 { Ack } else { Challenge };
        gets!(s, { seq: 1u32.wrapping_sub(1160), ack: Some(ack), len: len, flags: flags, window: 300 }, reply);
        assert_eq!((s.acked(), s.send_window()), (0, 0));
    }
    // An ACK of what we never sent, and a RST.
    let mut s = sent();
    gets!(s, { seq: 0, ack: Some(8) }, Challenge);
    gets!(s, { seq: 0, ack: Some(7), flags: RST }, Nothing);
    s.is(Established, 1, 7, 1);
    // LAST-ACK ends with it.
    let mut s = m.established();
    gets!(s, { flags: FIN }, Ack);
    s.close();
    s.sent(0, true);
    gets!(s, { seq: 1, ack: Some(2) }, Nothing);
    assert_eq!(s.state(), Closed);
}

fn windows(m: &Machine) {
    // [zero_window_ack] and [zero_window_ack_not_rate_limited]
    let mut s = m.established();
    gets!(s, { len: ROOM }, Later);
    gets!(s, { seq: 1 + ROOM, len: 6 }, Ack);
    gets!(s, { seq: 1 + ROOM, len: 6 }, Ack);
    assert_eq!(s.part(), (0, 0, 0));
    gets!(s, { seq: 1 + ROOM }, Nothing);
    // [zero_window_fin], where ours waits until there is room
    gets!(s, { seq: 1 + ROOM, flags: FIN }, Ack);
    s.is(Established, 1, 1, 1 + ROOM);
    s.freed(1);
    gets!(s, { seq: 1 + ROOM, flags: FIN }, Ack);
    s.is(CloseWait, 1, 1, 2 + ROOM);
    // [zero_window_probe_enter_on_win_update] and [zero_window_probe_exit]
    let mut s = m.established();
    gets!(s, { window: 0 }, Nothing);
    assert_eq!(s.send_room(), 0);
    s.sent(1, false);
    gets!(s, { window: 0 }, Nothing);
    gets!(s, { window: 6, ack: Some(2) }, Nothing);
    assert_eq!((s.acked(), s.send_room()), (1, 6));
    // An older segment has no say about the window (RFC 9293, 3.10.7.4).
    gets!(s, { seq: 5, len: 1, window: 9, ack: Some(2) }, Ack);
    gets!(s, { seq: 1, len: 1, window: 2, ack: Some(2) }, Later);
    assert_eq!(s.send_window(), 9);
}

fn closing(m: &Machine) {
    // [established_fin] and [close_wait_ack]
    let mut s = m.close_wait();
    s.sent(6, false);
    gets!(s, { seq: 2, ack: Some(7) }, Nothing);
    assert_eq!(s.acked(), 6);
    s.is(CloseWait, 7, 7, 2);
    // [established_close], [fin_wait_1_fin_ack] and [local_close]
    m.time_wait();
    // [fin_wait_1_fin_with_data_queued]
    let mut s = m.established();
    s.close();
    s.sent(6, false);
    gets!(s, { ack: Some(7) }, Nothing);
    s.is(FinWait1, 7, 7, 1);
    s.sent(6, true);
    assert_eq!(s.send_room(), 0);
    gets!(s, { ack: Some(13) }, Nothing);
    assert_eq!(s.acked(), 6);
    s.is(FinWait1, 13, 14, 1);
    gets!(s, { ack: Some(14) }, Nothing);
    assert_eq!(s.acked(), 0);
    s.is(FinWait2, 14, 14, 1);
    // [fin_wait_1_recv] and [fin_wait_2_recv]
    for (mut s, ack) in [(m.fin_wait_1(), 1), (m.fin_wait_2(), 2)] {
        let state = s.state();
        gets!(s, { len: 3, ack: Some(ack) }, Later);
        assert_eq!(s.part(), (0, 0, 3));
        s.is(state, ack, 2, 4);
    }
    // [closing_ack_fin] and [simultaneous_close]
    let mut s = m.closing();
    assert_eq!(s.control(), (2, 2, 0b010));
    gets!(s, { seq: 2 }, Nothing);
    gets!(s, { seq: 2, ack: Some(2) }, Nothing);
    assert!(s.starts_waiting());
    s.is(TimeWait, 2, 2, 2);
    // [simultaneous_close_combined_fin_ack]
    let mut s = m.fin_wait_1();
    gets!(s, { flags: FIN, ack: Some(2) }, Ack);
    assert!(s.starts_waiting() && s.peer_closed());
    s.is(TimeWait, 2, 2, 2);
    // [simultaneous_close_raced] and the same with data
    let mut s = m.established();
    s.close();
    gets!(s, { flags: FIN }, Ack);
    s.sent(6, true);
    s.is(Closing, 1, 8, 2);
    gets!(s, { seq: 2, ack: Some(8) }, Nothing);
    assert_eq!(s.acked(), 6);
    s.is(TimeWait, 8, 8, 2);
    // [mutual_close_with_data_1]
    let mut s = m.established();
    s.close();
    s.sent(6, true);
    gets!(s, { flags: FIN, ack: Some(8) }, Ack);
    s.is(TimeWait, 8, 8, 2);
    // [time_wait_retransmit] and [time_wait_timeout]
    let mut s = m.time_wait();
    gets!(s, { flags: FIN, ack: Some(2) }, Ack);
    assert!(s.starts_waiting());
    gets!(s, { seq: 2, ack: Some(2) }, Nothing);
    assert!(!s.starts_waiting());
    gets!(s, { seq: 1, ack: Some(2) }, Ack);
    assert!(!s.starts_waiting());
    // Any other FIN isn't the peer's.
    gets!(s, { seq: 9, flags: FIN, ack: Some(2) }, Ack);
    assert!(!s.starts_waiting());
    s.is(TimeWait, 2, 2, 2);
    s.wait_is_over();
    assert_eq!(s.state(), Closed);
    // A connection that is closed refuses everything (3.10.7.1).
    gets!(s, { seq: 2, ack: Some(2) }, Reset(2));
    gets!(s, { seq: 2, ack: None, len: 3, flags: FIN }, ResetAck(6));
    gets!(s, { seq: 2, flags: RST }, Nothing);
    // [last_ack_fin_ack] and [remote_close]
    let mut s = m.last_ack();
    gets!(s, { seq: 2 }, Nothing);
    s.is(LastAck, 1, 2, 2);
    gets!(s, { seq: 2, ack: Some(2) }, Nothing);
    assert!(s.is_closed() && !s.is_reset());
    s.is(Closed, 2, 2, 2);
    // [last_ack_partial_ack_no_challenge_ack]
    let mut s = m.close_wait();
    s.close();
    s.sent(1, true);
    gets!(s, { seq: 2, ack: Some(2) }, Nothing);
    assert_eq!(s.acked(), 1);
    s.is(LastAck, 2, 3, 2);
    // [fin_wait_1_close], [fin_wait_2_close], [closing_close], [time_wait_close], [close_wait_close] and
    // [last_ack_close], then what only `time_wait_over` does, and who is told of a reset
    let all = [
        (m.established(), FinWait1, true), (m.fin_wait_1(), FinWait1, true), (m.fin_wait_2(), FinWait2, true),
        (m.close_wait(), LastAck, true), (m.closing(), Closing, false), (m.last_ack(), LastAck, false),
        (m.time_wait(), TimeWait, false),
    ];
    for (mut s, state, told) in all {
        let before = s.state();
        s.wait_is_over();
        assert_eq!(s.state(), if before == TimeWait { Closed } else { before });
        if before == TimeWait {
            s = m.time_wait();
        }
        let expected = s.out[15].wrapping_sub(m.remote);
        let (mut closed, mut aborted, next) = (s, s, s.out[13].wrapping_sub(m.local));
        closed.close();
        assert_eq!(closed.state(), state);
        // The last RFC has no RST in CLOSING and LAST-ACK, but our FIN may not be out yet.
        assert_eq!(aborted.abort(), if state == TimeWait { Nothing } else { Reset(next) });
        assert_eq!(aborted.state(), Closed);
        gets!(s, { seq: expected, flags: RST }, Nothing);
        assert_eq!((s.state(), s.is_closed(), s.is_reset()), (Closed, true, told));
    }
}

/// A long transfer in both directions: the numbers go around several times.
fn around(m: &Machine) {
    let mut s = m.start(1, 1 << 30, 14, &Segment { seq: 0, ack: None, flags: SYN, scale: Some(14), ..PLAIN }).unwrap();
    gets!(s, { window: 65535 }, Nothing);
    let (mut seq, mut ack) = (1u32, 1u32);
    for round in 0..200_000u32 {
        s.sent(65_000, false);
        ack = ack.wrapping_add(65_000);
        if round % 3 == 0 {
            // The second half comes first.
            gets!(s, { seq: seq.wrapping_add(30_000), len: 30_000, ack: Some(ack), window: 65535 }, Ack);
            assert_eq!((s.part(), s.acked()), ((0, 30_000, 30_000), 65_000));
            gets!(s, { seq: seq, len: 30_000, ack: Some(ack), window: 65535 }, Later);
            s.filled(30_000);
        } else {
            gets!(s, { seq: seq, len: 60_000, ack: Some(ack), window: 65535 }, Later);
            assert_eq!(s.acked(), 65_000);
        }
        seq = seq.wrapping_add(60_000);
        s.freed(60_000);
        assert_eq!((s.send_room(), s.receive_window()), (65535 << 14, 65535 << 14));
    }
    s.is(Established, ack, ack, seq);
}

fn load(local: u32, remote: u32) -> Machine {
    unsafe {
        Machine {
            call: transmute::<*mut c_void, Call>(rattle_function("rattle_state")),
            run: transmute::<*mut c_void, Run>(rattle_function("rattle_state_run")),
            local,
            remote,
        }
    }
}

pub fn test() {
    // smoltcp's own first, and then some where a number wraps, or its sign, within a test.
    let starts = [(10000, -10001i32 as u32), (0, 0), (u32::MAX, u32::MAX), (u32::MAX - 5, i32::MAX as u32 - 3),
        (i32::MAX as u32 - 2, u32::MAX - 40), (1 << 31, 1 << 31)];
    let scenarios = [listening, options, syn_received, syn_sent, established, late, windows, closing, around];
    for (local, remote) in starts {
        let machine = load(local, remote);
        scenarios.iter().for_each(|scenario| scenario(&machine));
    }
    println!("the state machine: {} groups of scenarios with {} pairs of numbers", scenarios.len(), starts.len());
}

pub fn bench() {
    let machine = load(1, 1);
    for (name, len) in [("next text", 1460), ("pure ACK", 0)] {
        let mut s = machine.start(1, 1 << 20, 7, &Segment { seq: 0, ack: None, flags: SYN, scale: Some(7), ..PLAIN }).unwrap();
        gets!(s, {}, Nothing);
        let took = time(100, || {
            let mut fresh = s.connection;
            black_box(unsafe { (machine.run)(&mut fresh, &machine.fields(&PLAIN), len, 10_000) });
        });
        println!("{:24} {:8.1}   without entering Rattle for each", format!("state, {name}"), took / 10_000.0);
    }
}
