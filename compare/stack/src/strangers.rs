// SPDX-License-Identifier: MIT

//! What strangers can't do to us. The security review of December 2026 did each of these to the stack of then, whose proofs
//! had no word against it. The tests are in `RULES`, and `cargo run --release --features frames -- strangers` prints what
//! has no limit yet.

use super::*;

const FIN: u8 = 1;
const HOST: [u8; 4] = [10, 0, 0, 1];

/// A segment with RFC 7323's timestamps, or without.
fn stamped(from: &[u8], from_port: u16, port: u16, numbers: [u32; 2], flags: u8, times: Option<[u32; 2]>, text: &[u8]) -> Vec<u8> {
    let mut head = [from_port, port].map(u16::to_be_bytes).concat();
    head.extend(numbers.map(u32::to_be_bytes).concat());
    let options = times.map_or(vec![], |t| [&[1, 1, 8, 10][..], &t.map(u32::to_be_bytes).concat()].concat());
    head.extend([0x50 + options.len() as u8 / 4 * 16, flags, 0x10, 0, 0, 0, 0, 0]);
    head.extend(options);
    ip(from, &HOST, 6, &[], &sealed(from, &HOST, 6, [&head, text].concat(), 16))
}

fn read(host: &mut Host, i: usize) -> Vec<u8> {
    let mut out = vec![0; 4096];
    let len = unsafe { (host.calls.read)(host.it, i, out.as_mut_ptr(), out.len()) };
    out.truncate(len);
    out
}

fn connect(host: &mut Host, now: u64, to: &[u8], port: u16) -> usize {
    unsafe { (host.calls.connect)(host.it, now, to.as_ptr(), 4, port, 80, 7) }
}

/// One segment without an ACK, somewhere before RCV.NXT, moved TS.Recent, and the peer's own segments were old from then on
/// (CVE-2005-0356).
fn paws(calls: Calls, bad: Option<u8>) -> (String, u32) {
    let peer = [10, 0, 0, 2];
    let mut host = listening(calls, 4);
    let mut now = 1;
    host.receive(now, 77, &stamped(&peer, 1000, 80, [5, 0], SYN, Some([1000, 0]), b""));
    drain(&mut host, now);
    host.receive(now, 77, &stamped(&peer, 1000, 80, [6, 78], ACK, Some([1000, 0]), b"one"));
    drain(&mut host, now);
    read(&mut host, 0);
    if let Some(flags) = bad {
        // 1000 bytes, so any of 1000 sequence numbers would do. The ACK, if any, is wrong.
        let seq = 9u32.wrapping_sub(500);
        host.receive(now, 77, &stamped(&peer, 1000, 80, [seq, 0x7654_3210], flags, Some([1000 + (1 << 30), 0]), &[b'x'; 1000]));
        drain(&mut host, now);
        assert!(read(&mut host, 0).is_empty(), "nothing of it is delivered");
    }
    // The peer sends its next text again and again for a day.
    let mut got = vec![];
    for k in 0..1440u32 {
        pass(&mut host, &mut now, 60_000);
        host.receive(now, 77, &stamped(&peer, 1000, 80, [9, 78], ACK, Some([1000 + k * 60_000, 0]), b"two"));
        got.extend(read(&mut host, 0));
    }
    (String::from_utf8(got).unwrap(), host.state(0))
}

/// PAWS (RFC 7323, 5.3) says that a segment is rejected first, and only then may its timestamp be recorded.
fn test_dropped_leaves_nothing(calls: Calls) {
    for flags in [None, Some(0), Some(ACK), Some(ACK | FIN), Some(FIN), Some(SYN), Some(SYN | ACK), Some(RST), Some(RST | ACK)] {
        assert_eq!(paws(calls, flags), ("two".into(), 2), "after a forged segment with the flags {flags:?}");
        // The same before the handshake is over, when a wrong ACK gets a RST.
        let peer = [10, 0, 0, 2];
        let mut host = listening(calls, 1);
        host.receive(1, 77, &stamped(&peer, 1000, 80, [5, 0], SYN, Some([1000, 0]), b""));
        drain(&mut host, 1);
        if let Some(flags) = flags {
            let seq = 6u32.wrapping_sub(500);
            host.receive(2, 77, &stamped(&peer, 1000, 80, [seq, 0x7654_3210], flags, Some([1000 + (1 << 30), 0]), &[b'x'; 1000]));
            drain(&mut host, 2);
        }
        host.receive(3, 77, &stamped(&peer, 1000, 80, [6, 78], ACK, Some([1001, 0]), b"one"));
        assert_eq!((host.state(0), read(&mut host, 0)), (2, b"one".to_vec()), "SYN-RECEIVED, and then the flags {flags:?}");
    }
}

pub const RULES: &[(&str, fn(Calls))] = &[
    ("a segment that is dropped leaves nothing behind", test_dropped_leaves_nothing),
    ("connect finds a place in a SYN flood", test_connect_in_flood),
    ("SYN-ACKs to one address come to an end", test_syn_acks_end),
    ("what we make up is random", test_random),
    ("TIME-WAIT gives way", test_time_wait_gives_way),
    ("a RST doesn't tell of others' connections", test_rst_tells_nothing),
    ("a window that opens and shuts holds no connection", test_window_play),
    ("old segments draw few ACKs", test_repeats_have_a_limit),
    ("somebody else's SYN ends no connect", test_forged_syn_ends_no_connect),
    ("somebody else's RST ends no connect", test_forged_rst_ends_no_connect),
    ("what was written before the peer's answer goes out after close", test_close_before_the_answer),
    ("a peer hears of an abort in every state but TIME-WAIT", test_abort_is_told),
    ("two that connect to each other get one connection", test_simultaneous_open),
    ("thousands of places give way in their order", test_order_of_places),
    ("thousands of timers are served in time in a flood", test_timers_in_flood),
    ("thousands of timers that are due at once each get a turn", test_timers_at_once),
    ("a packet costs no more with thousands of connections", test_costs_stay),
    ("a released connection has all of its time", test_release_has_time),
    ("a host is woken once at most for each timer that was set", test_wakes_are_few),
];

/// SYNs from invented addresses take all places. We can still connect: the oldest of them gives way, as it does for the next
/// SYN. And no SYN takes the place of ours.
fn test_connect_in_flood(calls: Calls) {
    let mut host = listening(calls, 64);
    let syn = |host: &mut Host, now, a: u8, b| host.receive(now, 77, &segment(&[10, 9, a, b], 1000, &HOST, 80, [5, 0], SYN, b""));
    let taken: Vec<usize> = (0..64).map(|i| syn(&mut host, 1 + u64::from(i), 0, i) - BEGAN).collect();
    let ours: Vec<usize> = (0..10).map(|k| connect(&mut host, 100, &[10, 0, 0, 2], 50_000 + k)).collect();
    assert_eq!(ours, taken[..10], "connections in the places of the oldest SYNs");
    for k in 0..200u8 {
        assert!(!ours.contains(&(syn(&mut host, 200 + u64::from(k), 1, k) - BEGAN)));
    }
    assert_eq!(ours.iter().map(|&i| host.state(i)).collect::<Vec<_>>(), [0; 10], "SYN-SENT");
    // Those are the application's, so nobody takes them, and then there is no place.
    let more = (10..80).take_while(|&k| connect(&mut host, 500, &[10, 0, 0, 2], 50_000 + k) != NONE).count();
    assert_eq!(more, 54);
    assert_eq!(syn(&mut host, 501, 2, 0), 7, "a SYN when all places are the application's");
}

/// RFC 9293, 3.8.3, MUST-23 gives a handshake 3 minutes at least. A SYN from a forged address got SYN-ACKs there for ever,
/// 1445 in a day. Our own SYNs go on, as without a user timeout all does.
fn test_syn_acks_end(calls: Calls) {
    let mut host = listening(calls, 4);
    let mut now = 1;
    host.receive(now, 77, &segment(&[10, 9, 9, 9], 1000, &HOST, 80, [5, 0], SYN, b""));
    let mut at = Vec::new();
    while now < 24 * 3600 * 1_000_000 {
        at.extend(drain(&mut host, now).iter().map(|p| (now / 1_000_000, inside(p)[13])));
        if now < 180_000_000 {
            assert_eq!(host.state(0), 1, "SYN-RECEIVED for 3 minutes");
        }
        now = unsafe { (calls.deadline)(host.it) }.max(now + 1);
    }
    let last = at.pop().unwrap();
    assert_eq!(at, [0, 1, 3, 7, 15, 31, 63, 123].map(|t| (t, SYN | ACK)));
    assert_eq!((last.0, last.1 & RST), (180, RST), "and one RST, for a peer whose ACK was lost");
    assert_eq!(host.state(0), 99);
    let mut now = 1;
    let ours = connect(&mut host, now, &[10, 0, 0, 2], 50_000);
    pass(&mut host, &mut now, 24 * 3600 * 1000);
    assert_eq!(host.state(ours), 0, "SYN-SENT");
}

/// The client `from` connects, and we end the connection first, or the client does, which then never answers our FIN.
fn opens_and_ends(host: &mut Host, now: u64, from: &[u8], port: u16, first: bool, is_released: bool) -> usize {
    let got = host.receive(now, 77, &segment(from, port, &HOST, 80, [5, 0], SYN, b""));
    assert_ne!(got & BEGAN, 0, "a SYN finds no place: {got}");
    let i = got - BEGAN;
    drain(host, now);
    host.receive(now, 77, &segment(from, port, &HOST, 80, [6, 78], ACK, b"GET"));
    if !first {
        host.receive(now, 77, &segment(from, port, &HOST, 80, [9, 78], ACK | FIN, b""));
    }
    if is_released {
        unsafe { (host.calls.release)(host.it, now, i, 60_000_000) };
    } else {
        unsafe { (host.calls.end)(host.it, i, 0) };
    }
    drain(host, now);
    if first {
        host.receive(now, 77, &segment(from, port, &HOST, 80, [9, 79], ACK | FIN, b""));
        drain(host, now);
    }
    i
}

/// The first sequence number, the first timestamp and the port come of the caller's random numbers, each of bits of its own.
fn test_random(calls: Calls) {
    let peer = [10, 0, 0, 2];
    let seen = |packet: &[u8]| {
        let segment = inside(packet);
        let options = &segment[20..usize::from(segment[12] / 16) * 4];
        let at = options.windows(2).position(|w| w == [8, 10]).expect("timestamps");
        [&segment[4..8], &options[at + 2..at + 6]].map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    };
    for random in [0, 1, 1 << 31, 1 << 32, 1 << 63, 0x0123_4567_89ab_cdef, u64::MAX] {
        let mut host = listening(calls, 2);
        let syn = stamped(&peer, 1000, 80, [5, 0], SYN, Some([1000, 0]), b"");
        assert_eq!(host.receive(0, random, &syn), BEGAN);
        let i = unsafe { (calls.connect)(host.it, 0, peer.as_ptr(), 4, 50_000, 80, random) };
        assert_eq!(i, 1);
        let sent = drain(&mut host, 0);
        assert_eq!(sent.iter().map(|p| seen(p)).collect::<Vec<_>>(), [[random as u32, (random >> 32) as u32]; 2]);
        for to in [&peer[..], &[]] {
            let port = unsafe { (calls.port)(host.it, to.as_ptr(), to.len(), 81, random) };
            assert_eq!(u64::from(port), 49152 + random % 16384);
        }
    }
}

/// RFC 9293, 3.6.1 has whoever ends first wait. One client that ends many connections had all others wait too.
fn test_time_wait_gives_way(calls: Calls) {
    let mut host = listening(calls, 8);
    let client = [10, 0, 0, 2];
    // Which of the free places comes first isn't promised. `first`, `ours` and `later` are in TIME-WAIT, and `ours` is still the
    // application's. `waits` waits for the client's ACK, and `opens` is half-open.
    let first = opens_and_ends(&mut host, 10, &client, 1000, true, true);
    let ours = opens_and_ends(&mut host, 5, &client, 1001, true, false);
    let later = opens_and_ends(&mut host, 20, &client, 1002, true, true);
    let waits = opens_and_ends(&mut host, 30, &client, 1003, false, true);
    let opens = host.receive(1, 77, &segment(&client, 1004, &HOST, 80, [5, 0], SYN, b"")) - BEGAN;
    let taken = [first, ours, later, waits, opens];
    assert_eq!(taken.map(|i| host.state(i)), [8, 8, 8, 7, 1]);
    let mut n = 0;
    let mut syn = |host: &mut Host| {
        n += 1;
        host.receive(100, 77, &segment(&[10, 0, 0, 3], n, &HOST, 80, [5, 0], SYN, b""))
    };
    let mut all: Vec<usize> = [(); 3].map(|_| syn(&mut host) - BEGAN).into_iter().chain(taken).collect();
    all.sort();
    assert_eq!(all, [0, 1, 2, 3, 4, 5, 6, 7], "free places first");
    assert_eq!(syn(&mut host), BEGAN + first, "then the one that has been longest in TIME-WAIT");
    assert_eq!(connect(&mut host, 101, &client, 50_000), later, "for our own connections too");
    assert_eq!(syn(&mut host), BEGAN + opens, "then the oldest half-open one");
    for _ in 0..100 {
        let got = syn(&mut host);
        assert!(got & BEGAN != 0 && ![ours, later, waits].contains(&(got - BEGAN)), "{got}");
    }
    assert_eq!([ours, later, waits].map(|i| host.state(i)), [8, 0, 7]);
    let mut text = [0; 9];
    assert_eq!(unsafe { (calls.read)(host.it, ours, text.as_mut_ptr(), 9) }, 3, "what the application has yet to read");
    // A client in a hurry gets all the connections that it wants, and so does everybody else.
    let mut host = listening(calls, 8);
    for k in 0..1000 {
        opens_and_ends(&mut host, 100 * u64::from(k) + 1, &client, 1000 + k, true, true);
    }
    assert_ne!(host.receive(100_001, 77, &segment(&[10, 0, 0, 3], 1, &HOST, 80, [5, 0], SYN, b"")) & BEGAN, 0);
}

/// Off path. A stranger's RST for a segment to a closed port doesn't show what became of the segments that he forged
/// around it. If it did, he found the ports of others' connections.
fn test_rst_tells_nothing(calls: Calls) {
    let (peer, attacker) = ([10, 0, 0, 2], [10, 9, 9, 9]);
    let mut host = listening(calls, 4);
    host.receive(1, 77, &segment(&peer, 50_123, &HOST, 80, [5, 0], SYN, b""));
    drain(&mut host, 1);
    host.receive(1, 77, &segment(&peer, 50_123, &HOST, 80, [6, 78], ACK, b""));
    drain(&mut host, 1);
    let mut now = 1;
    let mut gets = |port: u16, before: usize, after: usize, text: &[u8]| {
        now += 1_000_000;
        let forged = segment(&peer, port, &HOST, 80, [0x4000_0000, 0x4000_0000], ACK, text);
        (0..before).for_each(|_| _ = host.receive(now, 77, &forged));
        host.receive(now, 77, &segment(&attacker, 9, &HOST, 81, [5, 6], ACK, b""));
        (0..after).for_each(|_| _ = host.receive(now, 77, &forged));
        drain(&mut host, now).iter().filter(|p| p[16..20] == attacker).count()
    };
    for text in [&[][..], &[7; 1000], &[7; 5000]] {
        for (before, after) in [0, 1, 2, 40].into_iter().flat_map(|b| (0..70).map(move |a| (b, a))) {
            let [open, closed] = [50_123, 50_124].map(|port| gets(port, before, after, text));
            assert_eq!(open, closed, "{before} before, {after} after, {} bytes", text.len());
            assert_eq!(open, usize::from(after < 32), "{before} before, {after} after, {} bytes", text.len());
        }
    }
}

/// An ACK of the SYN-ACK and of nothing else, with this window.
fn with_window(from: &[u8], window: u16) -> Vec<u8> {
    let mut head = [1000u16, 80].map(u16::to_be_bytes).concat();
    head.extend([6u32, 78].map(u32::to_be_bytes).concat());
    head.extend([0x50, ACK]);
    head.extend(window.to_be_bytes());
    head.extend([0; 4]);
    ip(from, &HOST, 6, &[], &sealed(from, &HOST, 6, head, 16))
}

/// 64 clients take all places with a user timeout of a minute, and never acknowledge the text that we send them. Every
/// `every` microseconds each sends one ACK, with these windows in turn. Gives after how many minutes another client gets a
/// place, if that is within 6 hours.
fn holds(calls: Calls, windows: [u16; 2], every: u64) -> Option<u64> {
    let mut host = listening_with(calls, 64, 60_000_000);
    let clients: Vec<[u8; 4]> = (0..64).map(|k| [10, 5, 5, k]).collect();
    for (k, client) in clients.iter().enumerate() {
        host.receive(1, 77, &segment(client, 1000, &HOST, 80, [5, 0], SYN, b""));
        drain(&mut host, 1);
        host.receive(1, 77, &with_window(client, windows[0]));
        unsafe { (calls.write)(host.it, k, [7u8; 1000].as_ptr(), 1000) };
    }
    let (mut now, mut next, mut turn) = (1, every, 0);
    for minute in 0..360 {
        while now < minute * 60_000_000 {
            if now >= next {
                (turn, next) = (turn + 1, next + every);
                clients.iter().for_each(|client| _ = host.receive(now, 77, &with_window(client, windows[turn % 2])));
            }
            drain(&mut host, now);
            loop {
                let i = unsafe { (calls.ended)(host.it) };
                if i == NONE { break }
                unsafe { (calls.release)(host.it, now, i % 65536, 60_000_000) };
            }
            now = unsafe { (calls.deadline)(host.it) }.min(next).clamp(now + 1, minute * 60_000_000);
        }
        if host.receive(now, 77, &segment(&[10, 0, 0, 3], 1, &HOST, 80, [5, 0], SYN, b"")) & BEGAN != 0 {
            return Some(minute);
        }
        drain(&mut host, now);
    }
    None
}

/// Whoever takes nothing can't hold a connection beyond the user timeout with a window that opens and shuts.
fn test_window_play(calls: Calls) {
    for every in [100_000, 700_000, 5_000_000, 50_000_000, u64::MAX] {
        for windows in [[4096, 0], [0, 4096], [1, 0], [0, 1], [4096, 4096]] {
            let got = holds(calls, windows, every);
            // The first window may have been 0 for one turn.
            assert!(got.is_some_and(|minutes| minutes <= 3), "windows {windows:?} every {every} us: {got:?}");
        }
    }
    // RFC 9293, 3.8.6.1, MUST-37: as long as a window of 0 is told again and again, the connection stays.
    assert_eq!(holds(calls, [0, 0], 50_000_000), None);
    assert_eq!(holds(calls, [0, 0], u64::MAX), Some(2), "but not if the probes get no answer");
    // Nor does it stop retransmission.
    for every in [10_000, 900_000, 5_000_000, 55_000_000] {
        let mut host = listening(calls, 4);
        let client = [10, 5, 5, 1];
        host.receive(1, 77, &segment(&client, 1000, &HOST, 80, [5, 0], SYN, b""));
        drain(&mut host, 1);
        host.receive(1, 77, &with_window(&client, 4096));
        unsafe { (calls.write)(host.it, 0, [7u8; 1000].as_ptr(), 1000) };
        let (mut now, mut sent) = (1, 0);
        for turn in 0..3600_000_000 / every {
            pass_until(&mut host, &mut now, turn * every, &mut sent);
            host.receive(now, 77, &with_window(&client, if turn % 2 == 0 { 0 } else { 4096 }));
        }
        assert!(sent >= 55, "windows that change every {every} us: {sent} segments with text in an hour");
    }
}

/// Lets time pass until `end`, and counts the segments with text.
fn pass_until(host: &mut Host, now: &mut u64, end: u64, sent: &mut u32) {
    while *now < end {
        *sent += drain(host, *now).iter().filter(|p| p.len() > 40).count() as u32;
        *now = unsafe { (host.calls.deadline)(host.it) }.clamp(*now + 1, end);
    }
}

/// Old text draws an ACK, for ours may have been lost, but not one for each segment.
fn test_repeats_have_a_limit(calls: Calls) {
    let client = [10, 0, 0, 2];
    let mut host = listening(calls, 4);
    let text = |seq: u32, text: &[u8]| segment(&client, 1000, &HOST, 80, [seq, 78], ACK, text);
    host.receive(1, 77, &segment(&client, 1000, &HOST, 80, [5, 0], SYN, b""));
    drain(&mut host, 1);
    host.receive(1, 77, &text(6, b"text"));
    let mut now = 1;
    pass(&mut host, &mut now, 1000);
    // The peer never gets our ACK, and sends the text again after each RTO, of 200 ms and more.
    for ms in [200, 200, 200, 200, 200, 200, 400, 800] {
        pass(&mut host, &mut now, ms);
        host.receive(now, 77, &text(6, b"text"));
        let sent = drain(&mut host, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(inside(&sent[0])[8..12], [0, 0, 0, 10]);
    }
    // A flood, all at once and then in a minute.
    pass(&mut host, &mut now, 2000);
    let flood = |host: &mut Host, now| {
        host.receive(now, 77, &text(1_000_000_007u32.wrapping_mul(now as u32) | 1 << 31, b"x"));
        host.receive(now, 77, &text(6, b"text"));
        drain(host, now).len()
    };
    // Two that come at once share an ACK.
    let sent: usize = (0..500).map(|_| flood(&mut host, now)).sum();
    assert!((5..=10).contains(&sent), "{sent} ACKs at once");
    pass(&mut host, &mut now, 2000);
    let sent: usize = (0..60_000).map(|_| { now += 1000; flood(&mut host, now) }).sum();
    assert!((290..=610).contains(&sent), "{sent} ACKs in a minute");
    // New text has its ACK as ever.
    now += 1;
    host.receive(now, 77, &text(10, b"more"));
    pass(&mut host, &mut now, 1);
    assert_eq!(read(&mut host, 0), b"textmore");
}

/// The `n`th of many clients.
fn client(n: usize) -> [u8; 4] {
    [10, 1 + (n >> 16) as u8, (n >> 8) as u8, n as u8]
}

/// How soon a place goes to another, by RFC 9293 and README: a free one first, then the one that has been longest in
/// TIME-WAIT, and then the half-open one that began first.
#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
enum Place {
    Free,
    Waits(u64),
    Opens(u64),
    Held,
}

fn test_order_of_places(calls: Calls) {
    const COUNT: usize = 4096;
    let mut host = Host::new(calls, &HOST, 1500, [1, 4, 256, COUNT, 256, 1]);
    unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) };
    let mut places = vec![Place::Free; COUNT];
    let mut random = Random(5);
    let mut late = 0;
    for n in 0..5 * COUNT {
        // Each at a time of its own, but not in order.
        let now = 1 + n as u64 * 2 + random.next() % 20 * (2 * 5 * COUNT as u64);
        let least = places.iter().copied().fold(Place::Held, |a, b| if b < a { b } else { a });
        let got = match random.next() % 8 {
            0 if n < 3 * COUNT => {
                let i = opens_and_ends(&mut host, now, &client(n), 1000, true, true);
                (i, Place::Waits(now))
            }
            1 if n < 3 * COUNT && n % 4 == 0 => {
                let i = connect(&mut host, now, &client(n), 50_000);
                (i, Place::Held)
            }
            _ => {
                let got = host.receive(now, 77, &segment(&client(n), 1000, &HOST, 80, [5, 0], SYN, b""));
                assert_ne!(got & BEGAN, 0, "SYN {n} finds no place: {got}");
                drain(&mut host, now);
                (got - BEGAN, Place::Opens(now))
            }
        };
        assert_eq!(places[got.0], least, "the place of connection {n}");
        late += usize::from(matches!(least, Place::Opens(_)));
        places[got.0] = got.1;
    }
    assert!(late > COUNT, "half-open ones had to give way");
}

/// Half-open connections that began at times of their own, whose SYN-ACKs have to be sent again after a second.
fn half_open(calls: Calls, count: usize, apart: u64) -> Host {
    let mut host = Host::new(calls, &HOST, 1500, [1, 4, 256, count, 256, 1]);
    unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) };
    for n in 0..count {
        let now = 1 + n as u64 * apart;
        assert_ne!(host.receive(now, 77, &segment(&client(n), 1000, &HOST, 80, [5, 0], SYN, b"")) & BEGAN, 0);
        assert_eq!(drain(&mut host, now).len(), 1);
    }
    host
}

fn is_syn_ack(packet: &[u8]) -> bool {
    inside(packet)[13] == SYN | ACK
}

/// Each SYN-ACK goes out at its time and none before, in the order of their times, while strangers' packets draw a RST each.
fn test_timers_in_flood(calls: Calls) {
    const COUNT: usize = 4096;
    let mut host = half_open(calls, COUNT, 20);
    let mut sent = 0;
    for step in 0..COUNT as u64 + 2 {
        let now = 1_000_001 + step * 20;
        for k in 0..2 {
            host.receive(now, 77, &segment(&client(100_000 + k), 1000, &HOST, 81, [5, 0], SYN, b""));
        }
        for packet in drain(&mut host, now).iter().filter(|p| is_syn_ack(p)) {
            assert_eq!(packet[16..20], client(sent), "the next in time");
            assert_eq!(sent as u64, step, "at {now}");
            sent += 1;
        }
    }
    assert_eq!(sent, COUNT);
}

/// After a pause all are due at once. Then each has its turn within as many packets as there are connections.
fn test_timers_at_once(calls: Calls) {
    const COUNT: usize = 4096;
    let mut host = half_open(calls, COUNT, 20);
    let mut seen = vec![0; COUNT];
    for _ in 0..COUNT {
        let packet = host.transmit(1_500_000).expect("a SYN-ACK that is due");
        assert!(is_syn_ack(&packet));
        seen[usize::from(packet[18]) * 256 + usize::from(packet[19])] += 1;
    }
    assert!(seen.iter().all(|&n| n == 1), "each once");
    assert_eq!(host.transmit(1_500_000), None);
    let next = unsafe { (calls.deadline)(host.it) };
    assert!(next > 1_500_000 && next <= 3_500_000, "{next}");
}

/// Looking through all of 16384 places took some hundred times as long as through 64. A cache miss or two is fine.
fn test_costs_stay(calls: Calls) {
    let best = |count| (0..3).map(|_| costs(calls, count)).fold([f64::MAX; 3], |a, b| [a[0].min(b[0]), a[1].min(b[1]), a[2].min(b[2])]);
    let (few, many) = (best(64), best(16384));
    for (what, few, many) in [("a SYN", few[1], many[1]), ("a segment", few[2], many[2])] {
        assert!(many < few * 12.0 + 1000.0, "{what} takes {few:.0} ns with 64 connections and {many:.0} ns with 16384");
    }
}

/// After `release` the text still goes out, again and again if it is lost, and nobody gets the place. When the time is over,
/// and not before, the connection is aborted.
fn test_release_has_time(calls: Calls) {
    let mut host = listening(calls, 4);
    let i = host.receive(1, 77, &segment(&[10, 0, 0, 2], 1000, &HOST, 80, [5, 0], SYN, b"")) - BEGAN;
    drain(&mut host, 1);
    host.receive(1, 77, &segment(&[10, 0, 0, 2], 1000, &HOST, 80, [6, 78], ACK, b""));
    assert_eq!(unsafe { (calls.write)(host.it, i, b"last words".as_ptr(), 10) }, 10);
    let (from, end) = (1_000, 1_000 + 20_000_000);
    // The last look is one microsecond before the end.
    unsafe { (calls.release)(host.it, from, i, 20_000_000) };
    let (mut now, mut texts, mut n) = (from, 0, 0);
    while now < end {
        now = now.min(end - 1);
        for packet in drain(&mut host, now) {
            texts += usize::from(packet.ends_with(b"last words"));
            assert_eq!(inside(&packet)[13] & RST, 0, "at {now}");
        }
        for _ in 0..8 {
            n += 1;
            let got = host.receive(now, 77, &segment(&client(n), 1000, &HOST, 80, [5, 0], SYN, b""));
            assert_ne!(got & BEGAN, 0);
            assert_ne!(got - BEGAN, i, "at {now}");
        }
        assert_ne!(host.state(i), 99, "at {now}");
        now = if now == end - 1 { end } else { now + 9_999 };
    }
    assert!(texts >= 4, "{texts}");
    let resets = drain(&mut host, end).iter().filter(|p| p[16..20] == [10, 0, 0, 2] && inside(p)[13] & RST != 0).count();
    assert_eq!((resets, host.state(i)), (1, 99));
}

/// A deadline may be early, since a timer that is set anew most often moves on. But each time that one is set can wake the host
/// only once, and with nothing to send the next deadline is later than now.
fn test_wakes_are_few(calls: Calls) {
    let count = 1000;
    let mut host = half_open(calls, count, 1);
    let (mut set, mut now) = (count, 1000);
    for round in 0..20u32 {
        for k in 0..count {
            now += 7;
            let bytes = segment(&client(k), 1000, &HOST, 80, [6 + round, 78], ACK, b"x");
            let i = host.receive(now, 77, &bytes) & 0xffff;
            unsafe { (calls.write)(host.it, i, b"y".as_ptr(), 1) };
            set += 2 + drain(&mut host, now).len();
        }
    }
    let (end, mut wakes, mut empty) = (now + 30_000_000, 0, 0);
    loop {
        let next = unsafe { (calls.deadline)(host.it) };
        assert!(next > now, "{next} at {now}");
        if next > end {
            break;
        }
        now = next;
        let sent = drain(&mut host, now).len();
        set += sent;
        wakes += 1;
        empty += usize::from(sent == 0);
    }
    assert!(wakes >= count, "each of them sends its text again");
    assert!(empty <= set, "{empty} of {wakes} times the host was woken for nothing, after {set} segments and calls");
    println!("deadlines: {wakes} in 30 s with {count} connections, and {empty} of them for nothing");
}

/// What one SYN costs, in ns, when each takes the oldest half-open place, and one segment of an established connection.
fn costs(calls: Calls, count: usize) -> [f64; 3] {
    let mut host = Host::new(calls, &HOST, 1500, [1, 4, 4096, count, 64, 1]);
    unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) };
    let from = |n: usize| [10, 1 + (n >> 16) as u8, (n >> 8) as u8, n as u8];
    let mut n = 0;
    let mut syn = |host: &mut Host, now: u64| {
        n += 1;
        host.receive(now, 77, &segment(&from(n), 1000, &HOST, 80, [5, 0], SYN, b""));
        host.transmit(now);
    };
    (0..count).for_each(|k| syn(&mut host, 1 + k as u64));
    let rounds = 2000;
    let start = std::time::Instant::now();
    (0..rounds).for_each(|k| syn(&mut host, 1 + (count + k) as u64));
    let syns = start.elapsed().as_nanos() as f64 / rounds as f64;
    // The same work for packets that are for nobody.
    let start = std::time::Instant::now();
    for k in 0..rounds {
        host.receive(2, 77, &segment(&from(k), 1000, &HOST, 81, [5, 0], SYN, b""));
        host.transmit(2);
    }
    let others = start.elapsed().as_nanos() as f64 / rounds as f64;
    // Established ones, one byte in each: every delayed ACK has a time of its own.
    let mut host = Host::new(calls, &HOST, 1500, [1, 4, 4096, count, 64, 1]);
    unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) };
    for k in 0..count {
        host.receive(1, 77, &segment(&from(k), 1000, &HOST, 80, [5, 0], SYN, b""));
        drain(&mut host, 1);
        host.receive(1, 77, &segment(&from(k), 1000, &HOST, 80, [6, 78], ACK, b""));
        drain(&mut host, 1);
    }
    let start = std::time::Instant::now();
    for k in 0..rounds {
        let now = 1000 + 20 * k as u64;
        let (who, seq) = (k % count, 6 + (k / count) as u32);
        host.receive(now, 77, &segment(&from(who), 1000, &HOST, 80, [seq, 78], ACK, b"x"));
        host.transmit(now);
    }
    [others, syns, start.elapsed().as_nanos() as f64 / rounds as f64]
}

/// Whether a client with this round trip in microseconds gets a connection, while SYNs from invented addresses come this often.
fn connects_in_flood(calls: Calls, trip: u64, rate: u64) -> bool {
    let mut host = listening(calls, 64);
    let (mut random, client) = (Random(1), [10, 0, 0, 2]);
    let mut n = 0u32;
    for attempt in 0..50u16 {
        host.receive(u64::from(n) * 1_000_000 / rate + 1, 77, &segment(&client, 1000 + attempt, &HOST, 80, [5, 0], SYN, b""));
        for _ in 0..rate * trip / 1_000_000 {
            n += 1;
            let r = random.next().to_be_bytes();
            let now = u64::from(n) * 1_000_000 / rate + 1;
            host.receive(now, 77, &segment(&[11, r[0], r[1], r[2]], 1000, &HOST, 80, [5, 0], SYN, b""));
            host.transmit(now);
        }
        let now = u64::from(n) * 1_000_000 / rate + 1;
        host.receive(now, 77, &segment(&client, 1000 + attempt, &HOST, 80, [6, 78], ACK, b""));
        if (0..64).any(|i| host.state(i) == 2) {
            return true;
        }
        drain(&mut host, now);
    }
    false
}

/// Off path. While we connect, one SYN with the server's address and any sequence number began a simultaneous open with
/// nobody. Then the server's answer was refused, since it has another number, and so was all later.
fn test_forged_syn_ends_no_connect(calls: Calls) {
    let (server, us) = ([10, 0, 0, 2], [10, 0, 0, 3]);
    for is_attacked in [false, true] {
        let mut other = Host::new(calls, &server, 1500, [1, 4, 4096, 4, 4096, 1]);
        assert_eq!(unsafe { (calls.listen)(other.it, 0, std::ptr::null(), 0, 80) }, 0);
        let mut host = Host::new(calls, &us, 1500, [1, 4, 4096, 4, 4096, 1]);
        let i = connect(&mut host, 1, &server, 50_000);
        assert_eq!(unsafe { (calls.write)(host.it, i, b"early".as_ptr(), 5) }, 5);
        let syn = drain(&mut host, 1);
        if is_attacked {
            for sequence in [0x1234_5678, 0x9234_5678, 0] {
                host.receive(2, 77, &segment(&server, 80, &us, 50_000, [sequence, 0], SYN, b""));
            }
        }
        for now in (10..200_000).step_by(1000) {
            for packet in if now == 10 { syn.clone() } else { drain(&mut host, now) } {
                other.receive(now, 99, &packet);
            }
            for packet in drain(&mut other, now) {
                host.receive(now, 77, &packet);
            }
        }
        assert_eq!((host.state(i), other.state(0)), (2, 2), "forged SYNs: {is_attacked}");
        let mut got = [0; 9];
        assert_eq!(unsafe { (calls.read)(other.it, 0, got.as_mut_ptr(), 9) }, 5);
        assert_eq!(&got[..5], b"early");
        // The options are those of the server's SYN. The forged one had none.
        assert_eq!(unsafe { (calls.write)(host.it, i, b"later".as_ptr(), 5) }, 5);
        let sent = drain(&mut host, 200_000);
        assert_eq!((sent.len(), sent[0].len()), (1, 20 + 32 + 5), "timestamps");
        other.receive(200_000, 99, &sent[0]);
        for packet in drain(&mut other, 220_000) {
            host.receive(220_000, 77, &packet);
        }
        // The size of a segment is the real server's too: 536 without an option.
        assert_eq!(unsafe { (calls.write)(host.it, i, [7; 2896].as_ptr(), 2896) }, 2896);
        let sent = drain(&mut host, 220_000);
        assert_eq!(sent.iter().map(|packet| packet.len()).collect::<Vec<_>>(), [1500, 1500], "MSS");
        // So is SACK: we tell of text behind a gap.
        for turn in 0..2 {
            assert_eq!(unsafe { (calls.write)(other.it, 0, [7; 1448].as_ptr(), 1448) }, 1448);
            let text = drain(&mut other, 220_001 + turn);
            assert_eq!(text.len(), 1);
            if turn == 1 {
                host.receive(220_010, 77, &text[0]);
            }
        }
        let told = drain(&mut host, 220_010);
        assert_eq!((told.len(), told[0].len(), told[0][20 + 20 + 12 + 2..][..2].to_vec()), (1, 20 + 32 + 12, vec![5, 10]), "SACK");
    }
}

/// A segment with a timestamp option that is too short.
fn malformed(from: &[u8], from_port: u16, to: &[u8], port: u16, numbers: [u32; 2], flags: u8) -> Vec<u8> {
    let mut head = [from_port, port].map(u16::to_be_bytes).concat();
    head.extend(numbers.map(u32::to_be_bytes).concat());
    head.extend([0x60, flags, 0x10, 0, 0, 0, 0, 0, 8, 3, 0, 1]);
    ip(from, to, 6, &[], &sealed(from, to, 6, head, 16))
}

/// The SYN's sender knows the next number too, so what has only that ends no attempt of ours. A server that refuses us or is
/// gone still does, and so does time. Our own SYNs go out when they would have, and the attempt goes on for no longer. What is
/// forged gets a packet of ours for each of its own, and no more.
fn test_forged_rst_ends_no_connect(calls: Calls) {
    let (server, us) = ([10, 0, 0, 2], [10, 0, 0, 3]);
    let new = |own: &[u8]| Host::new(calls, own, 1500, [1, 4, 4096, 4, 4096, 1]);
    let enders = [
        segment(&server, 80, &us, 50_000, [8, 0], RST, b""),
        segment(&server, 80, &us, 50_000, [8, 1234], RST + ACK, b""),
        malformed(&server, 80, &us, 50_000, [8, 0], 0),
        malformed(&server, 80, &us, 50_000, [8, 1234], ACK),
    ];
    let forged = segment(&server, 80, &us, 50_000, [7, 0], SYN, b"");
    for ender in &enders {
        let (mut other, mut host) = (new(&server), new(&us));
        assert_eq!(unsafe { (calls.listen)(other.it, 0, std::ptr::null(), 0, 80) }, 0);
        let i = connect(&mut host, 1, &server, 50_000);
        let syn = drain(&mut host, 1);
        for now in 2..5 {
            host.receive(now, 77, &forged);
            drain(&mut host, now);
            host.receive(now, 77, ender);
            drain(&mut host, now);
        }
        other.receive(10, 99, &syn[0]);
        for packet in drain(&mut other, 10) {
            host.receive(10, 77, &packet);
        }
        assert_eq!(host.state(i), 2, "the server's own answer counts");
    }
    // Our own SYN is lost. The listener answers our SYN-ACK with a RST, and then our next SYN. A host that doesn't listen
    // refuses that.
    for listens in [true, false] {
        let (mut other, mut host) = (new(&server), new(&us));
        if listens {
            assert_eq!(unsafe { (calls.listen)(other.it, 0, std::ptr::null(), 0, 80) }, 0);
        }
        let i = connect(&mut host, 1, &server, 50_000);
        assert_eq!(drain(&mut host, 1).len(), 1);
        host.receive(2, 77, &forged);
        for now in (10..3_000_000).step_by(10_000) {
            for packet in drain(&mut host, now) {
                other.receive(now, 99, &packet);
            }
            for packet in drain(&mut other, now) {
                host.receive(now, 77, &packet);
            }
        }
        assert_eq!(host.state(i), if listens { 2 } else { 9 }, "the server listens: {listens}");
    }
    // Our own SYN is lost, the stranger has one SYN before each of our timers, and a filter before the server drops SYN-ACKs
    // without a word.
    let (mut other, mut host) = (new(&server), new(&us));
    assert_eq!(unsafe { (calls.listen)(other.it, 0, std::ptr::null(), 0, 80) }, 0);
    let i = connect(&mut host, 1, &server, 50_000);
    assert_eq!(drain(&mut host, 1).len(), 1);
    for now in (10..3_000_000).step_by(10_000) {
        if host.state(i) == 0 {
            host.receive(now, 77, &forged);
        }
        for packet in drain(&mut host, now) {
            if packet[33] != SYN + ACK {
                other.receive(now, 99, &packet);
            }
        }
        for packet in drain(&mut other, now) {
            host.receive(now, 77, &packet);
        }
    }
    assert_eq!(host.state(i), 2, "our SYN goes out again");
    // Nobody answers but the stranger, 100 times a second, with a SYN and then something that sends us back. We may send
    // between the two, or not.
    let attempt = |is_attacked: bool, sends_between: bool| {
        let mut host = new(&us);
        let i = connect(&mut host, 1, &server, 50_000);
        let (mut syns, mut others, mut forgeries, mut end) = (vec![], 0, 0, 0);
        for now in (1..400_000_000).step_by(10_000) {
            // First what is due without anybody.
            syns.extend(drain(&mut host, now).iter().filter(|packet| packet[33] == SYN).map(|_| now));
            if is_attacked && host.state(i) <= 1 {
                host.receive(now, 77, &forged);
                if sends_between {
                    others += drain(&mut host, now).len();
                }
                host.receive(now, 77, &enders[now as usize / 10_000 % 4]);
                others += drain(&mut host, now).len();
                forgeries += 2;
            }
            if host.state(i) <= 1 {
                end = now;
            }
        }
        (syns, end, others, forgeries)
    };
    let alone = attempt(false, false);
    assert!(alone.0.len() > 3, "SYNs at {:?}", alone.0);
    for sends_between in [true, false] {
        let attacked = attempt(true, sends_between);
        assert!(attacked.3 > 1000, "the stranger got in");
        assert_eq!((&alone.0, alone.1), (&attacked.0, attacked.1), "the same SYNs, and the same end");
        assert!(attacked.2 <= attacked.3, "{} packets for {} forged ones", attacked.2, attacked.3);
    }
}

/// `abort`, and a `release` whose patience is over, send one RST where the peer still has a connection, whether our text and FIN
/// have gone out or wait for the window. Without it the peer would wait for them for ever.
fn test_abort_is_told(calls: Calls) {
    let client = [10, 5, 5, 1];
    // How far the peer is: it sent nothing more, it sent its FIN, both sent theirs at once, or it also has our FIN and we wait.
    for (peer, is_written, window, is_closed, way) in
        (0..96).map(|n| (n % 4, n / 4 % 2 == 1, [0, 4096][n / 8 % 2], n / 16 % 2 == 1, n / 32))
    {
        let mut host = listening(calls, 4);
        let from_peer = |numbers, flags| {
            let packet = segment(&client, 1000, &HOST, 80, numbers, flags, b"");
            let mut head = inside(&packet).to_vec();
            head[14..18].copy_from_slice(&[u16::to_be_bytes(window), [0, 0]].concat());
            ip(&client, &HOST, 6, &[], &sealed(&client, &HOST, 6, head, 16))
        };
        host.receive(1, 77, &segment(&client, 1000, &HOST, 80, [5, 0], SYN, b""));
        drain(&mut host, 1);
        host.receive(1, 77, &from_peer([6, 78], ACK));
        let end = |host: &mut Host, how: u32| unsafe { (calls.end)(host.it, 0, how) };
        if is_written && peer != 3 {
            assert_eq!(unsafe { (calls.write)(host.it, 0, b"answer".as_ptr(), 6) }, 6);
        }
        if peer >= 2 {
            end(&mut host, 0);
            drain(&mut host, 1);
        }
        if peer >= 1 {
            host.receive(1, 77, &from_peer([6, if peer == 3 { 79 } else { 78 }], ACK | FIN));
            drain(&mut host, 1);
        }
        if is_closed {
            end(&mut host, 0);
        }
        let state = host.state(0);
        match way {
            0 => _ = end(&mut host, 1),
            1 => unsafe { (calls.release)(host.it, 1, 0, 0) },
            _ => unsafe { (calls.release)(host.it, 1, 0, 1000) },
        }
        let mut sent = vec![];
        for now in [1, 1000, 1001, 1002, 5_000_000] {
            sent.extend(drain(&mut host, now));
        }
        let case = format!("peer: {peer}, written: {is_written}, window: {window}, closed: {is_closed}, way: {way}, state {state}");
        let flags = |packet: &Vec<u8>| inside(packet)[13];
        let resets: Vec<_> = sent.iter().filter(|packet| flags(packet) & RST != 0).collect();
        if state == 8 {
            assert_eq!(resets.len(), 0, "{case}");
            continue;
        }
        assert_eq!(resets.len(), 1, "{case}");
        // Nothing comes after it.
        assert_eq!(flags(sent.last().unwrap()), RST, "{case}");
    }
}

/// Both connect to each other (RFC 9293, 3.5), and any of the first 8 packets are lost. A stranger's SYN comes to none or one of
/// them, before anything else does or a little later.
fn test_simultaneous_open(calls: Calls) {
    let names = [[10, 0, 0, 2], [10, 0, 0, 3]];
    for (lost, stranger) in (0..256u32 * 7).map(|n| (n % 256, n / 256)) {
        let mut hosts = names.map(|name| Host::new(calls, &name, 1500, [1, 4, 4096, 4, 4096, 1]));
        assert_eq!(connect(&mut hosts[0], 1, &names[1], 80), 0);
        assert_eq!(connect(&mut hosts[1], 1, &names[0], 80), 0);
        let mut count = 0;
        for now in (1..60_000_000).step_by(100_000) {
            let sent = hosts.each_mut().map(|host| drain(host, now));
            // 1 to 3 is for the first host, and 4 to 6 for the second.
            if stranger > 0 && now / 100_000 == u64::from((stranger - 1) % 3) {
                let to = (stranger as usize - 1) / 3;
                hosts[to].receive(now, 77, &segment(&names[1 - to], 80, &names[to], 80, [5000, 0], SYN, b""));
            }
            for (from, packets) in sent.iter().enumerate() {
                for packet in packets {
                    if count >= 8 || lost >> count & 1 == 0 {
                        hosts[1 - from].receive(now, 77, packet);
                    }
                    count += 1;
                }
            }
        }
        assert_eq!([hosts[0].state(0), hosts[1].state(0)], [2, 2], "lost: {lost:08b}, stranger: {stranger}");
    }
}

/// The application writes and closes, or releases, before the peer has answered. The peer gets all of the text and then the FIN,
/// whatever strangers send meanwhile. Without text the attempt ends, and that was the application's doing.
fn test_close_before_the_answer(calls: Calls) {
    let (server, us) = ([10, 0, 0, 2], [10, 0, 0, 3]);
    let new = |own: &[u8], ends: u64| Host::with_timeout(calls, own, 1500, [1, 4, 4096, 4, 4096, 1], ends);
    let forged = segment(&server, 80, &us, 50_000, [7, 0], SYN, b"");
    let write = |host: &mut Host, i: usize, text: &[u8]| unsafe { (calls.write)(host.it, i, text.as_ptr(), text.len()) };
    let close = |host: &mut Host, i: usize| unsafe { (calls.end)(host.it, i, 0) };
    // What happens before the server answers: nothing, a stranger's SYN, that and a RST, or both with the close in between.
    for (is_released, stranger, is_lost) in (0..16).map(|n| (n & 1 == 1, n / 2 % 4, n >= 8)) {
        let (mut other, mut host) = (new(&server, 0), new(&us, 0));
        assert_eq!(unsafe { (calls.listen)(other.it, 0, std::ptr::null(), 0, 80) }, 0);
        let i = connect(&mut host, 1, &server, 50_000);
        let syn = drain(&mut host, 1);
        if stranger == 3 {
            host.receive(1, 77, &forged);
            drain(&mut host, 1);
        }
        assert_eq!(write(&mut host, i, b"last words"), 10);
        if is_released {
            unsafe { (calls.release)(host.it, 1, i, 60_000_000) };
        } else {
            close(&mut host, i);
            assert_eq!(write(&mut host, i, b"more"), 0, "nothing is taken after close");
            close(&mut host, i);
        }
        if stranger == 1 || stranger == 2 {
            host.receive(1, 77, &forged);
            drain(&mut host, 1);
        }
        if stranger >= 2 {
            host.receive(1, 77, &segment(&server, 80, &us, 50_000, [8, 0], RST, b""));
            drain(&mut host, 1);
        }
        if !is_lost {
            other.receive(2, 99, &syn[0]);
        }
        for now in (10..20_000_000).step_by(10_000) {
            for packet in drain(&mut host, now) {
                other.receive(now, 99, &packet);
            }
            for packet in drain(&mut other, now) {
                host.receive(now, 77, &packet);
            }
        }
        let case = format!("released: {is_released}, stranger: {stranger}, lost: {is_lost}");
        assert_eq!((read(&mut other, 0), other.state(0), host.state(i)), (b"last words".to_vec(), 5, 4), "{case}");
        assert_eq!(unsafe { (calls.ended)(host.it) }, usize::MAX, "{case}");
        close(&mut other, 0);
        for now in (20_000_000..40_000_000).step_by(10_000) {
            for packet in drain(&mut other, now) {
                host.receive(now, 77, &packet);
            }
            for packet in drain(&mut host, now) {
                other.receive(now, 99, &packet);
            }
        }
        assert_eq!(unsafe { (calls.ended)(host.it) }, if is_released { usize::MAX } else { i }, "{case}");
    }
    // Both open at once, and both close before they hear of each other.
    let names = [server, us];
    let mut hosts = names.map(|name| new(&name, 0));
    for n in 0..2 {
        assert_eq!(connect(&mut hosts[n], 1, &names[1 - n], 80), 0);
        assert_eq!(write(&mut hosts[n], 0, &names[n]), 4);
        close(&mut hosts[n], 0);
    }
    let mut got = [vec![], vec![]];
    for now in (1..5_000_000).step_by(10_000) {
        let sent = hosts.each_mut().map(|host| drain(host, now));
        for (from, packets) in sent.iter().enumerate() {
            packets.iter().for_each(|packet| _ = hosts[1 - from].receive(now, 77, packet));
        }
        (0..2).for_each(|n| got[n].extend(read(&mut hosts[n], 0)));
    }
    assert_eq!((got, hosts.each_ref().map(|host| host.state(0))), ([us.to_vec(), server.to_vec()], [8, 8]));
    // How it ends if the text can't go out: 0 without any, 1 by a refusal, 2 by the user timeout, 3 by an abort. The numbers are the reasons.
    for (way, reason) in [(0, 3), (1, 1), (2, 2), (3, 3)] {
        let mut host = new(&us, 180_000_000);
        let i = connect(&mut host, 1, &server, 50_000);
        let syn = drain(&mut host, 1);
        if way > 0 {
            assert_eq!(write(&mut host, i, b"last words"), 10);
        }
        close(&mut host, i);
        assert_eq!(host.state(i), if way == 0 { 9 } else { 0 });
        match way {
            1 => {
                let next = u32::from_be_bytes(inside(&syn[0])[4..8].try_into().unwrap()).wrapping_add(1);
                host.receive(2, 77, &segment(&server, 80, &us, 50_000, [0, next], RST + ACK, b""));
            }
            3 => _ = unsafe { (calls.end)(host.it, i, 1) },
            _ => {}
        }
        for now in (2..200_000_000).step_by(100_000) {
            drain(&mut host, now);
        }
        assert_eq!(unsafe { (calls.ended)(host.it) }, reason * 65536 + i, "way {way}");
    }
    // A patience that is over ends the attempt.
    let mut host = new(&us, 0);
    let i = connect(&mut host, 1, &server, 50_000);
    write(&mut host, i, b"last words");
    unsafe { (calls.release)(host.it, 1, i, 5_000_000) };
    drain(&mut host, 5_000_000);
    assert_eq!(host.state(i), 0);
    drain(&mut host, 5_000_001);
    assert_eq!(host.state(i), 99);
}

/// What an unproved caller gets that breaks a `requires`: each in a process of its own, since it may crash.
fn careless(calls: Calls, which: &str) {
    let mut host = listening(calls, 4);
    let mut out = vec![0xeeu8; 1 << 20];
    let got = match which {
        "write-index" => unsafe { (calls.write)(host.it, 1_000_000, b"text".as_ptr(), 4) },
        "write-near" => unsafe { (calls.write)(host.it, 5, b"text".as_ptr(), 4) },
        "read-near" => unsafe { (calls.read)(host.it, 5, out.as_mut_ptr(), 4096) },
        "short-out" => {
            connect(&mut host, 1, &[10, 0, 0, 2], 50_000);
            unsafe { (calls.transmit)(host.it, 1, out.as_mut_ptr(), 10) }
        }
        "late-now" => {
            connect(&mut host, 1, &[10, 0, 0, 2], 50_000);
            let len = unsafe { (calls.transmit)(host.it, u64::MAX - 5, out.as_mut_ptr(), 1500) };
            println!("deadline {}", unsafe { (calls.deadline)(host.it) });
            len
        }
        _ => panic!(),
    };
    println!("{which}: gives {got}, bytes changed behind the first 10: {}", out[10..].iter().filter(|&&b| b != 0xee).count());
}

pub fn run() {
    let calls = Calls::load();
    if let Some(which) = std::env::args().nth(2) {
        return careless(calls, &which);
    }
    for (trip, rate) in [(50_000, 500), (50_000, 1200), (50_000, 1400), (50_000, 5000)] {
        println!("a client {trip} us away, in a flood of {rate} SYNs a second: connected in 50 tries: {}", connects_in_flood(calls, trip, rate));
    }
    for count in [64, 1024, 16384, 65536] {
        let [others, syns, segments] = costs(calls, count);
        println!("{count:6} places: a refused SYN {others:7.0} ns, a taken one {syns:9.0} ns, a segment with a byte {segments:9.0} ns");
    }
    for count in [1024, 16384, 65536] {
        let mut host = half_open(calls, count, 1);
        let start = std::time::Instant::now();
        host.transmit(1_500_000);
        let first = start.elapsed().as_nanos() as f64 / 1e3;
        let start = std::time::Instant::now();
        (1..count).for_each(|_| assert!(host.transmit(1_500_000).is_some()));
        let rest = start.elapsed().as_nanos() as f64 / count as f64;
        println!("{count:6} timers due at once: the call that finds them {first:.0} us, each of the others {rest:.0} ns");
    }
}
