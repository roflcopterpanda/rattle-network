// SPDX-License-Identifier: MIT

//! What strangers can't do to us with Ethernet, ICMP or fragments. See `strangers.rs`.

use super::*;
use crate::fragments::fragment;

const HOST: [u8; 4] = [10, 0, 0, 1];

fn station(calls: Frames, neighbors: usize, waiting: usize) -> Station {
    let sizes = [2, 64, 65536, 4, 65536, 2, neighbors, waiting, 64];
    let it = unsafe { (calls.open)(&OURS, 1500, &sizes) };
    let mut station = Station { calls, it, now: 1, more: [0; 4] };
    assert!(station.own(&HOST, 24));
    station
}

/// The numbers of the replies to pings that need fragments. Whoever has seen all 65,536 can't tell the later ones from them,
/// and yet none comes twice within 49,152.
fn test_idents(calls: Frames) {
    let mut it = station(calls, 8, 4);
    let peer = [10, 0, 0, 2];
    it.meet(2, false, PEER);
    let mut message = [&[8, 0, 0, 0, 1, 2, 3, 4][..], &[7; 1600]].concat();
    let value = 65535 - sum(&[&message]);
    message[2..4].copy_from_slice(&value.to_be_bytes());
    let mut next = |k: u32| {
        it.now += 100;
        if k % 1000 == 0 {
            it.meet(2, false, PEER);
        }
        it.receive(&packet(OURS, PEER, &fragment(&peer, &HOST, 1, k % 65536, 0, true, &message[..1480])));
        it.receive(&packet(OURS, PEER, &fragment(&peer, &HOST, 1, k % 65536, 1480, false, &message[1480..])));
        let sent = it.all();
        let first = sent.iter().find(|f| f[12..14] == [8, 0]).expect("a reply");
        u16::from_be_bytes([first[18], first[19]])
    };
    let seen: Vec<u16> = (0..200_000).map(&mut next).collect();
    let mut last = vec![None; 65536];
    for (k, &number) in seen.iter().enumerate() {
        if let Some(before) = last[usize::from(number)].replace(k) {
            assert!(k - before > 49_152, "{number} came after {}", k - before);
        }
    }
    // The same place in the cycle before, and the same step from the number before.
    let same = (65_536..200_000).filter(|&k| seen[k] == seen[k - 65_536]).count();
    let mut after = vec![0; 65536];
    seen.windows(2).take(65_535).for_each(|w| after[usize::from(w[0])] = w[1]);
    let follows = (65_536..200_000).filter(|&k| after[usize::from(seen[k - 1])] == seen[k]).count();
    assert!(same < 40 && follows < 40, "{same} at the same place and {follows} after the same number, of {}", 200_000 - 65_536);
}

/// Something comes from an address of our own net that somebody forged, `gap` us apart: a ping, a SYN, or a datagram to a
/// closed port. Once a second we send something of our own by the gateway, which answers our question for its address after
/// `delay` us. Its entry never lasts, as it moves each time. Gives how many of 30 go out.
fn neighbor_flood(calls: Frames, kind: usize, own_kind: usize, gap: u64, delay: u64) -> usize {
    let mut it = station(calls, 64, 64);
    it.bind(0, 53);
    let mut random = Random(3);
    let mut answers: VecDeque<(u64, u8)> = VecDeque::new();
    let mut reached = 0;
    // The flood is there first.
    let (mut flood, mut own) = (0, 5 * SECOND);
    let mut n = 0;
    while it.now < 35 * SECOND + delay {
        if flood <= it.now {
            flood = it.now + gap;
            let from = [10, 0, 0, 40 + random.below(210) as u8];
            it.receive(&packet(OURS, OTHER, &match kind {
                0 => echo(false, &from, &HOST, false, b""),
                1 => segment(&from, 1000 + random.below(60_000) as u16, &HOST, 80, [5, 0], 2, b""),
                2 => segment(&from, 1000, &HOST, 81, [5, 0], 2, b""),
                _ => datagram(&from, 1000, &HOST, 1, b""),
            }));
        }
        if own <= it.now && n < 30 {
            own = it.now + SECOND;
            let to = [10, 0, 0, 2 + n];
            n += 1;
            if own_kind == 0 {
                it.ping(&to, 1, b"own");
            } else {
                assert_eq!(it.send(0, &to, 9, b"own"), 0);
            }
        }
        while answers.front().is_some_and(|&(at, _)| at <= it.now) {
            it.receive(&tells(&[10, 0, 0, answers.pop_front().unwrap().1], PEER));
        }
        for frame in it.all() {
            if frame[12..14] == [8, 6] && frame[41] < 40 {
                answers.push_back((it.now + delay, frame[41]));
            }
            reached += usize::from(frame[..6] == PEER && frame.ends_with(b"own"));
        }
        it.now += 50;
    }
    reached
}

/// The answers to strangers took the slots of the neighbors that we asked for something of our own.
fn test_neighbor_flood(calls: Frames) {
    for kind in 0..4 {
        for own_kind in [0, 1] {
            for (gap, delay) in [(10_000, 200), (1000, 200), (100, 200), (100, 500_000), (1000, 900_000)] {
                assert_eq!(neighbor_flood(calls, kind, own_kind, gap, delay), 30, "of our own, in flood {kind} each {gap} us, with {delay} us for an answer");
            }
        }
    }
}

/// Nor do those that never answer keep us from others, though we send them something all the time.
fn test_dead_neighbors(calls: Frames) {
    let mut it = station(calls, 8, 8);
    it.bind(0, 53);
    for tick in 0..400 {
        it.now = tick * SECOND / 100;
        for n in 100..110 {
            it.ping(&[10, 0, 0, n], 1, b"dead");
        }
        it.all();
    }
    it.ping(&[10, 0, 0, 2], 1, b"own");
    let mut reached = None;
    for tick in 400..800 {
        it.now = tick * SECOND / 100;
        for n in 100..110 {
            it.ping(&[10, 0, 0, n], 1, b"dead");
        }
        if tick % 10 == 0 {
            it.ping(&[10, 0, 0, 2], 1, b"own");
        }
        for frame in it.all() {
            if frame[12..14] == [8, 6] && frame[41] == 2 {
                it.receive(&tells(&[10, 0, 0, 2], PEER));
            }
            if frame[..6] == PEER {
                reached = reached.or(Some(it.now - 4 * SECOND));
            }
        }
    }
    assert!(reached.is_some_and(|after| after <= 3 * SECOND), "reached after {reached:?} us");
}

/// SAD DNS (CVE-2020-25705). The limit on errors is one for all. So datagrams with somebody else's address as their source,
/// and then the attacker's own, said whether one of the ports was open: he got one error more. Gives how many errors he gets
/// in each second, when 20 forged datagrams come first, of which one is for an open port or none.
fn own_errors(calls: Frames, is_open: bool, rounds: usize) -> Vec<usize> {
    let mut it = station(calls, 8, 4);
    it.bind(0, 50_123);
    let mut random = Random(if is_open { 5 } else { 6 });
    let (resolver, attacker) = ([10, 0, 0, 2], [10, 0, 0, 3]);
    let mut own = Vec::new();
    for round in 0..rounds {
        it.now += SECOND + 1;
        if round % 20 == 0 {
            it.meet(2, false, PEER);
            it.meet(3, false, OTHER);
        }
        let mut count = [0; 2];
        for k in 0..220 {
            let first = if is_open { 50_110 } else { 50_010 };
            let frame = if k < 20 {
                packet(OURS, PEER, &datagram(&resolver, 53, &HOST, first + k, b""))
            } else {
                packet(OURS, OTHER, &datagram(&attacker, 53, &HOST, 1, b""))
            };
            it.receive_with(random.next(), &frame);
            it.all().iter().for_each(|f| count[usize::from(f[..6] == OTHER)] += 1);
        }
        assert!((9..=100).contains(&(count[0] + count[1])), "errors in a second: {count:?}");
        own.push(count[1]);
    }
    own
}

fn test_errors_tell_nothing(calls: Frames) {
    let rounds = 3000;
    let [open, closed] = [true, false].map(|is_open| own_errors(calls, is_open, rounds));
    // Whoever takes more than `least` for an open port is right this often, at best.
    let right = |least| open.iter().filter(|&&n| n > least).count() + closed.iter().filter(|&&n| n <= least).count();
    let best = (0..100).map(right).max().unwrap() as f64 / (2 * rounds) as f64;
    assert!(best < 0.57, "a second says whether a port is open with probability {best}");
    println!("a second of errors for a stranger says whether one of 20 ports is open with probability {best:.3}");
}

pub(super) fn test(calls: Frames) {
    test_neighbor_flood(calls);
    test_dead_neighbors(calls);
    test_errors_tell_nothing(calls);
    test_idents(calls);
    println!("what strangers send doesn't keep our own from its neighbors");
}
