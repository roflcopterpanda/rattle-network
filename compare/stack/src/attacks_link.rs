// SPDX-License-Identifier: MIT

//! Proofs of concept of the security review of December 2026 that need Ethernet, ICMP or fragments. See `attacks.rs`.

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

/// The numbers of the replies to pings that need fragments. The first 65,536 say what all later ones are.
fn idents(calls: Frames) -> (usize, usize) {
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
    let seen: Vec<u16> = (0..65536).map(&mut next).collect();
    let right = (0..5000).filter(|&k| next(65536 + k) == seen[k as usize]).count();
    (right, 5000)
}

/// Forged pings from 250 addresses of our own net come `gap` us apart. We ping the gateway once a second, which answers our
/// question for its address after `delay` us. Gives how many of 30 pings go out.
fn neighbor_flood(calls: Frames, gap: u64, delay: u64) -> usize {
    let mut it = station(calls, 64, 64);
    let mut random = Random(3);
    let gateway = [10, 0, 0, 2];
    let mut answers: VecDeque<u64> = VecDeque::new();
    let mut reached = 0;
    let mut flood = 0;
    // The flood is there first.
    let mut own = 5 * SECOND;
    while it.now < 35 * SECOND {
        if flood <= it.now && gap != 0 {
            flood = it.now + gap;
            let from = [10, 0, 0, 3 + random.below(250) as u8];
            it.receive(&packet(OURS, OTHER, &echo(false, &from, &HOST, false, b"")));
        }
        if own <= it.now {
            own = it.now + SECOND;
            it.ping(&gateway, 1, b"own");
        }
        while answers.front().is_some_and(|&at| at <= it.now) {
            answers.pop_front();
            it.receive(&tells(&gateway, PEER));
        }
        for frame in it.all() {
            if frame[12..14] == [8, 6] && frame[38..42] == gateway {
                answers.push_back(it.now + delay);
            }
            if frame[..6] == PEER && frame.ends_with(b"own") {
                reached += 1;
            }
        }
        it.now += 10;
    }
    reached
}

/// SAD DNS (CVE-2020-25705). The limit on errors is one for all. So 100 datagrams with somebody else's address as their
/// source, and then one of the attacker's own, say whether one of 100 ports is open. Gives the blocks of 100 that it finds.
fn sad_dns(calls: Frames) -> Vec<u16> {
    let mut it = station(calls, 8, 4);
    it.meet(2, false, PEER);
    it.meet(3, false, OTHER);
    it.bind(0, 50_123);
    let (resolver, attacker) = ([10, 0, 0, 2], [10, 0, 0, 3]);
    let mut found = vec![];
    for block in 0..50 {
        it.now += SECOND + 1;
        let first = 48_000 + 100 * block;
        for port in first..first + 100 {
            it.receive(&packet(OURS, PEER, &datagram(&resolver, 53, &HOST, port, b"")));
            it.all();
        }
        it.receive(&packet(OURS, OTHER, &datagram(&attacker, 53, &HOST, 1, b"")));
        if it.all().iter().any(|f| f[..6] == OTHER) {
            found.push(first);
        }
        if block % 20 == 19 {
            it.now += 60 * SECOND;
            it.meet(2, false, PEER);
            it.meet(3, false, OTHER);
        }
    }
    found
}

pub fn run() {
    let calls = Frames::load(Calls::load());
    let (right, of) = idents(calls);
    println!("numbers of fragmented datagrams that are guessed after 65536 were seen: {right} of {of}");
    for (gap, delay) in [(0, 200), (100_000, 200), (50_000, 200), (20_000, 200), (15_000, 200), (10_000, 200), (5000, 200), (1000, 200)] {
        println!("a flood of a forged ping each {gap} us, a gateway that answers ARP after {delay} us: {} of 30 pings go out", neighbor_flood(calls, gap, delay));
    }
    println!("blocks of 100 ports with an open one, by the limit on errors: {:?} (it is 50123)", sad_dns(calls));
}
