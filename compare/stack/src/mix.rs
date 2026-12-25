// SPDX-License-Identifier: MIT

//! Mixed traffic, as `../../whole/src/main.rt` has it, for smoltcp: the same sequence, buffers, clock and copies.

use super::{Case, Clock, Hosts, Pair, black_box, udp};

/// The messages in a sequence.
const MESSAGES: usize = 1 << 18;
pub const SEED: usize = 1;

/// Bytes of each buffer, so that what is on its way always has room. With 10,000 connections both hosts together have 160 MB.
pub fn buffer(count: usize) -> usize {
    if count > 1000 { 4096 } else { 8192 }
}

/// smoltcp looks at all of its sockets in each poll, so with many it gets fewer passes, and with very many only the first
/// part of the sequence.
fn effort(count: usize) -> (usize, usize) {
    match count {
        ..=16 => (12, MESSAGES),
        ..=256 => (3, MESSAGES),
        ..=1000 => (1, MESSAGES / 4),
        _ => (1, MESSAGES / 64),
    }
}

#[derive(Clone, Copy)]
struct Message {
    socket: u32,
    len: u16,
    side: u8,
    is_datagram: bool,
    is_last: bool,
}

/// xorshift64*
fn random(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545f4914f6cdd1d)
}

/// This has to stay the same as `sequence` in our program.
fn sequence(case: Case) -> Vec<Message> {
    let mut state = (case.len as u64).wrapping_mul(0x9e3779b97f4a7c15) ^ 0xbf58476d1ce4e5b9;
    let (mut left, mut has_long) = (0, false);
    let mut next = |i: usize| {
        let r = random(&mut state);
        if left == 0 {
            left = if r % 4 != 0 { 1 } else { 2 + (r >> 2) % 7 };
            has_long = false;
        }
        left -= 1;
        let len = match (r >> 8) % 16 {
            0..=4 => 1,
            5..=10 => 64,
            11..=14 => 300,
            _ if has_long => 64,
            _ => 1400,
        };
        has_long |= len == 1400;
        Message {
            socket: ((r >> 32) % case.count as u64) as u32,
            len,
            side: (r >> 12) as u8 & 1,
            is_datagram: case.kind == "mix-udp" || case.kind == "mix-both" && (r >> 13) % 4 == 0,
            is_last: left == 0 || i == MESSAGES - 1,
        }
    };
    (0..MESSAGES).map(&mut next).collect()
}

/// Two hosts with TCP connections, UDP sockets, or as many of each.
pub fn pair(case: Case) -> Pair {
    let connections = if case.kind == "mix-udp" { 0 } else { case.count };
    let mut pair = Pair::connected(case.v6, case.mtu, case.buffer, connections);
    pair.is_slow = true;
    pair.datagrams = connections;
    if case.kind != "mix" {
        for side in [0, 1] {
            for i in 0..case.count {
                let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 256], vec![0; case.buffer]));
                let (_, sockets, handles) = &mut pair.hosts[side];
                handles.push(sockets.add(udp::Socket::new(rx, tx)));
                pair.udp(side, i).bind(1000 + i as u16).unwrap();
            }
        }
    }
    pair
}

#[inline(never)]
fn pass(pair: &mut impl Hosts, messages: &[Message], text: &[u8], into: &mut [u8], is_checked: bool) {
    let mut at = 0;
    while at < messages.len() {
        let start = at;
        let mut sides = 0;
        loop {
            let message = messages[at];
            let (side, i) = (message.side as usize, message.socket as usize);
            sides |= 1 << side;
            let text = &text[at % 256..][..message.len as usize];
            if message.is_datagram { pair.send(side, i, text) } else { pair.write(side, i, text) }
            at += 1;
            if message.is_last {
                break;
            }
        }
        // Who sends goes first. If both do, the first gets its turn again to receive.
        let side = (sides == 2) as usize;
        for side in [side, 1 - side] {
            turn(pair, side);
        }
        if sides == 3 {
            turn(pair, side);
        }
        for (k, message) in messages[start..at].iter().enumerate() {
            let (side, i, len) = (1 - message.side as usize, message.socket as usize, message.len as usize);
            let count = if message.is_datagram { pair.take(side, i, into) } else { pair.read(side, i, &mut into[..len]) };
            assert_eq!(count, len, "lost");
            if is_checked {
                assert_eq!(into[..len], text[(start + k) % 256..][..len]);
            }
        }
    }
}

/// One copy of the code for both hosts, as in our program.
#[inline(never)]
fn turn(pair: &mut impl Hosts, side: usize) {
    pair.poll(side);
}

/// The ns a message in the best pass. A first pass, which isn't timed, compares all bytes. A stack that finds its sockets
/// without a search always gets all passes, as our program does.
pub fn run(mut pair: impl Hosts, case: Case, finds_sockets: bool) -> f64 {
    let (passes, count) = effort(if finds_sockets { 1 } else { case.count });
    let mut messages = sequence(case);
    messages.truncate(count);
    messages.last_mut().unwrap().is_last = true;
    let text: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
    let mut into = vec![0; 2048];
    pass(&mut pair, &messages, &text, &mut into, true);
    let mut run = || {
        let start = Clock::now();
        pass(&mut pair, &messages, &text, &mut into, false);
        black_box(&into);
        start.elapsed().as_nanos() as f64 / count as f64
    };
    (0..passes).map(|_| run()).fold(f64::MAX, f64::min)
}
