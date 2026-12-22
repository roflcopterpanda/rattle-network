// SPDX-License-Identifier: MIT

//! Proofs of concept of the security review of SACK and CUBIC, and of what was left from the one before, against our own
//! stack in memory. `cargo run --release --features frames -- attacks` prints a line for each.

use super::*;

const HOST: [u8; 4] = [10, 0, 0, 1];

fn with_window(from: &[u8], numbers: [u32; 2], window: u16) -> Vec<u8> {
    let mut head = [1000u16, 80].map(u16::to_be_bytes).concat();
    head.extend(numbers.map(u32::to_be_bytes).concat());
    head.extend([0x50, ACK]);
    head.extend(window.to_be_bytes());
    head.extend([0; 4]);
    ip(from, &HOST, 6, &[], &sealed(from, &HOST, 6, head, 16))
}

/// 64 clients take the 64 places, with their own addresses. Gives after how many minutes another client gets a place, and
/// how many packets the attacker has sent until then.
fn holds(calls: Calls, user_timeout: u64, writes: bool, window: u16, answers: bool, every: u64) -> (Option<u64>, u64) {
    let mut host = listening_with(calls, 64, user_timeout);
    let mut packets = 0u64;
    let client = |k: usize| [10, 5, 5, k as u8];
    for k in 0..64 {
        host.receive(1, 77, &segment(&client(k), 1000, &HOST, 80, [5, 0], SYN, b""));
        drain(&mut host, 1);
        host.receive(1, 77, &with_window(&client(k), [6, 78], window));
        packets += 2;
        if writes {
            unsafe { (calls.write)(host.it, k, [7u8; 1000].as_ptr(), 1000) };
        }
    }
    let mut now = 1;
    let mut minutes = 0;
    let (mut turn, mut next) = (0u64, if every == 0 { u64::MAX } else { every });
    while now < 24 * 3600 * 1_000_000u64 {
        // The application is done with what is over.
        loop {
            let i = unsafe { (calls.ended)(host.it) };
            if i == NONE { break }
            unsafe { (calls.release)(host.it, now, i % 65536, 60_000_000) };
        }
        if now >= next {
            // Each time the window is 0 or not in turn.
            (turn, next) = (turn + 1, next + every);
            for k in 0..64 {
                host.receive(now, 77, &with_window(&client(k), [6, 78], if turn % 2 == 0 { window } else { 0 }));
                packets += 1;
            }
        }
        for sent in drain(&mut host, now) {
            // The attacker answers what it gets with the same ACK, and takes nothing.
            if answers && sent[33] & RST == 0 {
                host.receive(now, 77, &with_window(&sent[16..20], [6, 78], window));
                packets += 1;
            }
        }
        if now / 60_000_000 >= minutes {
            minutes += 1;
            if host.receive(now, 77, &segment(&[10, 0, 0, 3], 1, &HOST, 80, [5, 0], SYN, b"")) != 7 {
                return (Some(now / 60_000_000), packets);
            }
        }
        now = unsafe { (calls.deadline)(host.it) }.min(next).clamp(now + 1, minutes * 60_000_000);
    }
    (None, packets)
}

fn costs_of_chains() {
    let piece: unsafe extern "C" fn(*const u8, usize, *mut [usize; 6]) -> bool = unsafe { transmute(Calls::find("rattle_piece")) };
    let (from, to) = (address(true, 2), address(true, 1));
    for (total, headers) in [(1460, 0), (1460, 1), (1460, 181), (65_535, 0), (65_535, 1000), (65_535, 8190)] {
        for ends in [true, false] {
            // Destination options of 8 bytes each, and then a fragment header or nothing that we know.
            let mut payload = vec![];
            for k in 0..headers {
                let next = if k + 1 < headers { 60 } else if ends { 44 } else { 59 };
                payload.extend([next, 0, 1, 4, 0, 0, 0, 0]);
            }
            payload.extend([17, 0, 0, 1, 0, 0, 0, 9]);
            payload.resize(payload.len().max(total / 8 * 8), 0);
            let packet = ip(&from, &to, if headers != 0 { 60 } else if ends { 44 } else { 59 }, &[], &payload);
            let mut out = [0; 6];
            let mut found = false;
            let best = (0..200).map(|_| {
                let start = std::time::Instant::now();
                (0..10).for_each(|_| found = unsafe { piece(packet.as_ptr(), packet.len(), &mut out) });
                start.elapsed().as_nanos() / 10
            }).min().unwrap();
            println!("{:6} bytes, {headers:4} extension headers, a fragment header behind {ends:5}: found {found:5}, {best} ns", packet.len());
        }
    }
}

pub fn run() {
    let calls = Calls::load();
    println!("== 64 clients that hold 64 places: when another one gets a place, and what they sent for that (looked at for a day)");
    for (name, writes, window, answers, every) in [
        ("idle, the server waits for a request", false, 4096, false, 0), ("silent, with our answer in flight", true, 4096, false, 0),
        ("window 0, then silent", true, 0, false, 0), ("window 0, each probe answered", true, 0, true, 0),
        ("window 0 each 50 s, unasked", true, 0, false, 50_000_000),
        ("window 0 and open in turn, each 50 s", true, 4096, false, 50_000_000),
        ("window open, nothing acknowledged", true, 4096, true, 0),
    ] {
        for user in [0, 60_000_000] {
            let (minutes, packets) = holds(calls, user, writes, window, answers, every);
            println!("{name:38} user timeout {:2} s: after {minutes:?} minutes, {packets} packets", user / 1_000_000);
        }
    }
    println!("== the cost of looking for a fragment header");
    costs_of_chains();
}
