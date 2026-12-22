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
    }
}

pub const RULES: &[(&str, fn(Calls))] = &[
    ("a segment that is dropped leaves nothing behind", test_dropped_leaves_nothing),
];

/// Off path. As many SYNs from invented addresses as there are places, once, and we can't connect to anybody any more.
fn no_connect(calls: Calls, user_timeout: u64) -> Vec<(u64, bool)> {
    let mut host = listening_with(calls, 64, user_timeout);
    let mut now = 1;
    for i in 0..64 {
        host.receive(now, 77, &segment(&[10, 9, 9, i], 1000, &HOST, 80, [5, 0], SYN, b""));
    }
    let mut result = vec![];
    let mut port = 50_000;
    for minutes in [0, 2, 10, 24 * 60, 7 * 24 * 60] {
        let end = 1 + minutes * 60_000_000;
        let ms = (end - now) / 1000;
        pass(&mut host, &mut now, ms);
        port += 1;
        let got = connect(&mut host, now, &[10, 0, 0, 2], port);
        result.push((minutes, got != NONE));
        if got != NONE {
            break;
        }
    }
    result
}

/// How many SYN-ACKs one SYN from a forged address sends there in a day.
fn syn_acks(calls: Calls) -> usize {
    let mut host = listening(calls, 4);
    let mut now = 1;
    host.receive(now, 77, &segment(&[10, 9, 9, 9], 1000, &HOST, 80, [5, 0], SYN, b""));
    let mut count = 0;
    while now < 24 * 3600 * 1_000_000 {
        count += drain(&mut host, now).len();
        now = unsafe { (calls.deadline)(host.it) }.max(now + 1);
    }
    count
}

/// A client that opens connections and lets us close first. `Full` stands for a SYN that nobody answers.
fn time_wait(calls: Calls) -> (usize, Vec<u32>, u64) {
    let mut host = listening(calls, 64);
    let mut now = 1;
    let mut open = 0;
    let client = [10, 0, 0, 2];
    loop {
        let port = 1000 + open as u16;
        now += 100;
        let got = host.receive(now, 77, &segment(&client, port, &HOST, 80, [5, 0], SYN, b""));
        if got == 7 {
            break;
        }
        let i = got - BEGAN;
        drain(&mut host, now);
        host.receive(now, 77, &segment(&client, port, &HOST, 80, [6, 78], ACK, b"GET"));
        // The server has its answer out, and is done with it.
        unsafe { (calls.release)(host.it, now, i, 60_000_000) };
        drain(&mut host, now);
        host.receive(now, 77, &segment(&client, port, &HOST, 80, [9, 79], ACK | FIN, b""));
        drain(&mut host, now);
        open += 1;
    }
    let states = (0..64).map(|i| host.state(i)).collect();
    // How long another client is refused.
    let start = now;
    while host.receive(now, 77, &segment(&[10, 0, 0, 3], 1, &HOST, 80, [5, 0], SYN, b"")) == 7 {
        pass(&mut host, &mut now, 100);
    }
    (open, states, (now - start) / 1000)
}

/// Off path. The attacker's own segment to a closed port gets a RST only if the one that it forges right behind it is for a
/// connection that exists. So it learns the port of somebody else's connection.
fn finds_port(calls: Calls) -> Vec<u16> {
    let peer = [10, 0, 0, 2];
    let attacker = [10, 9, 9, 9];
    let mut host = listening(calls, 4);
    host.receive(1, 77, &segment(&peer, 50_123, &HOST, 80, [5, 0], SYN, b""));
    drain(&mut host, 1);
    host.receive(1, 77, &segment(&peer, 50_123, &HOST, 80, [6, 78], ACK, b""));
    drain(&mut host, 1);
    let mut found = vec![];
    for port in 49_152..=65_535 {
        let now = 2 + u64::from(port);
        host.receive(now, 77, &segment(&attacker, 9, &HOST, 81, [5, 6], ACK, b""));
        host.receive(now, 77, &segment(&peer, port, &HOST, 80, [0x4000_0000, 0x4000_0000], ACK, b""));
        if drain(&mut host, now).iter().any(|p| p[16..20] == attacker) {
            found.push(port);
        }
    }
    found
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

/// Off path. While we connect, one SYN with the server's address and any sequence number ends the attempt.
fn simultaneous(calls: Calls, is_attacked: bool) -> (u32, u32) {
    let (server, us) = ([10, 0, 0, 2], [10, 0, 0, 3]);
    let mut other = Host::new(calls, &server, 1500, [1, 4, 4096, 4, 4096, 1]);
    assert_eq!(unsafe { (calls.listen)(other.it, 0, std::ptr::null(), 0, 80) }, 0);
    let mut host = Host::new(calls, &us, 1500, [1, 4, 4096, 4, 4096, 1]);
    let i = connect(&mut host, 1, &server, 50_000);
    let mut now = 1;
    for round in 0..300 {
        for packet in drain(&mut host, now) {
            other.receive(now, 99, &packet);
        }
        if round == 0 && is_attacked {
            host.receive(now, 77, &segment(&server, 80, &us, 50_000, [0x1234_5678, 0], SYN, b""));
        }
        for packet in drain(&mut other, now) {
            host.receive(now, 77, &packet);
        }
        now += 100_000;
    }
    (host.state(i), other.state(0))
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
    println!("64 forged SYNs, (minutes later, we can connect), no user timeout: {:?}", no_connect(calls, 0));
    println!("the same with a user timeout of 60 s:                             {:?}", no_connect(calls, 60_000_000));
    println!("SYN-ACKs to one forged address in a day: {}", syn_acks(calls));
    let (open, states, ms) = time_wait(calls);
    println!("a client opens and ends {open} connections in {} ms, then all are in state {:?} and others are refused for {ms} ms", open / 10, states.iter().collect::<HashSet<_>>());
    println!("ports of the peer's connection that a stranger finds: {:?} (it is 50123)", finds_port(calls));
    println!("30 s after a connect (our state, the server's): {:?}, and with one forged SYN: {:?}", simultaneous(calls, false), simultaneous(calls, true));
    for (trip, rate) in [(50_000, 500), (50_000, 1200), (50_000, 1400), (50_000, 5000)] {
        println!("a client {trip} us away, in a flood of {rate} SYNs a second: connected in 50 tries: {}", connects_in_flood(calls, trip, rate));
    }
    for count in [64, 1024, 16384, 65536] {
        let [others, syns, segments] = costs(calls, count);
        println!("{count:6} places: a refused SYN {others:7.0} ns, a taken one {syns:9.0} ns, a segment with a byte {segments:9.0} ns");
    }
}
