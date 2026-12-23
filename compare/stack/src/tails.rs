// SPDX-License-Identifier: MIT

//! Tail loss: how long the end of a message takes if its last segments are lost, on a simulated link.

use super::{Calls, Random, address, inside, pair};

/// What gets lost.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Tail {
    /// The round trip in microseconds.
    pub(crate) rtt: u64,
    /// How many segments the message has.
    pub(crate) segments: usize,
    /// How many of the last ones get lost at first.
    pub(crate) lost: usize,
    /// Whether the next text gets lost as well.
    pub(crate) again: bool,
}

/// Microseconds until the peer has the message, and how many segments with text went out for it.
pub(crate) fn tail(calls: Calls, kinds: [bool; 2], tail: Tail) -> Option<(u64, usize)> {
    let own = [address(false, 1), address(false, 2)];
    let mut ends = pair(calls, &own, kinds, 1500, [1, 4, 4096, 1, 65536, 1]);
    let mut flying: Vec<(u64, usize, Vec<u8>)> = vec![];
    let mut now = 1;
    ends[0].connect(now, 0, &own[1], 80, 0x1234_5678_9abc);
    let (first, mss) = (3000, 1460);
    let message = vec![7; first.max(tail.segments * mss)];
    // Two short messages first, one each way, so that both have measured a round trip.
    let (mut written, mut got) = ([0; 2], [0; 2]);
    let mut start = None;
    let mut sent = 0;
    let mut has_lost = 0;
    let mut end = 0;
    while now < 120_000_000 {
        for side in 0..2 {
            let Some(i) = ends[side].stream(0).filter(|&i| ends[side].is_open(i)) else { continue };
            got[side] += ends[side].read(i).len();
            if written[side] < first && (side == 0 || got[1] == first) {
                written[side] += ends[side].write(i, &message[..first - written[side]]);
            }
        }
        // Everything is acknowledged after a while.
        if got == [first, first] && start.is_none() {
            end = if end == 0 { now + 3 * tail.rtt + 300_000 } else { end };
            if now >= end {
                let i = ends[0].stream(0)?;
                start = Some(now);
                assert_eq!(ends[0].write(i, &message[..tail.segments * mss]), tail.segments * mss);
            }
        }
        if let Some(start) = start && got[1] == first + tail.segments * mss {
            return Some((now - start, sent));
        }
        for side in 0..2 {
            for packet in ends[side].poll(now) {
                let tcp = inside(&packet);
                let len = tcp.len() - (tcp[12] >> 4) as usize * 4;
                if start.is_some() && side == 0 && len != 0 {
                    sent += 1;
                    let is_tail = sent <= tail.segments && sent + tail.lost > tail.segments;
                    if is_tail || tail.again && sent > tail.segments && has_lost == 0 {
                        has_lost += !is_tail as usize;
                        continue;
                    }
                }
                flying.push((now + tail.rtt / 2, 1 - side, packet));
            }
        }
        let timers = ends[0].deadline(now).min(ends[1].deadline(now));
        let next = flying.iter().map(|f| f.0).min().unwrap_or(u64::MAX).min(timers);
        now = next.min(if start.is_none() && end > now { end } else { u64::MAX }).clamp(now + 1, now + 100_000);
        while let Some(k) = (0..flying.len()).filter(|&k| flying[k].0 <= now).min_by_key(|&k| flying[k].0) {
            let (_, side, packet) = flying.remove(k);
            ends[side].deliver(now, 77, &packet);
        }
    }
    None
}

/// Requests and answers of 1 to `most` bytes, where only ACKs without text get lost, `lost` percent of them, with a delay that changes by up to `jitter` microseconds but keeps
/// the order. It gives how many segments with text both sides sent, how many of them hold only text that was sent before, and
/// how long all took.
pub(crate) fn calm(calls: Calls, kinds: [bool; 2], rtt: u64, jitter: u64, most: usize, lost: usize, seed: u64) -> (usize, usize, u64) {
    let mut random = Random(seed);
    let own = [address(false, 1), address(false, 2)];
    let mut ends = pair(calls, &own, kinds, 1500, [1, 4, 4096, 1, 65536, 1]);
    let mut flying: Vec<(u64, usize, Vec<u8>)> = vec![];
    let mut now = 1;
    ends[0].connect(now, 0, &own[1], 80, 0x1234_5678_9abc);
    let text = vec![7; most];
    let (mut turn, mut left, mut waits, mut turns) = (0, 0, 0, 0);
    let mut last = [0; 2];
    let mut upto: [Option<u32>; 2] = [None; 2];
    let (mut count, mut again) = (0, 0);
    let mut pause = 0;
    while turns < 200 {
        assert!(now < 3_600_000_000, "stuck in turn {turns}");
        for side in 0..2 {
            let Some(i) = ends[side].stream(0).filter(|&i| ends[side].is_open(i)) else { continue };
            waits -= ends[side].read(i).len();
            if side == turn && waits == 0 && left == 0 && now >= pause {
                left = 1 + random.below(most);
                waits = left;
                turns += 1;
            }
            if side == turn && left != 0 {
                left -= ends[side].write(i, &text[..left]);
                if left == 0 {
                    turn = 1 - turn;
                    pause = now + rtt * random.below(3) as u64;
                }
            }
        }
        for side in 0..2 {
            for packet in ends[side].poll(now) {
                let tcp = inside(&packet);
                let len = (tcp.len() - (tcp[12] >> 4) as usize * 4) as u32;
                if len != 0 {
                    let end = u32::from_be_bytes(tcp[4..8].try_into().unwrap()).wrapping_add(len);
                    count += 1;
                    if upto[side].is_some_and(|upto| upto.wrapping_sub(end) < 1 << 31) {
                        again += 1;
                    } else {
                        upto[side] = Some(end);
                    }
                }
                if len == 0 && tcp[13] & 7 == 0 && random.below(100) < lost {
                    continue;
                }
                last[side] = last[side].max(now + rtt / 2 + random.below(jitter as usize + 1) as u64);
                flying.push((last[side], 1 - side, packet));
            }
        }
        let timers = ends[0].deadline(now).min(ends[1].deadline(now));
        now = flying.iter().map(|f| f.0).min().unwrap_or(u64::MAX).min(timers).clamp(now + 1, now + rtt.max(1000));
        while let Some(k) = (0..flying.len()).filter(|&k| flying[k].0 <= now).min_by_key(|&k| flying[k].0) {
            let (_, side, packet) = flying.remove(k);
            ends[side].deliver(now, 77, &packet);
        }
    }
    (count, again, now)
}

const PAIRS: [([bool; 2], &str); 4] =
    [([true, true], "ours to ours"), ([true, false], "ours to smoltcp"), ([false, true], "smoltcp to ours"), ([false, false], "smoltcp to smoltcp")];

/// The bounds for what `table` shows. Our probe comes after two round trips, and 50 ms later if one segment is in flight. A
/// peer may hold its ACK back for 10 ms. At 100 ms the retransmission timeout comes first, as it is 200 ms here.
pub(crate) fn check(calls: Calls) {
    for (kinds, name) in &PAIRS[..3] {
        let mut slowest = [0; 4];
        for (k, rtt) in [100, 1000, 20_000, 100_000].into_iter().enumerate() {
            for (again, lost, segments) in [false, true].into_iter().flat_map(|a| (1..=3).flat_map(move |l| (l..=10).map(move |s| (a, l, s)))) {
                let case = Tail { rtt, segments, lost, again };
                let (took, sent) = tail(calls, *kinds, case).unwrap_or_else(|| panic!("{name}, {case:?}: stuck"));
                let most = match (kinds[0], again) {
                    // smoltcp's timeout is a second, and doubles.
                    (false, false) => 1_020_000 + 2 * rtt,
                    (false, true) => 3_040_000 + 4 * rtt,
                    (true, false) => 65_000 + if rtt == 100_000 { 520_000 } else { 5 * rtt },
                    (true, true) => 275_000 + if rtt == 100_000 { 710_000 } else { 6 * rtt },
                };
                assert!(took <= most, "{name}, {case:?}: {took} us");
                assert!(!kinds[0] || sent <= segments + lost + again as usize + 1, "{name}, {case:?}: {sent} segments");
                if !again {
                    slowest[k] = slowest[k].max(took);
                }
            }
        }
        println!("lost tails, {name}: all come, after at most {:?} ms at 0.1, 1, 20 and 100 ms a round trip", slowest.map(|t| t as f64 / 1000.0));
        if kinds[0] {
            for (rtt, jitter) in [(100, 0), (100, 2000), (1000, 1000), (20_000, 0), (20_000, 20_000), (100_000, 30_000)] {
                let again: usize = [500, 30_000].map(|most| calm(calls, *kinds, rtt, jitter, most, 0, 8985).1).iter().sum();
                assert_eq!(again, 0, "{name}, {rtt} us and up to {jitter}: sent again without a loss");
            }
        }
    }
    // Where an ACK gets lost at the end, the probe gets another one. It took 73 ms for each message without probes.
    let (.., took) = calm(calls, [true, true], 100, 0, 30_000, 10, 1);
    assert!(took < 5_000_000, "{took} us with ACKs that get lost");
}

/// All cases, as a table.
pub(crate) fn table(calls: Calls) {
    for (kinds, name) in PAIRS {
        for rtt in [100, 1000, 20_000, 100_000] {
            for again in [false, true] {
                for lost in 1..=3 {
                    let row: Vec<String> = (1..=10)
                        .map(|segments| {
                            let got = (lost <= segments).then(|| tail(calls, kinds, Tail { rtt, segments, lost, again }).expect("it ends"));
                            got.map_or("-".into(), |(took, _)| format!("{:.1}", took as f64 / 1000.0))
                        })
                        .collect();
                    println!("{name}, {:>5.1} ms, last {lost}{}: {}", rtt as f64 / 1000.0, if again { " and the next" } else { "" }, row.join(" "));
                }
            }
        }
    }
    for (kinds, name) in PAIRS {
        for (rtt, jitter) in [(100, 0), (100, 100), (100, 2000), (1000, 0), (1000, 1000), (20_000, 0), (20_000, 5000), (20_000, 20_000), (100_000, 0), (100_000, 30_000)] {
            for most in [500, 30_000] {
                let runs: Vec<_> = (0..10).map(|seed| calm(calls, kinds, rtt, jitter, most, 0, seed + 1)).collect();
                let sum = |of: fn(&(usize, usize, u64)) -> usize| runs.iter().map(of).sum::<usize>();
                println!("{name}, no loss, {rtt} us and up to {jitter}, up to {most} bytes: {} segments, {} sent again", sum(|r| r.0), sum(|r| r.1));
            }
        }
    }
    for (kinds, name) in PAIRS {
        for (rtt, most) in [(100, 500), (100, 30_000), (1000, 30_000), (20_000, 30_000)] {
            for lost in [10] {
                let runs: Vec<_> = (0..10).map(|seed| calm(calls, kinds, rtt, 0, most, lost, seed + 1)).collect();
                let [count, again, took] = runs.iter().fold([0; 3], |sum, r| [sum[0] + r.0, sum[1] + r.1, sum[2] + r.2 as usize]);
                println!("{name}, {rtt} us, up to {most} bytes, {lost} % of the ACKs lost: {count} segments, {again} sent again, {} ms", took / 10_000);
            }
        }
    }
}
