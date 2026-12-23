// SPDX-License-Identifier: MIT

//! How long the retransmission timeout stays backed off, with a peer whose ACKs or whose text get lost, and with a round trip
//! that grows beyond it.

use super::*;

#[derive(Clone, Copy, Debug)]
struct Path {
    /// In percent, of the segments without text and of those with text.
    acks_lost: usize,
    text_lost: usize,
    /// The round trip in microseconds, and what it is from `later` on.
    round_trip: u64,
    later: u64,
    then: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Outcome {
    /// When all was there, or `None` if that took more than an hour.
    end: Option<u64>,
    segments: usize,
    /// How many of them had only text that was sent before.
    again: usize,
    /// The largest RTO of ours and the last, and the largest SRTT of who sends.
    largest: u64,
    last: u64,
    smoothed: u64,
}

/// `turns` messages of 1 to `most` bytes, to and fro. If `is_one_way`, all go the same way, one after the other.
/// With TRACE set, every segment is shown, and what its sender knows of the round trip.
fn talk_of(ours: [bool; 2], settings: Settings, path: Path, turns: usize, most: usize, is_one_way: bool, seed: u64) -> Outcome {
    let is_traced = std::env::var("TRACE").is_ok();
    let mut random = Random(seed);
    let plan = Plan { is_v6: false, mtu: 1500, rings: [1 << 16; 4], settings, is_lazy: false, is_attacked: false };
    let mut peers = [Peer::new(ours[0], true, &plan, &mut random), Peer::new(ours[1], false, &plan, &mut random)];
    let mut flying: BinaryHeap<(std::cmp::Reverse<(u64, u64)>, usize, Vec<u8>)> = BinaryHeap::new();
    let text = vec![7; most];
    let (mut now, mut packets, mut turn, mut turn_count, mut left, mut waits) = (0u64, 0u64, 0, 0, 0, 0);
    let mut upto: [Option<u32>; 2] = [None; 2];
    let mut out = Outcome::default();
    while now < 3_600_000 * MS {
        let mut has_come = false;
        while flying.peek().is_some_and(|(at, ..)| at.0.0 <= now) {
            let (_, side, packet) = flying.pop().unwrap();
            peers[side].arrives(now, packet);
            // smoltcp takes it only when it is asked what to send.
            has_come = true;
        }
        for side in 0..2 {
            let read = peers[side].read(1 << 16).len();
            if side != turn {
                waits -= read;
            }
        }
        if waits == 0 && left == 0 && peers[0].is_connected() && peers[1].is_connected() {
            if turn_count == turns {
                out.end = Some(now);
                return out;
            }
            turn_count += 1;
            turn = if is_one_way { 0 } else { 1 - turn };
            left = 1 + random.below(most);
            waits = left;
        }
        left -= peers[turn].write(&text[..left]);
        for side in 0..2 {
            for packet in peers[side].sends(now) {
                packets += 1;
                let tcp = &packet[20..];
                let len = tcp.len() - (tcp[12] >> 4) as usize * 4;
                let number = |at: usize| u32::from_be_bytes(tcp[at..at + 4].try_into().unwrap());
                let lost = tcp[13] & 7 == 0 && random.below(100) < if len == 0 { path.acks_lost } else { path.text_lost };
                if is_traced {
                    let timing = if let Peer::Ours(end) = &peers[side] { end.timing() } else { [0; 6] };
                    println!(
                        "{:10.1} ms {side} {} + {len}, ack {}{}, RTO {} ms, SRTT {} ms, 4 RTTVAR {} ms, timed {}", now as f64 / 1000.0,
                        number(4), number(8), if lost { ", lost" } else { "" }, timing[0] / MS, timing[1] / 8 / MS, timing[2] / MS,
                        if timing[3] == 0 { "none".into() } else { format!("to {} since {} ms", timing[4], timing[5] / MS) },
                    );
                }
                if len != 0 {
                    let end = number(4).wrapping_add(len as u32);
                    out.segments += 1;
                    if upto[side].is_some_and(|upto| upto.wrapping_sub(end) < 1 << 31) {
                        out.again += 1;
                    } else {
                        upto[side] = Some(end);
                    }
                }
                if !lost {
                    let round_trip = if now < path.later { path.round_trip } else { path.then };
                    flying.push((std::cmp::Reverse((now + round_trip / 2, packets)), 1 - side, packet));
                }
            }
            if let Peer::Ours(end) = &peers[side] {
                let timing = end.timing();
                out.last = timing[0];
                out.largest = out.largest.max(out.last);
                // The other end may have measured only until our first text came.
                if side == turn {
                    out.smoothed = out.smoothed.max(timing[1] / 8);
                }
            }
        }
        let next = [peers[0].deadline(now), peers[1].deadline(now), flying.peek().map_or(NEVER, |(at, ..)| at.0.0)];
        now = if has_come { now + 1 } else { next.into_iter().min().unwrap().max(now + 1) };
    }
    out
}

fn settings(sack: bool, timestamps: bool, probes: bool) -> Settings {
    let mut settings = PLAIN;
    (settings[0], settings[7], settings[8]) = (200 * MS, timestamps as u64, 1);
    (settings[10], settings[11]) = (sack as u64, 1);
    settings[12] = if probes { 50 * MS } else { NEVER };
    settings
}

const ALL: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

/// How long it takes with both ends ours, and that nothing but a round trip ever counts as one.
pub fn test() {
    // Seconds for ten runs of 200 messages with the seeds 1 to 10: without and with SACK, and then the same with timestamps.
    let bounds = [
        ((10, 0), [200, 20, 160, 20]),
        ((30, 0), [6000, 600, 1600, 350]),
        ((50, 0), [36_000, 36_000, 12_000, 5000]),
        ((60, 0), [36_000, 36_000, 36_000, 18_000]),
        ((0, 10), [500, 150, 450, 130]),
        ((0, 30), [14_000, 9000, 4000, 2000]),
    ];
    for ((acks_lost, text_lost), bounds) in bounds {
        for ((sack, timestamps), bound) in ALL.into_iter().zip(bounds) {
            let path = Path { acks_lost, text_lost, round_trip: 1000, later: NEVER, then: 0 };
            let runs = (1..=10).map(|seed| talk_of([true; 2], settings(sack, timestamps, true), path, 200, 30_000, true, seed));
            let (mut total, mut smoothed) = (0, 0);
            for run in runs {
                total += run.end.unwrap_or(3_600_000 * MS) / 1_000_000;
                smoothed = smoothed.max(run.smoothed);
            }
            let what = format!("ACKs {acks_lost} %, text {text_lost} %, SACK {sack}, timestamps {timestamps}");
            assert!(total <= bound, "{what}: {total} s");
            // No timeout ever counts as a round trip, and the least is 200 ms. After a lost ACK, new text may bring the next in
            // less time, which is the timed segment's then.
            assert!(smoothed < 150 * MS, "{what}: SRTT was {} ms, and the round trip takes 1 ms", smoothed / MS);
        }
    }
    // Once the round trip is longer than RTO, all goes out twice until RTO has grown, and not for ever (Karn).
    for (sack, timestamps) in ALL {
        let path = Path { acks_lost: 0, text_lost: 0, round_trip: 1000, later: 100 * MS, then: 3000 * MS };
        let run = talk_of([true; 2], settings(sack, timestamps, true), path, 200, 30_000, true, 1);
        assert!(run.end.is_some() && run.again <= 8, "SACK {sack}, timestamps {timestamps}: {run:?}");
        assert!(run.largest <= 10_000 * MS, "SACK {sack}, timestamps {timestamps}: {run:?}");
    }
    println!("connections: with ACKs and text lost, RTO is backed off only until a round trip shows");
}

/// The same with smoltcp at either end or at both. ONE=OURS,OURS,SACK,TIMESTAMPS,ACKS_LOST,TEXT_LOST,ONE_WAY,SEED,PROBES
/// is for one run alone.
pub fn table() {
    if let Ok(one) = std::env::var("ONE") {
        let v: Vec<u64> = one.split(',').map(|x| x.parse().unwrap()).collect();
        let path = Path { acks_lost: v[4] as usize, text_lost: v[5] as usize, round_trip: 1000, later: NEVER, then: 0 };
        let settings = settings(v[2] == 1, v[3] == 1, v[8] == 1);
        println!("{:?}", talk_of([v[0] == 1, v[1] == 1], settings, path, 200, 30_000, v[6] == 1, v[7]));
        return;
    }
    let names = [([true, true], "ours to ours"), ([true, false], "ours to smoltcp"), ([false, true], "smoltcp to ours"), ([false, false], "smoltcp to smoltcp")];
    for is_one_way in [false, true] {
        for (acks_lost, text_lost) in [(10, 0), (30, 0), (50, 0), (60, 0), (0, 10), (0, 30), (0, 50), (30, 30)] {
            for (ours, name) in names {
                for (sack, timestamps) in ALL {
                    if ours == [false, false] && (!sack || timestamps) {
                        continue;
                    }
                    let path = Path { acks_lost, text_lost, round_trip: 1000, later: NEVER, then: 0 };
                    let runs: Vec<_> =
                        (0..10).map(|seed| talk_of(ours, settings(sack, timestamps, true), path, 200, 30_000, is_one_way, seed + 1)).collect();
                    let mut times: Vec<f64> = runs.iter().map(|r| r.end.unwrap_or(3_600_000 * MS) as f64 / 1e6).collect();
                    times.sort_by(f64::total_cmp);
                    let (segments, again) = runs.iter().fold((0, 0), |s, r| (s.0 + r.segments, s.1 + r.again));
                    println!(
                        "{}, ACKs {acks_lost} %, text {text_lost} %, {name}, SACK {sack}, timestamps {timestamps}: {:.1} s (median), {:.1} at most, \
                         {:.1} % again, largest RTO {:.1} s", if is_one_way { "one way" } else { "to and fro" }, times[5], times[9],
                        again as f64 * 100.0 / segments as f64, runs.iter().map(|r| r.largest).max().unwrap() as f64 / 1e6,
                    );
                }
            }
        }
    }
    for (sack, timestamps) in ALL {
        for then in [1000, 3000, 10_000] {
            let path = Path { acks_lost: 0, text_lost: 0, round_trip: 1000, later: 100 * MS, then: then * MS };
            let r = talk_of([true, true], settings(sack, timestamps, true), path, 200, 30_000, true, 1);
            println!("round trip from 1 ms to {then} ms, SACK {sack}, timestamps {timestamps}: {r:?}");
        }
    }
}
