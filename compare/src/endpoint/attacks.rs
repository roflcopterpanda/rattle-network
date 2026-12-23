// SPDX-License-Identifier: MIT

//! Attacks on SACK and CUBIC from a security review. `show` prints what happens, and `test` holds those to a bound that
//! once worked.

use super::*;

const LARGE: usize = 1 << 22;

fn settings(sack: bool, is_cubic: bool, times: bool) -> Settings {
    let mut s = PLAIN;
    (s[7], s[8], s[9], s[10], s[11]) = (times as u64, 1, 0, sack as u64, is_cubic as u64);
    s
}

/// A peer with an MSS of 1000, a window of 65535 * 128 bytes, and a clock that starts at 5.
fn open(settings: Settings, ring: usize) -> Play {
    let mut p = Play::new(settings, 65536, ring, false);
    let times = (settings[7] != 0).then_some((5, 0));
    p.put(Seg { permitted: true, mss: Some(1000 + 12 * settings[7] as u16), scale: Some(7), times, window: 65535, ..syn() });
    let reply = p.get();
    assert_eq!((reply.permitted, reply.times.is_some()), (settings[10] != 0, settings[7] != 0));
    p.put(Seg { times, ..seg("A", R, L, 65535, b"") });
    p.quiet();
    p
}

/// An honest receiver behind a path without a limit: what it has, and its latest blocks.
#[derive(Default)]
struct Receiver {
    next: u32,
    runs: Vec<(u32, u32)>,
}

impl Receiver {
    fn takes(&mut self, from: u32, to: u32) {
        let (mut from, mut to) = (from, to);
        self.runs.retain(|r| {
            let apart = r.1 < from || to < r.0;
            if !apart {
                (from, to) = (from.min(r.0), to.max(r.1));
            }
            apart
        });
        self.runs.insert(0, (from, to));
        while let Some(k) = self.runs.iter().position(|r| r.0 <= self.next) {
            self.next = self.next.max(self.runs.remove(k).1);
        }
    }
    fn ack(&self, most: usize) -> Seg {
        let sack = self.runs.iter().take(most).map(|r| (L.wrapping_add(r.0), L.wrapping_add(r.1))).collect();
        Seg { sack, ..seg("A", R, L.wrapping_add(self.next), 65535, b"") }
    }
}

struct Look {
    now: u64,
    /// cwnd, ssthresh, phase, again, lost, ranges
    c: [u64; 6],
    /// RCV.NXT of the peer
    there: u32,
}

/// Runs the endpoint against the receiver. `loses` is told the time, the start and how often that start was sent.
/// `echo` changes the timestamp that the peer echoes.
fn run(
    p: &mut Play, trip: u64, until: u64, echo: &dyn Fn(u32) -> u32, loses: &mut dyn FnMut(u64, u32, u32) -> bool,
    see: &mut dyn FnMut(Look),
) -> Receiver {
    let mut r = Receiver::default();
    let mut acks: VecDeque<(u64, Seg)> = VecDeque::new();
    let mut count = std::collections::HashMap::new();
    let end = p.now + until;
    let text = vec![1; 1 << 16];
    while p.now < end {
        while p.end.write(&text) != 0 {}
        while let Some(s) = p.maybe() {
            let at = s.seq.wrapping_sub(L);
            let n = count.entry(at).or_insert(0);
            *n += 1;
            if s.text.is_empty() || loses(p.now, at, *n) {
                continue;
            }
            r.takes(at, at + s.text.len() as u32);
            let mut a = r.ack(if s.times.is_some() { 3 } else { 4 });
            a.times = s.times.map(|(v, _)| (5 + (p.now / 1024) as u32, echo(v)));
            acks.push_back((p.now + trip, a));
        }
        see(Look { now: p.now, c: p.end.congestion(), there: r.next });
        let next = acks.front().map_or(NEVER, |a| a.0).min(p.end.deadline());
        p.now = next.max(p.now).min(end);
        while acks.front().is_some_and(|a| a.0 <= p.now) {
            let a = acks.pop_front().unwrap().1;
            p.put(a);
        }
    }
    r
}

const KINDS: [(&str, bool, bool); 3] = [("NewReno, no SACK", false, false), ("SACK, NewReno", true, false), ("SACK, CUBIC", true, true)];

/// Segment 20 is lost `times` times, and what is behind it all arrives. Gives cwnd before that, the time in ms and ssthresh
/// at the timeout, and the largest cwnd later.
fn threshold_of(sack: bool, cubic: bool, times: u32) -> (u64, Option<(u64, u64)>, u64) {
    let mut p = open(settings(sack, cubic, false), LARGE);
    let (mut before, mut after, mut largest) = (0, None, 0);
    run(&mut p, 10 * MS, 1500 * MS, &|v| v, &mut |_, at, n| at == 20_000 && n <= times, &mut |l| {
        if after.is_none() {
            if l.c[2] == 3 {
                after = Some((l.now / MS, l.c[1]));
            } else if l.c[2] == 0 {
                before = l.c[0];
            }
        } else {
            largest = largest.max(l.c[0]);
        }
    });
    (before, after, largest)
}

/// SND.NXT - SND.UNA counts what the peer has, so ssthresh after a timeout can't be taken from it alone.
fn threshold_of_a_timeout() {
    println!("\n== ssthresh after a timeout. First segment 20 lost 2 times, round trip 10 ms, nothing else is ever lost");
    for (name, sack, cubic) in KINDS {
        for times in [1, 2] {
            let (before, after, largest) = threshold_of(sack, cubic, times);
            println!("{name:18} lost {times}x: cwnd before {before:8}, (ms, ssthresh) at the timeout {after:?}, largest cwnd later {largest}");
        }
    }
}

/// The same behind a link that carries 20 segments a round trip and has a queue of 20. Gives ssthresh of each kind with a
/// timeout.
fn overshoot() -> Vec<u64> {
    let mut thresholds = vec![];
    println!("\n== a link of 20 segments each round trip of 10 ms, queue 20: what the queue drops in the second after a timeout");
    for (name, sack, cubic) in KINDS {
        let mut p = open(settings(sack, cubic, false), LARGE);
        let dropped = std::cell::Cell::new(0u32);
        let (mut queued, mut then, mut hits) = (0.0f64, 0u64, 0);
        let mut at_timeout = None;
        run(&mut p, 10 * MS, 2500 * MS, &|v| v, &mut |now, at, _| {
            queued = (queued - (now - then) as f64 * 2.0).max(0.0);
            then = now;
            // One segment is lost with its first repetition, once the connection runs steadily.
            if at == 1_000_000 && hits < 2 { hits += 1; return true }
            if queued + 1000.0 > 40_000.0 { dropped.set(dropped.get() + 1); return true }
            queued += 1000.0;
            false
        }, &mut |l| {
            if at_timeout.is_none() && l.c[2] == 3 && l.there == 1_000_000 {
                at_timeout = Some((l.now, l.c[1], dropped.get()));
            }
            if let Some((t, threshold, before)) = at_timeout && l.now >= t + 1000 * MS {
                println!("{name:18} timeout at {} ms, ssthresh {threshold}: {} segments dropped before it, {} in the second after, cwnd now {}", t / MS, before, dropped.get() - before, l.c[0]);
                at_timeout = Some((u64::MAX - 2000 * MS, threshold, before));
            }
        });
        match at_timeout {
            Some(a) => thresholds.push(a.1),
            None => println!("{name:18} no timeout"),
        }
    }
    thresholds
}

/// More holes than the scoreboard has ranges.
fn many_holes() {
    println!("\n== N separate segments of one flight (about 500 segments) are lost once each, round trip 50 ms");
    for (name, sack, cubic) in KINDS {
        for holes in [1u32, 8, 15, 16, 17, 18, 20, 24, 32, 64, 128] {
            for gap in [2u32, 4] {
                let mut p = open(settings(sack, cubic, false), LARGE);
                let first = 800_000;
                let last = first + 1000 * gap * holes;
                let (mut began, mut timeouts, mut was, mut done, mut again) = (None, 0, 0, None, 0u32);
                run(&mut p, 50 * MS, 60_000 * MS, &|v| v, &mut |now, at, n| {
                    let is_in = at >= first && at < last;
                    if is_in && n > 1 && at / 1000 % gap != 0 { again += 1 }
                    let lost = is_in && at / 1000 % gap == 0 && n == 1;
                    if lost && began.is_none() { began = Some(now) }
                    lost
                }, &mut |l| {
                    if done.is_none() {
                        if l.c[2] == 3 && was != 3 { timeouts += 1 }
                        if l.there >= last { done = Some(l.now) }
                    }
                    was = l.c[2];
                });
                let took = (done.unwrap_or(u64::MAX) - began.unwrap()) / MS;
                println!("{name:18} {holes:4} holes, each {gap}th segment: all there after {took:6} ms, {timeouts} timeouts, {again} segments sent that the peer had");
            }
        }
    }
}

/// The peer echoes older timestamps than it got. CUBIC takes the round trip from there.
fn inflated_round_trip() {
    println!("\n== CUBIC in congestion avoidance, true round trip 100 ms, one loss each 60 s: cwnd in segments each 5 s");
    for old in [0u32, 1000, 5000, 10_000, 20_000, 50_000] {
        let mut p = open(settings(true, true, true), LARGE);
        let (mut windows, mut next) = (vec![], 60_000 * MS);
        run(&mut p, 100 * MS, 100_000 * MS, &|v| v.wrapping_sub(old), &mut |now, at, n| {
            let lost = at == 100_000 && n == 1 || now > next;
            if now > next { next += 60_000 * MS }
            lost
        }, &mut |l| {
            if windows.len() as u64 * 5000 * MS <= l.now { windows.push(l.c[0] / 1000) }
        });
        println!("echo {old:6} ms too old: {windows:?}");
    }
}

/// What arrives of CUBIC in this time if one segment is lost each 2 s, and the largest cwnd. The peer echoes a timestamp that
/// is `old` ms too old, or none at all.
fn sent_with_echo(old: Option<u32>, time: u64) -> (u64, u64) {
    let mut p = open(settings(true, true, old.is_some()), 1 << 24);
    let (mut next, mut most, mut there, mut was) = (300 * MS, 0, 0u64, 0u32);
    run(&mut p, 100 * MS, time, &|v| v.wrapping_sub(old.unwrap_or(0)), &mut |now, _, _| {
        let lost = now >= next;
        if lost { next = now + 2000 * MS }
        lost
    }, &mut |l| {
        (most, there) = (most.max(l.c[0]), there + l.there.wrapping_sub(was) as u64);
        was = l.there;
    });
    (there, most)
}

fn greedy() {
    println!("\n== true round trip 100 ms, a segment is lost each 2 s: MB that arrive in 60 s");
    for old in [None, Some(0), Some(1000), Some(5000), Some(10_000), Some(20_000), Some(50_000)] {
        let (there, most) = sent_with_echo(old, 60_000 * MS);
        let name = old.map_or("no timestamps".into(), |o| format!("echo {o} ms old"));
        println!("{name:18}: {:8.1} MB, largest cwnd {} segments", there as f64 / 1e6, most / 1000);
    }
}

/// How much one ACK gets out of us, if the peer claims what it never got.
fn optimistic() {
    println!("\n== a peer acknowledges at once what it can't have: bytes that we send and it sends, within 0 ms");
    for name in ["blocks", "ACKs"] {
        for cubic in [false, true] {
            let mut p = open(settings(true, cubic, false), LARGE);
            let text = vec![1; LARGE];
            p.end.write(&text);
            let (mut out, mut into, mut acks, mut end) = (0u64, 0u64, 0, 0u32);
            loop {
                let mut n = 0;
                while let Some(s) = p.maybe() {
                    n += 1;
                    out += s.text.len() as u64;
                    end = end.max(s.seq.wrapping_sub(L) + s.text.len() as u32);
                }
                if n == 0 || acks == 2000 { break }
                acks += 1;
                let a = if name == "blocks" {
                    into += 52;
                    Seg { sack: vec![(L + 1, L + end)], ..seg("A", R, L, 65535, b"") }
                } else {
                    into += 40;
                    seg("A", R, L.wrapping_add(end), 65535, b"")
                };
                p.put(a);
            }
            println!("{name:6} cubic {cubic:5}: sent {out} for {into} ({acks} ACKs, {:.0} times), {:?}", out as f64 / into as f64, p.end.congestion());
        }
    }
}

/// The application writes one segment each 20 ms with a round trip of 10 ms.
fn little(p: &mut Play, at: &mut u32, turns: u64) {
    for _ in 0..turns {
        p.end.write(&[1; 1000]);
        while p.maybe().is_some() {}
        p.wait(10);
        *at += 1000;
        p.put(seg("A", R, L.wrapping_add(*at), 65535, b""));
        while p.maybe().is_some() {}
        p.wait(10);
    }
}

/// How much goes out at once after so many seconds of that.
fn burst_after(sack: bool, cubic: bool, seconds: u64) -> (u64, usize) {
    let mut p = open(settings(sack, cubic, false), LARGE);
    little(&mut p, &mut 0, seconds * 50);
    p.end.write(&vec![1; LARGE]);
    let mut burst = 0;
    while let Some(s) = p.maybe() { burst += s.text.len() }
    (p.end.congestion()[0], burst)
}

/// An application that sends little must not let cwnd grow.
fn little_text() {
    println!("\n== one segment each 20 ms, round trip 10 ms, for so long, and then all at once: how much goes out in one burst");
    for (name, sack, cubic) in KINDS {
        for seconds in [1u64, 10, 60, 600] {
            let (window, burst) = burst_after(sack, cubic, seconds);
            println!("{name:18} {seconds:4} s: cwnd {window}, burst {burst}");
        }
    }
}

/// CUBIC after a loss: bulk for a while, then little for so many seconds, and then bulk again. Gives cwnd at the end of the
/// pause and 1 s later.
fn cubic_after_a_pause(seconds: u64) -> (u64, u64) {
    let mut p = open(settings(true, true, false), LARGE);
    let mut at = 0u32;
    let bulk = |p: &mut Play, at: &mut u32, trips: u64, hole: u64| {
        for k in 0..trips {
            let len = p.end.look()[6] as usize;
            p.end.write(&vec![1; LARGE - len]);
            let from = *at;
            let mut sent = 0;
            while let Some(s) = p.maybe() { sent += s.text.len() as u32 }
            p.wait(20);
            if k == hole {
                p.put(Seg { sack: vec![(L + from + 1000, L + from + sent)], ..seg("A", R, L + from, 65535, b"") });
                while let Some(s) = p.maybe() { sent = sent.max(s.seq.wrapping_sub(L) - from + s.text.len() as u32) }
                p.wait(20);
            }
            *at += sent;
            p.put(seg("A", R, L + *at, 65535, b""));
        }
    };
    bulk(&mut p, &mut at, 20, 5);
    // What was written goes out first. Then there is little.
    while p.end.look()[6] != 0 {
        while let Some(s) = p.maybe() { at = at.max(s.seq.wrapping_sub(L) + s.text.len() as u32) }
        p.wait(20);
        p.put(seg("A", R, L + at, 65535, b""));
    }
    little(&mut p, &mut at, seconds * 50);
    let before = p.end.congestion()[0];
    bulk(&mut p, &mut at, 50, NEVER);
    (before, p.end.congestion()[0])
}

/// Two connections with the same application, network and peer, but that the second peer echoes any timestamps. RTO can't
/// differ, since it is always a minute. Then cwnd is the same after each step. It grows with an ACK only if the last flight
/// left no room for one more segment, and in slow start it does then.
fn test_windows_of_random_senders() {
    let mut random = Random(9438);
    let (mut grew, mut kept, mut limited) = (0, 0, 0);
    for round in 0..400 {
        let mut set = settings(round % 2 == 0, round % 3 != 0, true);
        (set[0], set[9]) = (60_000 * MS, (round / 2 % 2) as u64);
        let mut both = [open(set, 1 << 20), open(set, 1 << 20)];
        let trip = [1, 10, 50, 200][random.below(4)];
        let mut r = Receiver::default();
        let mut wrote = 0;
        for _ in 0..150 {
            let more = [0, 1, 700, 1000, 5000, 100_000, 1 << 20][random.below(7)];
            let taken = both.each_mut().map(|p| p.end.write(&vec![1; more]));
            assert_eq!(taken[0], taken[1]);
            wrote += taken[0] as u32;
            let mut acks = vec![];
            while let Some(s) = both[0].maybe() {
                let other = both[1].get();
                assert_eq!((s.seq, s.text.len()), (other.seq, other.text.len()));
                let at = s.seq.wrapping_sub(L);
                if !s.text.is_empty() && random.below(200) != 0 {
                    r.takes(at, at + s.text.len() as u32);
                    acks.push(Seg { times: s.times.map(|(v, _)| (5, v)), ..r.ack(if set[10] != 0 { 3 } else { 0 }) });
                }
            }
            both[1].quiet();
            assert!(r.next <= wrote);
            let p = &both[0].end;
            let (look, before) = (p.look(), p.congestion());
            let flight = (look[3] as u32).wrapping_sub(look[2] as u32) as u64;
            let mss = look[9];
            let has_room = flight + mss <= before[0];
            limited += has_room as u32;
            both.iter_mut().for_each(|p| p.wait(trip));
            for (k, ack) in acks.iter().enumerate() {
                if acks.len() > 1 && random.below(3) == 0 && k + 1 < acks.len() {
                    continue;
                }
                let was = both[0].end.congestion();
                let old = both[0].end.look()[2] as u32;
                both[0].put(ack.clone());
                let echo = ack.times.map(|(v, e)| (v, e.wrapping_sub([0, 1, 1000, 100_000, 1 << 30][random.below(5)])));
                both[1].put(Seg { times: echo, ..ack.clone() });
                let (now, new) = (both[0].end.congestion(), both[0].end.look()[2] as u32);
                assert_eq!(now, both[1].end.congestion(), "the echo changes cwnd");
                if was[2] == 2 {
                    // Without SACK each duplicate ACK stands for a segment that left the network.
                } else if has_room {
                    assert!(now[0] <= was[0], "cwnd grows from {} to {} with {flight} in flight", was[0], now[0]);
                    kept += 1;
                } else if was[2] == 0 && now[2] == 0 && old != new && was[0] < was[1] {
                    assert!(now[0] > was[0], "slow start stays at {} with {flight} in flight", was[0]);
                    grew += 1;
                }
            }
            if acks.is_empty() && flight != 0 {
                // The last of a flight was lost.
                both.iter_mut().for_each(|p| p.now = p.end.deadline().max(p.now));
            }
        }
    }
    println!("cwnd: 400 pairs of random senders, {grew} ACKs that let it grow, {kept} that must not, {limited} flights with room");
    assert!(grew > 1000 && kept > 1000);
}

pub fn test() {
    // The round trip of CUBIC is what our own clock says, whatever the peer echoes.
    let honest = sent_with_echo(Some(0), 20_000 * MS);
    for old in [1000, 10_000, 50_000] {
        assert_eq!(sent_with_echo(Some(old), 20_000 * MS), honest, "echo {old} ms too old");
    }
    // Without that it would still grow: 10 segments are the initial window.
    assert!(honest.1 >= 60_000, "{honest:?}");
    // After a timeout ssthresh is no more than what cwnd let into the network, by RFC 5681 a half, by RFC 9438 0.7 of it.
    for (name, sack, cubic) in KINDS {
        let (before, after, _) = threshold_of(sack, cubic, 2);
        let (_, threshold) = after.expect("a timeout");
        assert!((2000..=if cubic { before * 7 / 10 } else { before / 2 }).contains(&threshold), "{name}: {threshold} of {before}");
    }
    // The path holds 40 segments.
    let thresholds = overshoot();
    assert!(thresholds.len() == 3 && thresholds.iter().all(|t| *t <= 60_000), "{thresholds:?}");
    for (name, sack, cubic) in KINDS {
        for seconds in [1, 60] {
            assert_eq!(burst_after(sack, cubic, seconds), (10_000, 10_000), "{name} after {seconds} s");
        }
    }
    // The time in which CUBIC wasn't used doesn't count, but it grows on afterwards.
    let (short, long) = (cubic_after_a_pause(0), cubic_after_a_pause(60));
    println!("CUBIC's cwnd after a pause of 0 and 60 s, and after 1 s more: {short:?} {long:?}");
    assert!(long.0 == short.0 && long.1 > long.0 && long.1 <= short.1 * 11 / 10);
    test_windows_of_random_senders();
    test_repeats();
    test_which_window_counts();
}

/// Text from before the window, which anybody may forge who guesses an ACK number, `every` so many microseconds. Gives how
/// many ACKs go out in `turns` of them, and all the blocks in these, counted back from RCV.NXT.
fn forged_repeats(sack: bool, is_right: bool, every: u64, turns: u32) -> (u32, Vec<(i32, i32)>) {
    let mut p = open(settings(sack, true, false), 65536);
    p.end.write(&[1; 5000]);
    while p.maybe().is_some() {}
    let (mut n, mut seen) = (0, vec![]);
    for k in 0..turns {
        p.put(seg("A", R.wrapping_sub(1 + k * 2_000_000), if is_right { L } else { L.wrapping_add(4_000_000 + k * 4_000_000) }, 1, &[7]));
        while let Some(s) = p.maybe() {
            // Our own text goes out again meanwhile.
            n += u32::from(s.text.is_empty());
            seen.extend(s.sack.iter().map(|b| (b.0.wrapping_sub(R) as i32, b.1.wrapping_sub(R) as i32)));
        }
        p.now += every;
    }
    (n, seen)
}

/// One byte from `behind` before RCV.NXT, after `before` others: all blocks that the peer hears of.
fn told_of(behind: u32, before: u32, is_right: bool) -> Vec<(u32, u32)> {
    let mut p = open(settings(true, true, false), 65536);
    for _ in 0..before {
        p.put(seg("A", R.wrapping_sub(2_000_000), L, 65535, &[7]));
        assert_eq!(p.get().sack, vec![], "the block of a segment from long ago");
    }
    p.put(seg("A", R.wrapping_sub(behind), if is_right { L } else { L + 9000 }, 65535, &[7]));
    // Something else that needs an ACK would take along a block that waits.
    let mut all: Vec<Seg> = std::iter::from_fn(|| p.maybe()).collect();
    p.put(seg("A", R, L, 65535, &[8]));
    p.put(seg("A", R + 1, L, 65535, &[9]));
    p.now += 1000 * MS;
    all.extend(std::iter::from_fn(|| p.maybe()));
    assert_eq!(all.last().map(|s| s.ack), Some(R + 2));
    all.into_iter().flat_map(|s| s.sack).collect()
}

fn show_repeats() {
    println!("\n== 1000 forged segments with any old sequence number, with one byte");
    for (sack, is_right) in [(false, false), (true, false), (false, true), (true, true)] {
        println!("SACK {sack}, ACK number right {is_right}: (ACKs, blocks) {:?}", forged_repeats(sack, is_right, 0, 1000));
    }
}

fn test_repeats() {
    for sack in [false, true] {
        for is_right in [false, true] {
            let (n, blocks) = forged_repeats(sack, is_right, 0, 1000);
            assert!((1..=11).contains(&n), "SACK {sack}: {n} ACKs at once");
            assert!(blocks.iter().all(|b| b.0 >= -65536), "{blocks:?}");
            let (n, _) = forged_repeats(sack, is_right, 10 * MS, 1000);
            // An ACK may also go with text of ours. A challenge has a limit of its own, of one in a second (RFC 5961, 7).
            let some = if is_right { 90..=110 } else { 5..=11 };
            assert!(some.contains(&n), "SACK {sack}: {n} ACKs in 10 s");
        }
    }
    let block = |behind| vec![(R.wrapping_sub(behind), R.wrapping_sub(behind - 1))];
    for behind in [1, 1000, 65536] {
        assert_eq!(told_of(behind, 0, true), block(behind));
        assert_eq!(told_of(behind, 9, true), block(behind));
        assert_eq!(told_of(behind, 10, true), [], "without its ACK");
        assert_eq!(told_of(behind, 0, false), [], "with a wrong ACK number");
    }
    for behind in [65537, 2_000_000, 1 << 30] {
        assert_eq!(told_of(behind, 0, true), []);
    }
}

/// The peer's text and our ACKs cross, and a part of its text comes late. That part has the newest ACK, but an old number.
/// The window that it has counts, and nothing goes beyond that.
fn test_which_window_counts() {
    let mut p = open(settings(true, true, false), 65536);
    p.put(seg("A", R + 100, L, 40, b""));
    p.end.write(&[1; 60_000]);
    let mut end = 0;
    let mut sent = |p: &mut Play| {
        while let Some(s) = p.maybe() {
            end = end.max(s.seq.wrapping_sub(L) + s.text.len() as u32);
        }
        end
    };
    assert_eq!(sent(&mut p), 5000, "a window of 40 * 128");
    p.put(seg("A", R, L + 4000, 9, &[7; 100]));
    assert_eq!(sent(&mut p), 5000, "a window of 9 * 128 from 4000 on");
    p.put(seg("A", R + 100, L + 5000, 30, b""));
    assert_eq!(sent(&mut p), 8000, "a window of 30 * 128 from 5000 on");
    // Two ACKs with the same numbers that come in the wrong order: the peer has taken nothing back.
    p.put(seg("A", R + 100, L + 8000, 40, b""));
    p.put(seg("A", R + 100, L + 8000, 10, b""));
    assert_eq!(sent(&mut p), 13_000, "a window of 40 * 128 from 8000 on");
    p.put(seg("A", R + 100, L + 13_000, 40, b""));
    p.put(seg("A", R + 100, L + 13_000, 0, b""));
    assert_eq!(sent(&mut p), 13_000, "a window that shuts");
}

/// Blocks in segments with other acknowledgment or sequence numbers.
fn blind_blocks() {
    println!("\n== forged blocks: what changes congestion control");
    let s = 1000;
    for (name, seq, ack) in [
        ("both right", R, L), ("sequence in the window", R.wrapping_add(30_000), L), ("sequence beyond it", R.wrapping_add(70_000), L),
        ("ACK one too low", R, L - 1), ("ACK one too high", R, L + 1), ("ACK far too high", R, L + 1_000_000),
    ] {
        let mut p = open(settings(true, true, false), LARGE);
        p.end.write(&vec![1; 100_000]);
        while p.maybe().is_some() {}
        let before = p.end.congestion();
        p.put(Seg { sack: vec![(L + s, L + 9 * s)], ..seg("A", seq, ack, 65535, b"") });
        let mut n = 0;
        while p.maybe().is_some() { n += 1 }
        println!("{name:24}: {before:?} -> {:?}, {n} segments go out", p.end.congestion());
    }
}

/// The peer has everything but the first segment, for ever, or takes everything back.
fn never_acknowledged() {
    println!("\n== a peer that tells of all but the first segment, which it never gets, for a day");
    for user in [NEVER, 60_000 * MS] {
        for shuts in [false, true] {
            let mut set = settings(true, true, false);
            set[3] = user;
            let mut p = open(set, 65536);
            p.end.write(&vec![1; 65536]);
            let (mut sent, mut closed, mut end) = (0u64, None, 0);
            let mut turn = 0u32;
            while p.now < 86_400_000 * MS && closed.is_none() {
                while let Some(s) = p.maybe() {
                    sent += 1;
                    if s.flags.contains('R') { closed = Some(p.now / MS) }
                    if !s.text.is_empty() { end = end.max(s.seq.wrapping_sub(L) + s.text.len() as u32) }
                }
                if closed.is_some() { break }
                p.now = p.end.deadline().min(p.now + 20_000 * MS).max(p.now + MS);
                turn += 1;
                let window = if shuts && turn % 2 == 0 { 0 } else { 65535 };
                p.put(Seg { sack: vec![(L + 1000, L + end.max(1001))], ..seg("A", R, L, window, b"") });
            }
            println!("user timeout {:?}, window shut now and then {shuts}: {sent} segments, closed at {closed:?} ms", (user != NEVER).then_some(user / MS));
        }
    }
}

/// Every setting of the timers and windows at once: does what waits always have a deadline, and does it end?
fn waits() {
    println!("\n== random peers with SACK, windows that shut, and small MSS: any state in which text waits and no timer runs");
    let mut random = Random(11477);
    let (mut steps, mut stuck, mut without, mut endless) = (0u64, 0, 0, 0);
    for round in 0..3000 {
        let mut set = settings(random.below(4) != 0, random.below(2) == 0, random.below(2) == 0);
        (set[8], set[9]) = (random.below(4).min(1) as u64, random.below(2) as u64);
        set[5] = [13, 24, 36, 60, 536, 1460][random.below(6)];
        let mut p = Play::new(set, [1, 64, 4096][random.below(3)], [1, 100, 5000, 70_000][random.below(4)], false);
        let times = (set[7] != 0).then_some((5, 0));
        p.put(Seg { permitted: true, mss: Some([1, 48, 60, 536][random.below(4)]), times, window: 3000, ..syn() });
        if p.maybe().is_none() { continue }
        p.put(Seg { times, ..seg("A", R, L, 3000, b"") });
        let total = 1 + random.below(20_000);
        let (mut wrote, mut r) = (0, Receiver::default());
        let mut closed = false;
        for step in 0..100_000u64 {
            steps += 1;
            if wrote < total { wrote += p.end.write(&vec![round as u8; total - wrote]) }
            if wrote == total && !closed { p.end.close(); closed = true }
            let (mut n, wild) = (0, step < 60);
            let mut acks = vec![];
            while let Some(s) = p.maybe() {
                n += 1;
                if n > 5000 { endless += 1; break }
                let at = s.seq.wrapping_sub(L);
                let len = s.text.len() as u32 + s.flags.contains('F') as u32;
                if len != 0 && !(wild && random.below(3) == 0) {
                    r.takes(at, at + len);
                    acks.push(r.ack(3));
                }
            }
            if r.next == total as u32 + 1 { 
                p.put(Seg { times: times.map(|t| (t.0, 0)), ..r.ack(0) });
                break;
            }
            if p.end.deadline() == NEVER { without += 1; println!("no deadline: round {round}, {:?} {:?}", p.end.look(), p.end.congestion()); break }
            if p.end.deadline() <= p.now { stuck += 1; println!("a deadline that is over: round {round}, {:?}", p.end.look()); break }
            let window = if wild { [0, 1, 40, 700, 3000][random.below(5)] } else { 3000 };
            acks.truncate(if wild { random.below(4) } else { 100 });
            if acks.is_empty() {
                p.now = p.end.deadline();
                let mut a = r.ack(3);
                if wild && random.below(2) == 0 {
                    a.sack = (0..random.below(5)).map(|_| {
                        let from = a.ack.wrapping_add(random.below(3000) as u32);
                        (from, from.wrapping_add(random.below(400) as u32))
                    }).take(3).collect();
                }
                a.window = window;
                a.times = times;
                p.put(a);
            } else {
                p.wait(random.below(30) as u64);
                for mut a in acks {
                    a.window = window;
                    a.times = times;
                    p.put(a);
                }
            }
            if step == 99_999 { endless += 1; println!("never done: round {round} {:?} {:?} {} of {total}", p.end.look(), p.end.congestion(), r.next) }
        }
    }
    println!("3000 connections, {steps} steps: {without} without a deadline, {stuck} with one that is over, {endless} without an end");
}

/// Two of our own ends, 1 ms apart. The attacker knows all numbers and gives text to both that the other never sent, so each
/// expects more than the other has. Then it leaves.
fn storms() {
    println!("\n== two of our own stacks out of step, 1 ms apart: segments between them after the attacker left");
    let calls = Calls::load();
    let mut random = Random(5);
    for (name, a_more, b_more, writes) in [
        ("both in step", 0, 0, true), ("one expects 100 too many", 100, 0, true), ("both expect 100 too many", 100, 100, true),
        ("both, and nobody writes", 100, 100, false), ("both, by different counts", 1, 5000, true),
    ] {
        for (sack, times) in [(false, false), (true, false), (true, true)] {
            let set = settings(sack, true, times);
            let there = [PAIR[1], PAIR[0]];
            let mut a = End::connect(calls, set, 65536, 65536, false, PAIR, 1000, 0);
            let mut b = End::listen(calls, set, 65536, 65536, false, there, 9000);
            let mut now = 0u64;
            let mut wire: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
            let (mut counts, mut n) = (vec![], 0u64);
            let (mut stamps, mut injected) = ([(0, 0); 2], false);
            for ms in 0..10_000u64 {
                now = now.max(ms * MS);
                while wire.front().is_some_and(|w| w.0 <= now) {
                    let (_, to, bytes) = wire.pop_front().unwrap();
                    if to == 0 { a.arrives(now, &bytes) } else { b.arrives(now, &bytes) };
                }
                if ms == 100 && !injected {
                    injected = true;
                    let forge = |from: usize, more: usize| {
                        let (seq, ack) = if from == 1 { (9001, 1001) } else { (1001, 9001) };
                        let s = Seg { times: times.then_some(stamps[from]), ..seg("A", seq, ack, 65535, &vec![9; more]) };
                        let ports = if from == 1 { (80, 49500) } else { (49500, 80) };
                        write_seg(&s, false, if from == 1 { &there } else { &PAIR }, ports)
                    };
                    if a_more != 0 { a.arrives(now, &forge(1, a_more)); }
                    if b_more != 0 { b.arrives(now, &forge(0, b_more)); }
                    if writes { a.write(&[1; 10]); b.write(&[2; 20]); }
                }
                for side in 0..2 {
                    while let Some(bytes) = if side == 0 { a.next(now) } else { b.next(now) } {
                        let s = read_seg(&bytes, false, if side == 0 { &PAIR } else { &there });
                        if let Some(t) = s.times { stamps[side] = t }
                        n += 1;
                        wire.push_back((now + MS, 1 - side, bytes));
                    }
                }
                if ms % 1000 == 999 { counts.push(n); n = 0 }
            }
            println!("{name:28} SACK {sack:5} timestamps {times:5}: segments in each second {counts:?}, states {:?} {:?}", a.state(), b.state());
        }
    }
    // Any forged segments, close to the right numbers, and then nothing.
    let (mut most, mut worst) = (0, 0);
    for round in 0..20_000 {
        let set = settings(round % 2 == 0, true, round % 3 == 0);
        let there = [PAIR[1], PAIR[0]];
        let mut a = End::connect(calls, set, 4096, 4096, false, PAIR, 1000, 0);
        let mut b = End::listen(calls, set, 4096, 4096, false, there, 9000);
        let mut wire: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
        let (mut now, mut n) = (0u64, 0u64);
        for ms in 0..700u64 {
            now = now.max(ms * MS);
            while wire.front().is_some_and(|w| w.0 <= now) {
                let (_, to, bytes) = wire.pop_front().unwrap();
                if to == 0 { a.arrives(now, &bytes) } else { b.arrives(now, &bytes) };
            }
            if ms < 100 && random.below(5) == 0 {
                let from = random.below(2);
                let near = |x: u32, random: &mut Random| x.wrapping_add(random.below(40) as u32).wrapping_sub(20);
                let (seq, ack) = if from == 1 { (9001, 1001) } else { (1001, 9001) };
                let flags = ["A", "A", "A", "SA", "S", "FA", "", "F"][random.below(8)];
                let text = vec![9; random.below(3) * random.below(30)];
                let stamp = (round % 3 == 0).then_some((if from == 0 { 77 } else { 99 } + random.below(100) as u32, 0));
                let s = Seg { times: stamp, ..seg(flags, near(seq, &mut random), near(ack, &mut random), 5000, &text) };
                let bytes = write_seg(&s, false, if from == 1 { &there } else { &PAIR }, if from == 1 { (80, 49500) } else { (49500, 80) });
                if from == 1 { a.arrives(now, &bytes) } else { b.arrives(now, &bytes) };
                if random.below(4) == 0 { a.write(&[1; 7]); }
                if random.below(4) == 0 { b.write(&[1; 9]); }
                if random.below(40) == 0 { a.close(); }
                if random.below(40) == 0 { b.close(); }
            }
            for side in 0..2 {
                while let Some(bytes) = if side == 0 { a.next(now) } else { b.next(now) } {
                    if ms >= 200 { n += 1 }
                    wire.push_back((now + MS, 1 - side, bytes));
                }
            }
        }
        if n > most { (most, worst) = (n, round) }
    }
    println!("20000 connections with random forged segments: at most {most} segments in the 500 ms that began 100 ms later (round {worst})");
}

/// Times at the end of the clock.
fn late_clocks() {
    println!("\n== the clock near its end, with CUBIC growing");
    for start in [0, 1u64 << 62, (1 << 63) - 200_000 * MS] {
        let mut p = Play::new(settings(true, true, false), 65536, LARGE, false);
        p.now = start;
        p.put(Seg { permitted: true, mss: Some(1000), scale: Some(7), window: 65535, ..syn() });
        p.get();
        p.put(seg("A", R, L, 65535, b""));
        let mut last = [0; 6];
        let r = run(&mut p, 100 * MS, 100_000 * MS, &|v| v, &mut |now, at, n| at % 40_000_000 == 50_000 && n == 1 && now != 1, &mut |l| last = l.c);
        println!("from {start}: {:?}, {} bytes there", last, r.next);
    }
}

pub fn show(which: Option<&str>) {
    let all: [(&str, fn()); 13] = [
        ("greedy", greedy),
        ("overshoot", || drop(overshoot())),
        ("storms", storms),
        ("threshold", threshold_of_a_timeout), ("holes", many_holes), ("trip", inflated_round_trip), ("optimistic", optimistic),
        ("little", little_text), ("repeats", show_repeats), ("blind", blind_blocks), ("never", never_acknowledged),
        ("waits", waits), ("clocks", late_clocks),
    ];
    for (name, f) in all {
        if which.is_none_or(|w| w == name) {
            f();
        }
    }
}
