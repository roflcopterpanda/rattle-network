// SPDX-License-Identifier: MIT

//! Selective acknowledgments: the examples of RFC 2018 and RFC 2883, what RFC 6675 asks of a sender, and peers that lie.
//! Then the goodput over a network that loses segments, against smoltcp.

use super::*;

const SIZE: u32 = 256;

fn settings(is_cubic: bool) -> Settings {
    let mut settings = PLAIN;
    (settings[8], settings[9], settings[10], settings[11]) = (1, 0, 1, is_cubic as u64);
    settings
}

/// Both sides may send blocks, and the peer's window is 65535.
fn open(settings: Settings, incoming: usize, outgoing: usize) -> Play {
    let mut play = Play::new(settings, incoming, outgoing, false);
    play.put(Seg { permitted: true, window: 65535, ..syn() });
    assert_eq!(play.get().permitted, settings[10] != 0);
    play.put(seg("A", R, L, 65535, b""));
    play.quiet();
    play
}

/// An ACK of the first `count` bytes, with blocks from there on.
fn ack(count: u32, blocks: &[(u32, u32)]) -> Seg {
    let sack = blocks.iter().map(|&(from, to)| (L.wrapping_add(from), L.wrapping_add(to))).collect();
    Seg { sack, ..seg("A", R, L + count, 65535, b"") }
}

/// Where the segments start that go out now, counted from the first byte.
fn starts(p: &mut Play) -> Vec<u32> {
    let mut all = vec![];
    while let Some(s) = p.maybe() {
        all.push(s.seq.wrapping_sub(L));
        assert!(all.len() < 10_000, "it never stops sending");
    }
    all
}

/// Segments with 500 bytes arrive that start at these numbers, and each gets this ACK with these blocks.
fn receives(p: &mut Play, all: &[(u32, u32, &[(u32, u32)])]) {
    for (at, next, blocks) in all {
        p.put(seg("A", R.wrapping_add(*at), L, 65535, &[7; 500]));
        let mut s = p.maybe();
        if s.is_none() {
            // The first of two in order may wait.
            p.alarm();
            s = p.maybe();
        }
        let s = s.expect("an ACK");
        let got: Vec<_> = s.sack.iter().map(|b| (b.0.wrapping_sub(R), b.1.wrapping_sub(R))).collect();
        assert_eq!((s.ack.wrapping_sub(R), got.as_slice()), (*next, *blocks), "after {at}");
        p.quiet();
    }
}

fn test_receiver() {
    // RFC 2018, 4. "Assume the left window edge is 5000 and that the data transmitter sends a burst of 8 segments, each
    // containing 500 data bytes." Case 2: "The first segment is dropped but the remaining 7 are received."
    let mut p = open(settings(false), 65536, 64);
    receives(&mut p, &[
        (500, 0, &[(500, 1000)]), (1000, 0, &[(500, 1500)]), (1500, 0, &[(500, 2000)]), (2000, 0, &[(500, 2500)]),
        (2500, 0, &[(500, 3000)]), (3000, 0, &[(500, 3500)]), (3500, 0, &[(500, 4000)]),
    ]);
    // Case 3: "The 2nd, 4th, 6th, and 8th (last) segments are dropped." Then the 4th comes, and then the 2nd.
    let mut p = open(settings(false), 65536, 64);
    receives(&mut p, &[
        (0, 500, &[]), (1000, 500, &[(1000, 1500)]), (2000, 500, &[(2000, 2500), (1000, 1500)]),
        (3000, 500, &[(3000, 3500), (2000, 2500), (1000, 1500)]), (1500, 500, &[(1000, 2500), (3000, 3500)]),
        (500, 2500, &[(3000, 3500)]),
    ]);
    // "the SACK option SHOULD be filled out by repeating the most recently reported SACK blocks": four are the most.
    let mut p = open(settings(false), 65536, 64);
    receives(&mut p, &[
        (1000, 0, &[(1000, 1500)]), (2000, 0, &[(2000, 2500), (1000, 1500)]),
        (3000, 0, &[(3000, 3500), (2000, 2500), (1000, 1500)]),
        (4000, 0, &[(4000, 4500), (3000, 3500), (2000, 2500), (1000, 1500)]),
        (5000, 0, &[(5000, 5500), (4000, 4500), (3000, 3500), (2000, 2500)]),
    ]);
    // Beside timestamps there is room for three.
    let mut timed = settings(false);
    timed[7] = 1;
    let mut p = Play::new(timed, 65536, 64, false);
    p.put(Seg { permitted: true, times: Some((5, 0)), window: 65535, ..syn() });
    p.get();
    p.put(Seg { times: Some((5, 0)), ..seg("A", R, L, 65535, b"") });
    let counts: Vec<_> = (1..6).map(|k| {
        p.put(Seg { times: Some((5, 0)), ..seg("A", R.wrapping_add(1000 * k), L, 65535, &[7; 500]) });
        let s = p.get();
        assert!(s.times.is_some());
        s.sack.len()
    }).collect();
    assert_eq!(counts, [1, 2, 3, 3, 3]);

    // RFC 2883, 4.1.1: a segment comes twice with nothing beyond it. 4.1.2: with a gap before what comes twice.
    let mut p = open(settings(false), 65536, 64);
    receives(&mut p, &[(0, 500, &[]), (500, 1000, &[]), (500, 1000, &[(500, 1000)])]);
    let mut p = open(settings(false), 65536, 64);
    receives(&mut p, &[
        (0, 500, &[]), (1000, 500, &[(1000, 1500)]), (1500, 500, &[(1000, 2000)]), (1500, 500, &[(1500, 2000), (1000, 2000)]),
        // It is told once.
        (3000, 500, &[(3000, 3500), (1000, 2000)]),
        // 4.1.3: what comes twice is acknowledged already, and there is a gap behind.
        (0, 500, &[(0, 500), (3000, 3500), (1000, 2000)]),
    ]);

    // "If the SACK-permitted option isn't received, the receiver MUST NOT send SACKs."
    for (own, theirs) in [(0, true), (1, false)] {
        let mut without = settings(false);
        without[10] = own;
        let mut p = Play::new(without, 65536, 64, false);
        p.put(Seg { permitted: theirs, window: 65535, ..syn() });
        assert!(!p.get().permitted);
        p.put(seg("A", R, L, 65535, b""));
        receives(&mut p, &[(1000, 0, &[]), (1000, 0, &[])]);
    }
}

fn test_sender() {
    let s = SIZE;
    for is_cubic in [false, true] {
        // The initial window has 10 segments. The 1st, 4th and 5th are lost.
        let mut p = open(settings(is_cubic), 64, 65536);
        p.end.write(&[1; 65536]);
        assert_eq!(starts(&mut p), (0..10).map(|k| k * s).collect::<Vec<_>>());
        // RFC 3042: "the first two duplicate ACKs" let one new segment out each.
        p.put(ack(0, &[(s, 2 * s)]));
        assert_eq!(starts(&mut p), [10 * s]);
        p.put(ack(0, &[(s, 3 * s)]));
        assert_eq!(starts(&mut p), [11 * s]);
        // RFC 6675, 5, step 4: the first is lost, and goes out whatever cwnd says.
        p.put(ack(0, &[(5 * s, 6 * s), (s, 3 * s)]));
        assert_eq!(starts(&mut p), [0]);
        let reduced = if is_cubic { 7 * s } else { 5 * s };
        assert_eq!(p.end.congestion()[..3], [reduced as u64, reduced as u64, 2]);
        // "DupThresh discontiguous SACKed sequences have arrived above" or more than two segments: 4 and 5 are lost too.
        // As the pipe drains, they go out before anything new, and each only once.
        let mut sent = vec![];
        for k in 7..=12 {
            p.put(ack(0, &[(5 * s, k * s), (s, 3 * s)]));
            sent.extend(starts(&mut p));
        }
        assert_eq!(sent[..2], [3 * s, 4 * s], "{sent:?}");
        assert!(sent[2..].iter().zip(12..).all(|(at, k)| *at == k * s), "{sent:?}");
        // Recovery ends when all that was in flight at its start is acknowledged, and cwnd stays.
        p.put(ack(3 * s, &[(5 * s, 12 * s)]));
        assert_eq!(p.end.congestion()[2], 2);
        p.put(ack(12 * s, &[]));
        assert!([0, 1].contains(&p.end.congestion()[2]), "{:?}", p.end.congestion());
        assert_eq!((p.end.congestion()[0], p.end.congestion()[5]), (reduced as u64, 0));
    }

    // RFC 2018, 8: "The data receiver is permitted to discard data in its queue that has not been acknowledged to the
    // data sender, even if the data has already been reported in a SACK option." And the sender "SHOULD turn off all of
    // the SACKed bits" after a timeout.
    let mut p = open(settings(false), 64, 65536);
    p.end.write(&[1; 10 * SIZE as usize]);
    starts(&mut p);
    p.put(ack(0, &[(s, 10 * s)]));
    assert_eq!(starts(&mut p), [0]);
    p.put(ack(s, &[]));
    assert_eq!(starts(&mut p), []);
    let mut again = vec![];
    while again.len() < 9 {
        if p.end.deadline() > p.now {
            p.alarm();
        }
        for at in starts(&mut p) {
            again.push(at);
            p.wait(1);
            p.put(ack(at + s, &[]));
        }
    }
    assert_eq!(again, (1..10).map(|k| k * s).collect::<Vec<_>>());
    p.quiet();

    // Blocks that say nothing about the flight change nothing.
    let mut p = open(settings(false), 64, 65536);
    p.end.write(&[1; 65536]);
    starts(&mut p);
    let before = p.end.congestion();
    let far = 1u32 << 31;
    for blocks in [
        &[(2 * s, s)][..], &[(s, s)], &[(0u32.wrapping_sub(s), 0)], &[(0, s)], &[(s, 11 * s)], &[(12 * s, 13 * s)],
        &[(far, far + s)], &[(s, far + s)], &[(far - 1, s)], &[(0u32.wrapping_sub(far), 2 * s), (3 * s, 2 * s)],
    ] {
        for _ in 0..5 {
            p.put(ack(0, blocks));
            assert_eq!((starts(&mut p), p.end.congestion()), (vec![], before), "{blocks:?}");
        }
    }
}

/// The peer acknowledges only what came, but its blocks are inventions, also about what never came. What it says at
/// last has to be right, and it can't make us send without end.
fn test_liars() {
    let mut random = Random(6675);
    let (mut acks, mut most) = (0, 0.0f64);
    for round in 0..400 {
        let mut p = open(settings(round % 2 == 0), 64, 65536);
        let text: Vec<u8> = (0..40_000).map(|_| random.next() as u8).collect();
        p.end.write(&text);
        let mut have = vec![None; text.len()];
        let mut packets = 0;
        loop {
            let count = have.iter().take_while(|b| b.is_some()).count();
            if count == text.len() {
                break;
            }
            let mut quiet = true;
            while let Some(s) = p.maybe() {
                quiet = false;
                packets += 1;
                if random.below(100) < 80 {
                    let at = s.seq.wrapping_sub(L) as usize;
                    s.text.iter().enumerate().for_each(|(i, b)| have[at + i] = Some(*b));
                }
            }
            let count = have.iter().take_while(|b| b.is_some()).count() as u32;
            for _ in 0..random.below(30) {
                let near = |random: &mut Random| (count + random.below(12_000) as u32).wrapping_sub(500);
                let blocks: Vec<_> = (0..random.below(5)).map(|_| match random.below(8) {
                    0 => (random.next() as u32, random.next() as u32),
                    1 => (near(&mut random), near(&mut random)),
                    _ => {
                        let from = near(&mut random);
                        (from, from.wrapping_add(1 + random.below(600) as u32))
                    }
                }).collect();
                p.put(ack(count, &blocks));
                acks += 1;
                while let Some(s) = p.maybe() {
                    packets += 1;
                    if random.below(100) < 80 {
                        let at = s.seq.wrapping_sub(L) as usize;
                        s.text.iter().enumerate().for_each(|(i, b)| have[at + i] = Some(*b));
                    }
                }
            }
            if quiet {
                p.now = p.end.deadline().max(p.now + MS).min(p.now + 100_000 * MS);
            } else {
                p.wait(20);
            }
            assert!(p.now < 100_000_000 * MS && packets < 100_000, "{packets} segments until {}", p.now);
        }
        assert!(have.iter().zip(&text).all(|(a, b)| *a == Some(*b)), "wrong bytes");
        most = most.max(packets as f64 / (text.len() as f64 / SIZE as f64));
    }
    println!("selective acknowledgments: 400 peers that lie, {acks} ACKs, at most {most:.1} times the segments");
}

/// The work for one ACK stays the same however many pieces the flight is in (CVE-2019-11477 to 11479).
fn test_floods() {
    let took = |blocks: &dyn Fn(u32) -> Vec<(u32, u32)>, sack: u64| {
        let mut settings = settings(true);
        (settings[8], settings[10]) = (0, sack);
        let mut p = open(settings, 64, 65535);
        p.end.write(&[1; 60_000]);
        starts(&mut p);
        let all: Vec<Vec<u8>> = (0..512).map(|k| {
            write_seg(&ack(0, &blocks(k)), false, &[PAIR[1], PAIR[0]], (49500, 80))
        }).collect();
        (0..20).map(|_| {
            let start = std::time::Instant::now();
            for bytes in &all {
                p.end.arrives(p.now, bytes);
                while p.end.next(p.now).is_some() {}
            }
            start.elapsed().as_nanos() as f64 / all.len() as f64
        }).fold(f64::MAX, f64::min)
    };
    let plain = took(&|_| vec![], 0);
    let same = took(&|_| vec![(256, 512)], 1);
    // Single bytes, all over the flight, each time others.
    let pieces = took(&|k| (0..4).map(|i| 1 + (k * 4 + i) * 7919 % 59_000).map(|at| (at, at + 1)).collect(), 1);
    println!("an ACK takes {plain:.0} ns, with one block {same:.0}, and with 4 pieces in a flight full of them {pieces:.0}");
    assert!(pieces < 40.0 * plain + 5000.0);
}

/// Both have SACK, and the handshake took 20 ms, so the probe comes after 42 ms, or 90 with one segment in flight.
fn measured(settings: Settings, window: u16) -> Play {
    let mut play = Play::new(settings, 64, 65536, false);
    play.put(Seg { permitted: true, window, ..syn() });
    play.get();
    play.wait(20);
    play.put(seg("A", R, L, window, b""));
    play.quiet();
    play
}

/// The peer says that it got the bytes from `from` to `to` twice, and everything up to `count`.
fn twice(count: u32, from: u32, to: u32) -> Seg {
    ack(count, &[(from, to)])
}

fn test_probes() {
    let s = SIZE;
    let on = settings(true);
    let cwnd = |p: &Play| p.end.congestion()[0];

    // RFC 8985, 7.3: the last segment again, once, with cwnd as it was. The timeout then runs from there, and backs off from
    // where it was.
    let mut p = measured(on, 65535);
    p.end.write(&[1; 3 * SIZE as usize]);
    assert_eq!(starts(&mut p), [0, s, 2 * s]);
    let before = cwnd(&p);
    assert_eq!(p.alarm(), 42);
    assert_eq!(starts(&mut p), [2 * s]);
    assert_eq!(cwnd(&p), before);
    assert_eq!(p.alarm(), 1000);
    assert_eq!(starts(&mut p), [0]);
    assert_eq!(p.alarm(), 2000);
    assert_eq!(starts(&mut p), [0]);

    // One segment in flight, whose ACK may be late.
    let mut p = measured(on, 65535);
    p.end.write(&[1; 100]);
    assert_eq!(starts(&mut p), [0]);
    assert_eq!(p.alarm(), 90);
    let probe = p.get();
    assert_eq!((probe.seq, probe.text.len()), (L, 100));
    p.quiet();

    // Without SACK, or if it is off, or before anything was measured, there is none within a second.
    let mut without = on;
    without[10] = 0;
    let mut off = on;
    off[12] = NEVER;
    for settings in [without, off] {
        let mut p = measured(settings, 65535);
        p.end.write(&[1; 3 * SIZE as usize]);
        starts(&mut p);
        assert_eq!(p.alarm(), 1000);
        assert_eq!(starts(&mut p), [0]);
    }

    // New text goes first, also what Nagle's algorithm holds back.
    let mut nagle = on;
    nagle[9] = 1;
    let mut p = measured(nagle, 65535);
    p.end.write(&[1; 2 * SIZE as usize + 10]);
    assert_eq!(starts(&mut p), [0, s]);
    p.alarm();
    assert_eq!(starts(&mut p), [2 * s]);
    // But not beyond the window: with room for two and a half segments the second goes again.
    let mut p = measured(nagle, 2 * s as u16 + 9);
    p.end.write(&[1; 3 * SIZE as usize]);
    assert_eq!(starts(&mut p), [0, s]);
    p.alarm();
    assert_eq!(starts(&mut p), [s]);

    // A FIN is a last segment too.
    let mut p = measured(on, 65535);
    p.end.write(&[1; 300]);
    p.end.close();
    let all: Vec<_> = std::iter::from_fn(|| p.maybe()).map(|s| (s.flags, s.seq - L, s.text.len())).collect();
    assert_eq!(all.last().unwrap().1 as usize + all.last().unwrap().2, 300);
    assert!(all.last().unwrap().0.contains('F'));
    p.alarm();
    let probe = p.get();
    assert!(probe.flags.contains('F') && probe.seq - L + probe.text.len() as u32 == 300, "{probe:?}");
    p.quiet();

    // The peer shuts its window, and only the probes of a zero window go out.
    let mut p = measured(on, 65535);
    p.end.write(&[1; 3 * SIZE as usize]);
    starts(&mut p);
    p.put(Seg { window: 0, ..ack(3 * s, &[]) });
    p.end.write(&[1; 100]);
    p.quiet();
    assert_eq!(p.alarm(), 1000);

    // 7.4.2: the probe repaired a loss, as one ACK of it says. When more is acknowledged cwnd gets smaller. 7.4.1: with a DSACK, or
    // with a second ACK of the same, nothing was lost.
    let more = |p: &mut Play| {
        p.end.write(&[1; 2 * SIZE as usize]);
        starts(p);
        p.wait(20);
        p.put(ack(5 * s, &[]));
        starts(p);
    };
    for (acks, is_lost) in [
        (vec![ack(3 * s, &[])], true),
        (vec![twice(3 * s, 2 * s, 3 * s)], false),
        (vec![ack(3 * s, &[]), twice(3 * s, 2 * s, 3 * s)], false),
        (vec![ack(3 * s, &[]), ack(3 * s, &[])], false),
    ] {
        let mut p = measured(on, 65535);
        p.end.write(&[1; 3 * SIZE as usize]);
        starts(&mut p);
        p.wait(10);
        p.put(ack(2 * s, &[]));
        starts(&mut p);
        let before = cwnd(&p);
        p.alarm();
        assert_eq!(starts(&mut p), [2 * s]);
        p.wait(20);
        for ack in &acks {
            p.put(ack.clone());
            assert_eq!(starts(&mut p), []);
        }
        more(&mut p);
        assert_eq!(cwnd(&p) < before, is_lost, "{acks:?}: {} was {before}", cwnd(&p));
    }

    // The probe shows a hole, and what is before it goes out at once although three segments aren't above it.
    let mut p = measured(on, 65535);
    p.end.write(&[1; 5 * SIZE as usize]);
    starts(&mut p);
    p.wait(20);
    p.put(ack(2 * s, &[]));
    p.quiet();
    p.alarm();
    assert_eq!(starts(&mut p), [4 * s]);
    let before = cwnd(&p);
    p.wait(20);
    p.put(ack(2 * s, &[(4 * s, 5 * s)]));
    assert_eq!(starts(&mut p), [2 * s, 3 * s]);
    assert!(cwnd(&p) < before);

    // No second one, whatever the peer sends, before both an ACK of new text and a round trip that was measured. A segment that
    // went out twice measures none.
    let mut p = measured(on, 65535);
    p.end.write(&[1; 3 * SIZE as usize]);
    starts(&mut p);
    p.alarm();
    assert_eq!(starts(&mut p), [2 * s]);
    let probed = p.now;
    for _ in 0..40 {
        p.wait(20);
        p.put(ack(0, &[]));
        // Limited transmit has nothing new to send.
        assert_eq!(starts(&mut p), [], "{} ms after the probe", (p.now - probed) / MS);
        if p.end.congestion()[2] != 0 {
            break;
        }
    }
    let mut p = measured(on, 65535);
    p.end.write(&[1; 3 * SIZE as usize]);
    starts(&mut p);
    p.alarm();
    starts(&mut p);
    p.wait(20);
    p.put(ack(3 * s, &[]));
    p.end.write(&[1; 3 * SIZE as usize]);
    assert_eq!(starts(&mut p), [3 * s, 4 * s, 5 * s]);
    assert_eq!(p.alarm(), 1000);
    assert_eq!(starts(&mut p), [3 * s]);

    // A peer that takes one segment at a time as late as it can, or says that it lost all else, gets at most one extra segment
    // for each ACK of something new.
    let mut p = measured(on, 65535);
    let text = vec![1; 60_000];
    let (mut done, mut sent, mut acks, mut all) = (0, 0, 0, 0);
    while acks < 200 {
        p.end.write(&text);
        let count = starts(&mut p).len();
        sent += count;
        if count == 0 && all < 3 {
            all += 1;
            p.alarm();
            continue;
        }
        all = 0;
        done += 100;
        acks += 1;
        p.wait(1);
        p.put(ack(done, &[]));
    }
    let flight = p.end.congestion()[0] as usize / SIZE as usize + 1;
    assert!(sent <= 200 * 100 / SIZE as usize + 5 * acks + flight, "{sent} segments for {acks} ACKs");
}

/// To the peer a probe is old text. It gets an ACK at once that says so, but only 10 times a second. If one is swallowed, the
/// sender's timeout asks again.
fn test_answers_to_probes() {
    let mut p = open(settings(false), 65536, 64);
    receives(&mut p, &[(0, 500, &[])]);
    for _ in 0..3 {
        for _ in 0..10 {
            p.wait(1);
            p.put(seg("A", R, L, 65535, &[7; 500]));
            assert_eq!(p.get().sack, [(R, R + 500)]);
        }
        p.put(seg("A", R, L, 65535, &[7; 500]));
        p.quiet();
        p.wait(1000);
    }
}

/// A peer that never answers is given up at the same time with probes as without.
fn test_probes_and_silence() {
    let ends = [NEVER, 50 * MS].map(|allowance| {
        let mut settings = settings(true);
        (settings[3], settings[12]) = (30_000 * MS, allowance);
        let mut p = measured(settings, 65535);
        p.end.write(&[1; 3 * SIZE as usize]);
        let mut count = 0;
        while p.end.state() != Closed {
            count += starts(&mut p).len();
            assert!(p.now < 100_000 * MS);
            if p.end.state() != Closed {
                p.alarm();
            }
        }
        (p.now, count)
    });
    println!("without probes given up after {} ms and {} segments, with them after {} and {}", ends[0].0 / MS, ends[0].1, ends[1].0 / MS, ends[1].1);
    assert_eq!(ends[0].0, ends[1].0);
    assert!(ends[1].1 <= ends[0].1 + 1);
}

pub fn test() {
    test_probes();
    test_answers_to_probes();
    test_probes_and_silence();
    test_receiver();
    test_sender();
    test_liars();
    test_floods();
}

// ---- Goodput

struct Path {
    /// In 1/1000 of all segments of the sender.
    lost: usize,
    round_trip: u64,
    /// Bits a second, and the queue in front in bytes.
    rate: u64,
    queue: u64,
}

/// The bits a microsecond that come to the application within `time`.
fn goodput(is_ours: bool, settings: Settings, path: &Path, time: u64, random: &mut Random) -> f64 {
    let plan = Plan { is_v6: false, mtu: 1500, rings: [1 << 22; 4], settings, is_lazy: false, is_attacked: false };
    let mut peers = [Peer::new(is_ours, true, &plan, random), Peer::new(true, false, &plan, random)];
    let mut network: BinaryHeap<(std::cmp::Reverse<(u64, u64)>, usize, Vec<u8>)> = BinaryHeap::new();
    let (mut now, mut packets, mut free_at, mut got) = (0u64, 0u64, 0u64, 0u64);
    let text = vec![5; 1 << 20];
    while now < time {
        while network.peek().is_some_and(|(at, ..)| at.0.0 <= now) {
            let (_, side, packet) = network.pop().unwrap();
            peers[side].arrives(now, packet);
            for packet in peers[side].sends(now) {
                send(&mut network, side, packet, now, &mut packets, &mut free_at, path, random);
            }
        }
        while peers[0].is_connected() && peers[0].write(&text) != 0 {}
        loop {
            let count = peers[1].read(1 << 14).len() as u64;
            got += count;
            if count == 0 {
                break;
            }
        }
        for side in 0..2 {
            for packet in peers[side].sends(now) {
                send(&mut network, side, packet, now, &mut packets, &mut free_at, path, random);
            }
        }
        let next = [peers[0].deadline(now), peers[1].deadline(now), network.peek().map_or(NEVER, |(at, ..)| at.0.0)];
        now = next.into_iter().min().unwrap().max(now + 1);
    }
    got as f64 * 8.0 / time as f64
}

#[allow(clippy::too_many_arguments)]
fn send(
    network: &mut BinaryHeap<(std::cmp::Reverse<(u64, u64)>, usize, Vec<u8>)>, side: usize, packet: Vec<u8>, now: u64,
    packets: &mut u64, free_at: &mut u64, path: &Path, random: &mut Random,
) {
    *packets += 1;
    let mut at = now;
    if side == 0 {
        let start = now.max(*free_at);
        let waiting = (start - now) * path.rate / 8_000_000;
        if waiting + packet.len() as u64 > path.queue || packet.len() > 100 && random.below(1000) < path.lost {
            return;
        }
        *free_at = start + (packet.len() as u64 * 8_000_000).div_ceil(path.rate);
        at = *free_at;
    }
    network.push((std::cmp::Reverse((at + path.round_trip / 2, *packets)), 1 - side, packet));
}

/// How long a message of `count` segments takes whose last one is lost, in microseconds. 20 round trips with one segment
/// come before.
fn tail(is_ours: bool, settings: Settings, count: usize, round_trip: u64) -> u64 {
    let mut random = Random(8985);
    let plan = Plan { is_v6: false, mtu: 1500, rings: [1 << 16; 4], settings, is_lazy: false, is_attacked: false };
    let mut peers = [Peer::new(is_ours, true, &plan, &mut random), Peer::new(true, false, &plan, &mut random)];
    let mut network: BinaryHeap<(std::cmp::Reverse<(u64, u64)>, usize, Vec<u8>)> = BinaryHeap::new();
    let (mut now, mut packets, mut texts, mut lost) = (0u64, 0u64, 0, false);
    // How many messages were begun, how much of the last has yet to come, and when it began.
    let (mut round, mut left, mut began) = (0, 0, 0);
    loop {
        assert!(now < 100_000 * MS);
        while network.peek().is_some_and(|(at, ..)| at.0.0 <= now) {
            let (_, side, packet) = network.pop().unwrap();
            peers[side].arrives(now, packet);
        }
        left -= peers[1].read(1 << 16).len();
        if left == 0 && peers[0].is_connected() && now >= began + 2 * round_trip {
            if round == 21 {
                // `now` is the end only for messages that take longer than two round trips, as all with a loss do.
                return now - began;
            }
            round += 1;
            left = if round == 21 { count * 1460 } else { 1460 };
            assert_eq!(peers[0].write(&vec![5; left]), left);
            (began, texts) = (now, 0);
        }
        for side in 0..2 {
            for packet in peers[side].sends(now) {
                packets += 1;
                if side == 0 && packet.len() > 1000 {
                    texts += 1;
                    if round == 21 && texts == count && !lost {
                        lost = true;
                        continue;
                    }
                }
                network.push((std::cmp::Reverse((now + round_trip / 2, packets)), 1 - side, packet));
            }
        }
        let next = [
            peers[0].deadline(now), peers[1].deadline(now), network.peek().map_or(NEVER, |(at, ..)| at.0.0),
            if left == 0 { (began + 2 * round_trip).max(now + 1) } else { NEVER },
        ];
        now = next.into_iter().min().unwrap().max(now + 1);
    }
}

pub fn loss() {
    // In milliseconds, the shortest timeout: smoltcp's is always 1000.
    let with = |shortest, is_on, sack, is_cubic| {
        let mut settings = PLAIN;
        (settings[0], settings[7], settings[8], settings[9]) = (shortest * MS, 0, is_on, 0);
        (settings[10], settings[11]) = (sack, is_cubic);
        settings
    };
    let stacks = [
        ("NewReno", true, with(1000, 1, 0, 0)), ("SACK, NewReno", true, with(1000, 1, 1, 0)),
        ("SACK, CUBIC", true, with(1000, 1, 1, 1)), ("+ 200 ms", true, with(200, 1, 1, 1)),
        ("smoltcp, Reno", false, with(1000, 1, 1, 0)), ("smoltcp, CUBIC", false, with(1000, 1, 1, 1)),
        ("smoltcp, none", false, with(1000, 0, 1, 0)),
    ];
    println!("Mbit/s over a link of 100 Mbit/s with a queue of one round trip, in 60 s, the mean of 5 runs");
    print!("{:>7} {:>6}", "trip", "lost");
    stacks.iter().for_each(|s| print!(" {:>14}", s.0));
    println!();
    for round_trip in [10, 50, 100] {
        for lost in [0, 1, 10, 50] {
            print!("{round_trip:4} ms {:5.1}%", lost as f64 / 10.0);
            for (_, is_ours, settings) in stacks {
                let rate = 100_000_000;
                let path = Path { lost, round_trip: round_trip * MS, rate, queue: rate / 8000 * round_trip };
                let mut random = Random(9438);
                let sum: f64 = (0..5).map(|_| goodput(is_ours, settings, &path, 60_000 * MS, &mut random)).sum();
                print!(" {:14.2}", sum / 5.0);
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
            }
            println!();
        }
    }
    println!("ms until a message is complete whose last segment is lost");
    print!("{:>7} {:>9}", "trip", "segments");
    stacks.iter().for_each(|s| print!(" {:>14}", s.0));
    println!();
    for round_trip in [1, 10, 50, 100] {
        for count in [1, 2, 3, 5, 10] {
            print!("{round_trip:4} ms {count:9}");
            for (_, is_ours, settings) in stacks {
                print!(" {:14.1}", tail(is_ours, settings, count, round_trip * MS) as f64 / 1000.0);
            }
            println!();
        }
    }
}
