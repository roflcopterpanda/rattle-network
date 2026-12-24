// SPDX-License-Identifier: MIT

//! What a hostile neighbor, a hostile stranger, or a careless caller can do to our groups. `test` runs what has a bound,
//! as part of `tools/compare.sh test`. `cargo run --release --features groups --bin multicast -- attacks [PART]` runs all,
//! also what only prints a time.

use super::*;
use std::time::Instant as Clock;

type Place = unsafe extern "C" fn(Raw, u64, *const u8, usize, *mut [usize; 3]) -> bool;
type Filter = unsafe extern "C" fn(Raw, *mut u64, *mut u8) -> usize;

fn call(name: &str) -> Raw {
    let path = CString::new(std::env::var("RATTLE_SO").unwrap()).unwrap();
    let it = unsafe { dlsym(dlopen(path.as_ptr(), 2), CString::new(name).unwrap().as_ptr()) };
    assert!(!it.is_null(), "no {name}");
    it
}

fn group4(i: usize) -> IpAddress {
    IpAddress::v4(239, 1, (i / 256) as u8, (i % 256) as u8)
}

fn group6(i: usize) -> IpAddress {
    v6(0xff15, i as u16 + 1)
}

/// One frame, or none. The clock isn't asked, so the caller says how fast the link is.
fn next(ours: &mut Ours, now: u64) -> Option<Vec<u8>> {
    let mut out = vec![0; 1514];
    let random = ours.random.next();
    let len = unsafe { (ours.calls.transmit)(ours.it, now, random, out.as_mut_ptr(), out.len()) };
    out.truncate(if len == usize::MAX { return None } else { len });
    Some(out)
}

/// IGMP from anybody to anybody, in a frame for `to`.
fn igmp(from: IpAddress, to: IpAddress, alert: bool, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    let check = !sum(&[&body]);
    body[2..4].copy_from_slice(&check.to_be_bytes());
    frame(&from, &to, 2, 1, alert, &body)
}

// ---- Strangers

/// Somebody sends one packet to our own address, so that its TTL is 1 when it comes. A question about all groups is answered if
/// its source is on our net, and changes nothing: only what went to 224.0.0.1 or ff02::1 is surely from the link, for no router
/// forwards that.
fn far(calls: Calls) {
    let stranger = IpAddress::v4(203, 0, 113, 7);
    for (six, body) in [(false, vec![0x11, 0, 0, 0, 0, 0, 0, 0]), (false, vec![0x11, 10, 0, 0, 0, 0, 0, 0]), (true, vec![])] {
        let mut world = World::new(calls, six, true, 3);
        let (group, source) = (world.group(0), world.source(0));
        assert_eq!(world.ours.join(world.now, 0, group, Some(source)), 0);
        world.wait(5 * SECOND);
        world.sent.clear();
        // MLDv1 has to come from fe80::/10, which no router forwards.
        let question = if six {
            let mut it = query(true, true, 1000, None, &[]);
            // To fd00::1, with the checksum changed accordingly: ff02::1 has 0xff02 where that has 0xfd00.
            it[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
            it[38..40].copy_from_slice(&[0xfd, 0]);
            let at = 14 + 40 + 8 + 2;
            let check = u32::from(u16::from_be_bytes([it[at], it[at + 1]])) + 0xff02 - 0xfd00;
            it[at..at + 2].copy_from_slice(&((check & 0xffff) as u16 + (check >> 16) as u16).to_be_bytes());
            it
        } else {
            igmp(v4(10, 0, 7), v4(10, 0, 1), true, &body)
        };
        world.ours.receive(world.now, &question);
        world.wait(20 * SECOND);
        let is = |it: &(u64, Record), kind| it.1 == Record { kind, group, sources: BTreeSet::from([source]) };
        assert!(world.sent.len() == 1 && is(&world.sent[0], 1), "far: {:?}", world.sent);
        world.sent.clear();
        world.ours.receive(world.now, &query(six, false, if six { 1000 } else { 10 }, None, &[]));
        world.wait(5 * SECOND);
        assert!(world.sent.len() == 1 && is(&world.sent[0], 1), "far: {:?}", world.sent);
        world.sent.clear();
        world.ours.leave(world.now, 0, group, Some(source));
        world.wait(5 * SECOND);
        assert!(world.sent.len() == 2 && world.sent.iter().all(|it| it.1.kind < 100), "far: {:?}", world.sent);
    }
    // Who isn't on our net, or doesn't say who it is, hears of one group, but not of all by one question to our own address.
    for from in [stranger, v4(0, 0, 0), v4(10, 0, 7)] {
        for (is_general, group) in [(true, [0; 4]), (false, bytes(&group4(1)).try_into().unwrap())] {
            for old in [false, true] {
                let mut world = World::new(calls, false, true, 4);
                assert_eq!(world.ours.join(world.now, 0, group4(1), None), 0);
                world.wait(5 * SECOND);
                world.sent.clear();
                let mut body = [&[0x11, 10, 0, 0][..], &group].concat();
                if !old {
                    body.extend([2, 125, 0, 0]);
                }
                world.ours.receive(world.now, &igmp(from, v4(10, 0, 1), true, &body));
                world.wait(2 * SECOND);
                let is_heard = !is_general || from == v4(10, 0, 7);
                assert_eq!(world.sent.len(), usize::from(is_heard), "far: from {from} to us, about all: {is_general}, old: {old}");
            }
        }
    }
    // 0.0.0.0 is a switch, and queriers may have addresses of other nets.
    for (from, is_heard) in [
        (v4(0, 0, 0), true), (stranger, true), (v4(10, 0, 7), true), (v4(224, 0, 5), false), (IpAddress::v4(127, 0, 0, 1), false),
        (v4(10, 0, 1), false), (v4(10, 0, 255), false), (IpAddress::v4(255, 255, 255, 255), false),
    ] {
        for old in [false, true] {
            let mut world = World::new(calls, false, true, 4);
            assert_eq!(world.ours.join(world.now, 0, group4(1), None), 0);
            world.wait(5 * SECOND);
            world.sent.clear();
            let body: &[u8] = if old { &[0x11, 10, 0, 0, 0, 0, 0, 0] } else { &[0x11, 10, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0] };
            world.ours.receive(world.now, &igmp(from, v4(224, 0, 1), true, body));
            world.wait(2 * SECOND);
            let kinds: Vec<_> = world.sent.iter().map(|it| it.1.kind).collect();
            assert_eq!(kinds, if !is_heard { vec![] } else if old { vec![101] } else { vec![2] }, "far: from {from}, old: {old}");
        }
    }
    println!("ok    groups: an old question to our own address changes no mode, and one from nobody, or from afar about all groups, does nothing");
}

// ---- Silence

/// Somebody asks as IGMPv2 ten times a second, and the link takes one of our frames in `every` microseconds. A group that is
/// due has to be told by one of the next `2 * n` reports, for n slots (`lemmas/Turns.antt`).
fn starve(calls: Calls, count: usize, every: u64, old: bool) {
    let mut ours = Ours::new(calls, count + 8, 1, 1, 9);
    (0..count).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
    (0..8).for_each(|i| assert_eq!(ours.join(0, 0, group6(i), None), 0));
    let mut now = SECOND;
    while !ours.all(now).is_empty() {
        now += 2 * SECOND;
    }
    let (start, mut asked) = (now, 0);
    // All is due after 10 seconds.
    ours.receive(now, &query(false, false, 100, None, &[]));
    ours.receive(now, &query(true, false, 10_000, None, &[]));
    let bound = start + 10 * SECOND + 2 * (count as u64 + 8 + 32) * every;
    let mut told: BTreeMap<IpAddress, u64> = BTreeMap::new();
    while now <= bound {
        if now >= asked {
            ours.receive(now, &query(false, old, 1, None, &[]));
            ours.receive(now, &query(true, old, 100, None, &[]));
            asked = now + 100_000;
        }
        if let Some(frame) = next(&mut ours, now) {
            read(&frame).iter().for_each(|it| *told.entry(it.group).or_insert(now) = now);
        }
        now += every;
    }
    let missing = (0..count).map(group4).chain((0..8).map(group6)).filter(|it| !told.contains_key(it)).count();
    assert_eq!(missing, 0, "starve: {count} groups, a frame in {every} us, old: {old}");
}

/// The same with a real clock and no link, so that only our own time counts.
fn busy(calls: Calls, count: usize, old: bool) {
    let mut ours = Ours::new(calls, count, 1, 1, 9);
    (0..count).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
    let mut now = SECOND;
    while !ours.all(now).is_empty() {
        now += 2 * SECOND;
    }
    let (clock, start, mut asked, mut spent, mut frames, mut longest) = (Clock::now(), now, 0, 0u128, 0u64, 0u128);
    let mut told = BTreeSet::new();
    while now < start + 3 * SECOND {
        now = start + clock.elapsed().as_micros() as u64;
        if now >= asked {
            ours.receive(now, &query(false, old, 1, None, &[]));
            asked = now + 100_000;
        }
        let mut out = [0u8; 1514];
        let random = ours.random.next();
        let one = Clock::now();
        let len = unsafe { (calls.transmit)(ours.it, now, random, out.as_mut_ptr(), out.len()) };
        let time = one.elapsed().as_nanos();
        if len != usize::MAX {
            (spent, frames, longest) = (spent + time, frames + 1, longest.max(time));
            if old {
                told.insert([out[42], out[43], out[44], out[45]]);
            }
        }
    }
    println!(
        "busy: {count} groups, {}: {frames} frames in 3 s for 30 questions, {:.1} us each, {:.1}% of the time{}",
        if old { "IGMPv2" } else { "IGMPv3" }, spent as f64 / frames as f64 / 1e3, spent as f64 / 3e7,
        if old { format!(", {} groups told", told.len()) } else { String::new() }
    );
}

/// How much we say for one question. IPv6, with 64 sources in each group.
fn loud(calls: Calls) {
    let mut ours = Ours::new(calls, 1000, 64, 1, 9);
    for i in 0..1000 {
        (0..64).for_each(|s| assert_eq!(ours.join(0, 0, group6(i), Some(v6(0xfd00, 100 + s))), 0));
    }
    let mut now = SECOND;
    while !ours.all(now).is_empty() {
        now += 2 * SECOND;
    }
    let ask = query(true, false, 1, None, &[]);
    ours.receive(now, &ask);
    now += 100_000;
    let clock = Clock::now();
    let all = ours.all(now);
    println!("loud: {} bytes ask, {} bytes in {} frames answer, in {:?}", ask.len(), all.iter().map(Vec::len).sum::<usize>(), all.len(), clock.elapsed());
}

/// The longest options before an MLD message, 1 byte each.
fn options(calls: Calls) {
    let mut ours = Ours::new(calls, 16, 16, 4, 1);
    let mut payload = vec![58, 180];
    payload.resize(181 * 8, 0);
    payload.extend([130, 0, 0, 0, 0, 0, 0, 0]);
    let frame = frame(&v6(0xfe80, 9), &v6(0xff02, 1), 0, 1, false, &payload);
    let clock = Clock::now();
    (0..100_000).for_each(|_| unsafe { (calls.receive)(ours.it, 0, 1, frame.as_ptr(), frame.len()) });
    println!("options: {} bytes of options take {} ns", 181 * 8, clock.elapsed().as_nanos() / 100_000);
    assert!(ours.all(0).is_empty());
}

// ---- What the application meets

/// We are in as many groups as `Sizes` says, or in as many as there are slots, and leave some for others with no call of
/// `transmit` between.
fn swap(calls: Calls) {
    for old in [false, true] {
        for (size, count) in [(1, 1), (4, 4), (100, 100), (1, 33), (100, 132)] {
            // As many leaves as there are slots for them (`setup::LEFT`), and many more.
            for swaps in [1, 32, 1000] {
                let mut ours = Ours::new(calls, size, 4, 1, 1);
                let (mut router, mut now) = (State::new(), 5 * SECOND);
                let mut told = |ours: &mut Ours, now| ours.all(now).iter().flat_map(|it| read(it)).for_each(|it| hear(&mut router, &it));
                if old {
                    ours.receive(now, &query(false, true, 10, None, &[]));
                }
                let mut has: VecDeque<_> = (0..count).map(group4).collect();
                has.iter().for_each(|it| assert_eq!(ours.join(now, 0, *it, None), 0));
                if count > size {
                    assert_eq!(ours.join(now, 0, group4(5000), None), 6);
                }
                (0..5).for_each(|i| told(&mut ours, now + i * SECOND));
                now += 5 * SECOND;
                for i in 0..swaps {
                    let new = group4(count + i);
                    assert!(ours.leave(now, 0, has.pop_front().unwrap(), None));
                    assert_eq!(ours.join(now, 0, new, None), 0, "swap: {count} groups, number {i}");
                    has.push_back(new);
                }
                // At once, and not only with the repeats.
                told(&mut ours, now);
                let has: BTreeSet<_> = has.into_iter().collect();
                let theirs: BTreeSet<_> = router.keys().copied().collect();
                if swaps <= 32 && count == size {
                    assert_eq!(theirs, has, "swap: {count} groups, {swaps} times, old: {old}");
                } else {
                    assert!(theirs.is_superset(&has), "swap: {count} groups, {swaps} times, old: {old}");
                }
            }
        }
    }
    // The socket is closed, which leaves all.
    let mut ours = Ours::new(calls, 100, 4, 1, 1);
    for round in 0..20 {
        (0..100).for_each(|i| assert_eq!(ours.join(0, 0, group4(100 * round + i), None), 0));
        ours.close(0, 0);
    }
    println!("ok    groups: with a full table a join after a leave always succeeds, and 32 leaves between two calls of transmit are told");
}

/// What we join is told at once, though answers about 1000 groups and datagrams wait.
fn first(calls: Calls) {
    for old in [false, true] {
        let mut ours = Ours::new(calls, 1001, 1, 1, 9);
        ours.bind(0, 5000);
        (0..1000).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
        let mut now = SECOND;
        while !ours.all(now).is_empty() {
            now += 2 * SECOND;
        }
        ours.receive(now, &query(false, old, 1, None, &[]));
        now += SECOND;
        // The answers are going out.
        assert!(!read(&next(&mut ours, now).unwrap()).is_empty());
        (0..3).for_each(|_| assert!(ours.send(now, 0, v4(10, 0, 1), group4(1), 5000, b"text")));
        assert_eq!(ours.join(now, 0, group4(2000), None), 0);
        let is_data = |frame: &[u8]| frame[23] == 17;
        assert!(is_data(&next(&mut ours, now).unwrap()), "it is a datagram's turn");
        let report = read(&next(&mut ours, now).unwrap());
        assert!(report.iter().any(|it| it.group == group4(2000)), "first: {report:?}");
    }
    println!("ok    groups: a change is told before all answers");
}

/// Closing a socket that has 64 sources in each of 1000 groups.
fn closing(calls: Calls) {
    for members in [1, 64] {
        let mut ours = Ours::new(calls, 1000, members, 1, 1);
        for i in 0..1000 {
            (0..members).for_each(|s| assert_eq!(ours.join(0, 0, group4(i), Some(IpAddress::v4(10, 0, 1, s as u8 + 1))), 0));
        }
        let clock = Clock::now();
        ours.close(0, 0);
        println!("closing: 1000 groups of {members} sources take {:?}", clock.elapsed());
    }
}

/// Datagrams that the contract drops, and where one lies that came in fragments.
fn data(calls: Calls) {
    let mut world = World::new(calls, true, true, 1);
    let (group, from) = (world.group(5), world.source(0));
    assert_eq!(world.ours.join(world.now, 0, group, None), 0);
    let whole = datagram(&from, &group, 5000, b"text");
    let udp = &whole[54..];
    world.ours.receive(world.now, &whole);
    assert!(world.ours.take(0, true).is_some());
    for next in [0, 60] {
        let payload = [&[17, 0, 1, 4, 0, 0, 0, 0], udp].concat();
        world.ours.receive(world.now, &frame(&from, &group, next, 1, false, &payload));
        assert!(world.ours.take(0, true).is_none(), "a datagram behind an extension header isn't for sockets");
    }
    let place: Place = unsafe { transmute(call("rattle_groups_place")) };
    let mut at = [0; 3];
    assert!(unsafe { place(world.ours.it, world.now, whole.as_ptr(), whole.len(), &mut at) });
    assert_eq!(at, [48, 52, 0]);
    // In two fragments, of 1200 and 808 bytes.
    let whole = datagram(&from, &group, 5000, &[7u8; 2000]);
    for (start, end, flags) in [(0, 1200, 1u16), (1200, 2008, 1200)] {
        let flags = flags.to_be_bytes();
        let piece = [&[17, 0, flags[0], flags[1], 0, 0, 0, 1][..], &whole[54 + start..54 + end]].concat();
        let frame = frame(&from, &group, 44, 1, false, &piece);
        let is = unsafe { place(world.ours.it, world.now, frame.as_ptr(), frame.len(), &mut at) };
        assert_eq!(is, start > 0);
    }
    assert_eq!((at[1] - at[0], at[2]), (2000, 1), "it has to say that it isn't in the frame");
    println!("ok    groups: who gets a datagram is told if it was put together, and where it lies");
}

/// `filter` against every kind of call.
fn filter(calls: Calls) {
    let read: Filter = unsafe { transmute(call("rattle_groups_filter")) };
    let look = |world: &World| {
        let (mut changes, mut out) = (0, vec![0; 4096]);
        let len = unsafe { read(world.ours.it, &mut changes, out.as_mut_ptr()) };
        out.truncate(len);
        (changes, out)
    };
    let mut random = Random(55);
    for round in 0..200 {
        let mut world = World::new(calls, round % 2 == 1, true, random.next());
        for _ in 0..200 {
            let before = look(&world);
            match random.below(4) {
                0..2 => world.change(&mut random),
                2 => world.data(&mut random),
                _ => world.wait(random.below(500_000) as u64),
            }
            let after = look(&world);
            assert!(before.0 != after.0 || before.1 == after.1, "changes is {} both times", before.0);
            let macs: Vec<_> = after.1[..after.1.len() - 8].chunks(7).map(|it| it[1..].to_vec()).collect();
            for (_, state) in &world.sockets {
                state.keys().for_each(|it| assert!(macs.contains(&mac(it).to_vec()), "{it} isn't let in"));
            }
        }
    }
    println!("ok    groups: 40000 calls, and a driver that filters misses nothing");
}

/// Nothing but reports ever answers what comes for a group: no ICMP, no TCP, and no fragment's end.
fn quiet(calls: Calls) {
    let mut random = Random(31);
    for round in 0..200 {
        let six = round % 2 == 1;
        let mut world = World::new(calls, six, true, random.next());
        (0..10).for_each(|_| world.change(&mut random));
        world.wait(5 * SECOND);
        for _ in 0..200 {
            let to = if random.is(70) { world.group(random.below(GROUPS)) } else if six { v6(0xfd00, 1) } else { v4(10, 0, 1) };
            let from = world.source(random.below(6));
            let mut frame = match random.below(4) {
                0 => datagram(&from, &to, 5000 + random.below(9) as u16, &[1; 40]),
                1 if !six => {
                    // Fragments that never become whole.
                    let mut it = datagram(&from, &to, 5000, &[1; 40]);
                    (it[20], it[24], it[25]) = (0x20 | random.below(2) as u8, 0, 0);
                    let check = !sum(&[&it[14..34]]);
                    it[24..26].copy_from_slice(&check.to_be_bytes());
                    it
                }
                1 => self::frame(&from, &to, 44, 1, false, &[&[17, 0, 0, 1, 0, 0, 0, random.below(9) as u8][..], &[1; 40]].concat()),
                2 => self::frame(&from, &to, 6, 64, false, &[0x10, 0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 1, 0, 0, 0, 0, 0]),
                _ => self::frame(&from, &to, if six { 58 } else { 1 }, 64, false, &[if six { 128 } else { 8 }, 0, 0xf7, 0xff, 0, 0, 0, 0]),
            };
            // A frame for a group with a packet for a group or for us, or a frame for us with a packet for a group.
            let is_to_group = !matches!(to, IpAddress::Ipv4(it) if !it.is_multicast()) && !matches!(to, IpAddress::Ipv6(it) if !it.is_multicast());
            if is_to_group && random.is(50) {
                frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
            } else if !is_to_group {
                frame[..6].copy_from_slice(&mac(&world.group(5)));
            }
            world.ours.receive(world.now, &frame);
            let time = random.below(3) as u64 * SECOND;
            // `read` refuses all that is no report.
            world.wait(time);
            (0..4).for_each(|i| while world.ours.take(i, six).is_some() {});
        }
        world.wait(100 * SECOND);
    }
    println!("ok    groups: 40000 frames that are for a group in one way and for us in another get nothing but reports");
}

/// The caller's random numbers are all the same, or not. The repeat of a change has its pause always.
fn random(calls: Calls) {
    let mut gaps = BTreeSet::new();
    for random in [0, 1, u64::MAX, 7 << 40, 0x9e37_79b9_7f4a_7c15, 0x1234_5678_9abc_def0] {
        let mut ours = Ours::new(calls, 4, 4, 1, 1);
        assert_eq!(ours.join(SECOND, 0, group4(0), None), 0);
        let mut times = vec![];
        for now in SECOND..3 * SECOND {
            let mut out = [0u8; 1514];
            if unsafe { (calls.transmit)(ours.it, now, random, out.as_mut_ptr(), out.len()) } != usize::MAX {
                times.push(now - SECOND);
            }
        }
        assert!(times.len() == 2 && times[0] == 0 && (100_000..=SECOND).contains(&times[1]), "random: {times:?} with {random}");
        gaps.insert(times[1]);
    }
    assert!(gaps.len() > 3, "random: the pause is the caller's: {gaps:?}");
    println!("ok    groups: a change is repeated once, after 0.1 to 1 seconds, whatever the random number");
}

/// A question is answered once, though nothing else happens.
fn basics(calls: Calls) {
    let mut world = World::new(calls, true, true, 5);
    let group = world.group(5);
    assert_eq!(world.ours.join(world.now, 0, group, None), 0);
    world.wait(5 * SECOND);
    assert_eq!((world.sent.len(), world.sent[0].0), (2, SECOND));
    world.sent.clear();
    world.ours.receive(world.now, &query(true, false, 1000, None, &[]));
    world.wait(3600 * SECOND);
    assert_eq!(world.sent.len(), 1);
}

/// Fragments of others between the two of a feed, in a group that is joined for any source.
fn parts(calls: Calls) {
    for (name, own, port) in [("4 other sources", false, 5000u16), ("4 other sources, to a port that nobody has", false, 9), ("the feed's own source, forged", true, 5000)] {
        let mut world = World::new(calls, true, true, 1);
        let (group, from) = (world.group(5), world.source(0));
        assert_eq!(world.ours.join(world.now, 0, group, None), 0);
        let whole = datagram(&from, &group, 5000, &[7; 2000]);
        let piece = |from: &IpAddress, ident: u8, flags: u16, text: &[u8]| {
            let flags = flags.to_be_bytes();
            frame(from, &group, 44, 1, false, &[&[17, 0, flags[0], flags[1], 0, 0, 0, ident][..], text].concat())
        };
        world.ours.receive(world.now, &piece(&from, 1, 1, &whole[54..1254]));
        for i in 0..4 {
            let other = if own { from } else { v6(0x2001, 100 + i) };
            let text = [&[0, 1][..], &port.to_be_bytes(), &[8, 0, 0, 0]].concat();
            world.ours.receive(world.now, &piece(&other, 2 + i as u8, 1, &text));
        }
        world.ours.receive(world.now, &piece(&from, 1, 1200, &whole[1254..]));
        println!("parts: 4 places, 4 fragments of 70 bytes from {name}: the feed's datagram gives {:?}", world.ours.take(0, true).map(|it| it.1.len()));
    }
}

/// `Sizes::members` above 64, which `setup` forbids, and an unproved caller can choose. A report has no room for more.
fn wide(calls: Calls) {
    let mut ours = Ours::new(calls, 1, 1000, 1, 1);
    for i in 0..100 {
        let from = IpAddress::v4(10, 1, 0, i as u8 + 1);
        assert_eq!(ours.join(0, 0, group4(0), Some(from)), if i < 64 { 0 } else { 5 });
    }
    assert_eq!(read(&ours.all(SECOND)[0])[0].sources.len(), 64);
}

/// How long it takes to change groups. In a full table, a search for a slot looks at all of them.
fn change(calls: Calls) {
    println!("change: median ns of {:>28} {:>6} {:>6} {:>30}", "slots, groups that we are in", "join", "leave", "leave + join + the report");
    for (slots, count) in [(1, 1), (256, 256), (1024, 1024), (2048, 1), (2048, 256), (2048, 1024)] {
        let mut ours = Ours::new(calls, slots, 1, 1, 9);
        (0..count).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
        let mut now = SECOND;
        while !ours.all(now).is_empty() {
            now += 2 * SECOND;
        }
        let (mut joins, mut leaves, mut all) = (vec![], vec![], vec![]);
        let mut out = [0u8; 1514];
        for i in 0..20_001 {
            let (old, new) = (bytes(&group4(i % 20_000)), bytes(&group4((i + count) % 20_000)));
            let none = std::ptr::null();
            let start = Clock::now();
            let left = unsafe { (calls.leave)(ours.it, now, 0, old.as_ptr(), 4, none, 0) };
            let mid = Clock::now();
            let joined = unsafe { (calls.join)(ours.it, now, 0, new.as_ptr(), 4, none, 0) };
            let end = Clock::now();
            let len = unsafe { (calls.transmit)(ours.it, now, 7, out.as_mut_ptr(), out.len()) };
            let last = Clock::now();
            assert!(left && joined == 0 && len != usize::MAX);
            leaves.push((mid - start).as_nanos());
            joins.push((end - mid).as_nanos());
            all.push((last - start).as_nanos());
            // The repeats go out, so that the next round meets the same table.
            now += 2 * SECOND;
            ours.all(now);
        }
        let median = |it: &mut Vec<u128>| {
            it.sort();
            it[it.len() / 2]
        };
        println!("change: {slots:>22} slots, {count:>5} in use {:>9} {:>6} {:>20}", median(&mut joins), median(&mut leaves), median(&mut all));
    }
}

pub fn test(calls: Calls) {
    far(calls);
    for old in [true, false] {
        for (count, every) in [(1000, 50), (1000, 250), (1000, 5000), (100, 100_000), (2000, 125)] {
            starve(calls, count, every, old);
        }
    }
    println!("ok    groups: whatever is asked, each group that is due is told within twice as many reports as there are slots");
    swap(calls);
    first(calls);
    random(calls);
    basics(calls);
    data(calls);
    wide(calls);
    filter(calls);
    quiet(calls);
}

pub fn run(part: &str) {
    let calls = Calls::load();
    let is = |name: &str| part.is_empty() || part == name;
    if is("test") { test(calls) }
    if is("busy") {
        for count in [1024, 4096, 8192, 16384] {
            busy(calls, count, true);
            busy(calls, count, false);
        }
    }
    if is("loud") { loud(calls) }
    if is("options") { options(calls) }
    if is("closing") { closing(calls) }
    if is("parts") { parts(calls) }
    if is("change") { change(calls) }
}
