// SPDX-License-Identifier: MIT

//! What a hostile neighbor, a hostile stranger, or a careless caller can do to our groups. Each attack prints what it
//! got, so this is a report and no test: `cargo run --release --features groups --bin multicast -- attacks [PART]`.
//! `accepted.patch`, beside this, breaks `multicast/` in seven ways that `bazel build //multicast` still proves.

use super::*;
use std::time::Instant as Clock;

type Place = unsafe extern "C" fn(Raw, u64, *const u8, usize, *mut [usize; 2]) -> bool;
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

/// Somebody who isn't on the link sends one packet to our own address, so that its TTL is 1 when it comes.
fn far(calls: Calls) {
    let stranger = IpAddress::v4(203, 0, 113, 7);
    let mut world = World::new(calls, false, 3);
    let (group, source) = (world.group(0), world.source(0));
    assert_eq!(world.ours.join(world.now, 0, group, Some(source)), 0);
    world.wait(5 * SECOND);
    world.sent.clear();
    world.ours.receive(world.now, &igmp(stranger, v4(10, 0, 1), false, &[0x11, 0, 0, 0, 0, 0, 0, 0]));
    world.wait(20 * SECOND);
    println!("far: after a stranger's IGMPv1 query of 28 bytes to 10.0.0.1 we send {:?}", world.sent);
    world.sent.clear();
    world.ours.receive(world.now, &query(false, false, 10, None, &[]));
    world.wait(5 * SECOND);
    println!("far: and the real IGMPv3 router's question gets kind {:?}", world.sent.iter().map(|it| it.1.kind).collect::<Vec<_>>());
    world.sent.clear();
    world.ours.leave(world.now, 0, group, Some(source));
    world.wait(5 * SECOND);
    println!("far: and leaving says {:?}", world.sent);
    for from in [v4(0, 0, 0), v4(224, 0, 5), IpAddress::v4(127, 0, 0, 1), v4(10, 0, 1), v4(10, 0, 255), stranger] {
        let mut world = World::new(calls, false, 4);
        assert_eq!(world.ours.join(world.now, 0, group4(1), None), 0);
        world.wait(5 * SECOND);
        world.sent.clear();
        world.ours.receive(world.now, &igmp(from, v4(224, 0, 1), true, &[0x11, 10, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0]));
        world.wait(2 * SECOND);
        println!("far: a question from {from} is {}", if world.sent.is_empty() { "ignored" } else { "answered" });
    }
}

// ---- Silence

/// Somebody asks as IGMPv2 ten times a second, and the link takes one of our frames in `every` microseconds.
fn starve(calls: Calls, count: usize, every: u64, old: bool) {
    let mut ours = Ours::new(calls, count + 8, 1, 1, 9);
    (0..count).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
    (0..8).for_each(|i| assert_eq!(ours.join(0, 0, group6(i), None), 0));
    let mut now = SECOND;
    while !ours.all(now).is_empty() {
        now += 2 * SECOND;
    }
    let (start, mut asked) = (now, 0);
    // The first real question is in the first second, for 10 seconds, so all is due by 11.
    ours.receive(now, &query(false, false, 100, None, &[]));
    ours.receive(now, &query(true, false, 10_000, None, &[]));
    let mut told: BTreeMap<IpAddress, u64> = BTreeMap::new();
    while now < start + 60 * SECOND {
        if now >= asked {
            ours.receive(now, &query(false, old, 1, None, &[]));
            asked = now + 100_000;
        }
        if let Some(frame) = next(&mut ours, now) {
            read(&frame).iter().for_each(|it| *told.entry(it.group).or_default() += 1);
        }
        now += every;
    }
    let six = told.keys().filter(|it| matches!(it, IpAddress::Ipv6(_))).count();
    println!(
        "starve: {count} IPv4 groups, a frame in {every} us, {}: in 60 s, {} IPv4 groups of {count} and {six} IPv6 groups of 8 are told. Most often: {}",
        if old { "IGMPv2" } else { "IGMPv3" }, told.len() - six, told.values().max().unwrap_or(&0)
    );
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

/// The table is full, and a group is left for another.
fn swap(calls: Calls) {
    let mut ours = Ours::new(calls, 4, 4, 1, 1);
    (0..4).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
    let mut now = 5 * SECOND;
    ours.all(now);
    now += 5 * SECOND;
    ours.all(now);
    let start = now;
    assert!(ours.leave(now, 0, group4(0), None));
    while ours.join(now, 0, group4(9), None) == 6 {
        ours.all(now);
        now += 1000;
        if now > start + 10 * SECOND {
            break;
        }
    }
    println!("swap: 4 of 4 groups, one is left: another can be joined {} ms later", (now - start) / 1000);
    let mut ours = Ours::new(calls, 4, 4, 1, 1);
    (0..4).for_each(|i| assert_eq!(ours.join(0, 0, group4(i), None), 0));
    ours.close(0, 0);
    println!("swap: 4 of 4 groups, the socket is closed: joining gives {} (6 is ManyGroups)", ours.join(0, 0, group4(9), None));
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

/// Datagrams that the contract drops, or gives without a word.
fn data(calls: Calls) {
    let mut world = World::new(calls, true, 1);
    let (group, from) = (world.group(5), world.source(0));
    assert_eq!(world.ours.join(world.now, 0, group, None), 0);
    let whole = datagram(&from, &group, 5000, b"text");
    let udp = &whole[54..];
    world.ours.receive(world.now, &whole);
    println!("data: a plain datagram: {:?}", world.ours.take(0, true).map(|it| it.1.len()));
    for (name, next) in [("hop-by-hop", 0), ("destination options", 60)] {
        let payload = [&[17, 0, 1, 4, 0, 0, 0, 0], udp].concat();
        world.ours.receive(world.now, &frame(&from, &group, next, 1, false, &payload));
        println!("data: behind {name}: {:?}", world.ours.take(0, true).map(|it| it.1.len()));
    }
    for own in [v6(0xfe80, 1), v6(0xfd00, 1)] {
        world.ours.receive(world.now, &datagram(&own, &group, 5000, b"text"));
        println!("data: from our own address {own}, on the wire: {:?}", world.ours.take(0, true).map(|it| it.1.len()));
    }
    // In two fragments, of 1200 and 808 bytes.
    let place: Place = unsafe { transmute(call("rattle_groups_place")) };
    let text = [7u8; 2000];
    let whole = datagram(&from, &group, 5000, &text);
    let mut at = [0; 2];
    for (start, end, flags) in [(0, 1200, 1u16), (1200, 2008, 1200)] {
        let flags = flags.to_be_bytes();
        let piece = [&[17, 0, flags[0], flags[1], 0, 0, 0, 1][..], &whole[54 + start..54 + end]].concat();
        let frame = frame(&from, &group, 44, 1, false, &piece);
        let is = unsafe { place(world.ours.it, world.now, frame.as_ptr(), frame.len(), &mut at) };
        println!("data: a fragment's frame has {} bytes. A datagram: {is}, at {at:?} of the packet, with no word that it isn't this one", frame.len());
    }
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
        let mut world = World::new(calls, round % 2 == 1, random.next());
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
    println!("filter: 40000 calls, nothing missing, and no change unseen");
}

/// Nothing but reports ever answers what comes for a group: no ICMP, no TCP, and no fragment's end.
fn quiet(calls: Calls) {
    let mut random = Random(31);
    for round in 0..200 {
        let six = round % 2 == 1;
        let mut world = World::new(calls, six, random.next());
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
    println!("quiet: 40000 frames that are for a group in one way and for us in another get nothing but reports");
}

/// The caller's random numbers are all 0.
fn random(calls: Calls) {
    let mut ours = Ours::new(calls, 4, 4, 1, 1);
    assert_eq!(ours.join(SECOND, 0, group4(0), None), 0);
    let mut times = vec![];
    for now in SECOND..3 * SECOND {
        let mut out = [0u8; 1514];
        if unsafe { (calls.transmit)(ours.it, now, 0, out.as_mut_ptr(), out.len()) } != usize::MAX {
            times.push(now - SECOND);
        }
    }
    println!("random: with 0 for `random`, the first group's change is told {times:?} us after joining");
}

/// What `accepted.patch` breaks: when a change is told, and whether a question is answered.
fn basics(calls: Calls) {
    let mut world = World::new(calls, true, 5);
    let group = world.group(5);
    assert_eq!(world.ours.join(world.now, 0, group, None), 0);
    world.wait(5 * SECOND);
    println!("basics: the change is told {:?} us after joining", world.sent.iter().map(|it| it.0 - SECOND).collect::<Vec<_>>());
    world.sent.clear();
    world.ours.receive(world.now, &query(true, false, 1000, None, &[]));
    world.wait(3600 * SECOND);
    println!("basics: a question for a second gets {} answers within an hour", world.sent.len());
}

/// Fragments of others between the two of a feed, in a group that is joined for any source.
fn parts(calls: Calls) {
    for (name, own, port) in [("4 other sources", false, 5000u16), ("4 other sources, to a port that nobody has", false, 9), ("the feed's own source, forged", true, 5000)] {
        let mut world = World::new(calls, true, 1);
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

/// `Sizes::members` above 64, which `setup` forbids, and an unproved caller can choose.
fn wide(calls: Calls, members: usize) {
    let mut ours = Ours::new(calls, 1, members, 1, 1);
    for i in 0..members {
        let from = IpAddress::v4(10, 1, (i / 200) as u8, (i % 200) as u8 + 1);
        assert_eq!(ours.join(0, 0, group4(0), Some(from)), 0);
    }
    println!("wide: {members} sources joined, now they are told");
    let frames = ours.all(SECOND);
    println!("wide: {} frames, {} records", frames.len(), read(&frames[0]).len());
}

pub fn run(part: &str) {
    let calls = Calls::load();
    let is = |name: &str| part.is_empty() || part == name;
    if is("far") { far(calls) }
    if is("starve") {
        for (count, every, old) in [(1000, 50, true), (1000, 99, true), (1000, 125, true), (1000, 250, true), (2000, 125, true), (2000, 125, false)] {
            starve(calls, count, every, old);
        }
    }
    if is("busy") {
        for count in [1024, 4096, 8192, 16384] {
            busy(calls, count, true);
            busy(calls, count, false);
        }
    }
    if is("loud") { loud(calls) }
    if is("options") { options(calls) }
    if is("swap") { swap(calls) }
    if is("closing") { closing(calls) }
    if is("data") { data(calls) }
    if is("filter") { filter(calls) }
    if is("quiet") { quiet(calls) }
    if is("random") { random(calls) }
    if is("basics") { basics(calls) }
    if is("parts") { parts(calls) }
    // It breaks the program, so it has to be asked for.
    if let Some(members) = part.strip_prefix("wide=") { wide(calls, members.parse().unwrap()) }
}
