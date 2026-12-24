// SPDX-License-Identifier: MIT

//! SYN cookies in a whole host: who gets in during a flood, and what else a cookie does.

use super::*;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

pub const RULES: &[(&str, fn(Calls))] = &[
    ("clients get in during a flood", test_flood),
    ("bursts between two calls of transmit", test_bursts),
    ("a cookie only when there is no place", test_when),
    ("what a cookie opens", test_ack),
    ("an ACK that nobody can read opens nothing", test_malformed),
    ("the same cookie again", test_replay),
    ("a cookie opens one connection", test_once),
    ("a right cookie without a place", test_full),
    ("a wrong cookie", test_wrong),
    ("a lost reply tells nothing", test_silence),
    ("many places for replies cost no time", test_large_queue),
];

const PSH: u8 = 8;
const FIN: u8 = 1;
const INVITED: usize = 8;
const OPENED: usize = 0x50000;
const FULL: usize = 7;
const UNOWNED: usize = 6;
const OWN: [u8; 4] = [10, 0, 0, 1];
const KEY: u64 = 0x1f83_d9ab_fb41_bd6b;
const MS: u64 = 1000;

fn host(calls: Calls, connections: usize, replies: usize, key: u64) -> Host {
    let host = Host::with_cookies(calls, &OWN, 1500, [1, 4, 4096, connections, 4096, 1], 0, replies, key);
    assert_eq!(unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) }, 0);
    host
}

/// Flags, sequence number, acknowledgment and text of a packet to `to`'s port, or nothing if it is for another.
fn read_reply(packet: &[u8], to: &[u8; 4], port: u16) -> Option<(u8, u32, u32, Vec<u8>)> {
    let tcp = &packet[20..];
    (packet[16..20] == *to && tcp[2..4] == port.to_be_bytes()).then(|| {
        let number = |at: usize| u32::from_be_bytes(tcp[at..at + 4].try_into().unwrap());
        (tcp[13], number(4), number(8), tcp[usize::from(tcp[12] / 16) * 4..].to_vec())
    })
}

struct Client {
    address: [u8; 4],
    /// Its round trip.
    trip: u64,
    /// When it gives up on its SYN, and how often it has sent one.
    again: u64,
    tries: u32,
    answer: Option<(u32, u64)>,
    echoed: Option<u64>,
}

#[derive(Debug)]
struct Result {
    /// Those that had their text back within 900 ms, and so with their first SYN, by round trip.
    first: [usize; 2],
    all: [usize; 2],
    most_replies: usize,
}

/// 20 clients 1 ms away and 20 that are 200 ms away connect, while `rate` SYNs a second come from forged addresses. The
/// host reads up to `burst` packets, and then sends all that it has, as our drivers do.
fn flood(calls: Calls, connections: usize, replies: usize, key: u64, rate: u64, burst: usize) -> Result {
    let mut host = host(calls, connections, replies, key);
    let mut random = Random(rate + burst as u64);
    let mut clients: Vec<Client> = (0..40u8).map(|i| {
        let trip = if i % 2 == 0 { MS } else { 200 * MS };
        Client { address: [10, 0, 1, i], trip, again: 0, tries: 0, answer: None, echoed: None }
    }).collect();
    let starts: Vec<u64> = (0..40).map(|i| 50 * MS + i * 7 * MS).collect();
    clients.iter_mut().zip(&starts).for_each(|(c, &start)| c.again = start);
    // Packets on their way: when, whose, and which.
    let mut coming: BinaryHeap<Reverse<(u64, u64, Vec<u8>)>> = BinaryHeap::new();
    let (mut count, mut most_replies) = (0, 0);
    let gap = burst as u64 * 1_000_000 / rate;
    let mut now = 1;
    while now < 4_000 * MS && clients.iter().any(|c| c.echoed.is_none()) {
        for client in clients.iter_mut().filter(|c| c.answer.is_none() && c.again <= now) {
            let syn = segment(&client.address, 5000, &OWN, 80, [1000, 0], SYN, b"");
            count += 1;
            coming.push(Reverse((client.again + client.trip / 2, count, syn)));
            client.tries += 1;
            client.again += 1_000 * MS << (client.tries - 1);
        }
        let mut batch: Vec<Vec<u8>> = vec![];
        while coming.peek().is_some_and(|p| p.0.0 <= now) {
            batch.push(coming.pop().unwrap().0.2);
        }
        while batch.len() < burst {
            let n = random.next();
            let from = [11 + (n >> 8) as u8 % 100, (n >> 16) as u8, (n >> 24) as u8, 1 + (n >> 32) as u8 % 254];
            let at = random.below(batch.len() + 1);
            batch.insert(at, segment(&from, 1024 + (n >> 40) as u16 % 60000, &OWN, 80, [(n >> 16) as u32, 0], SYN, b""));
        }
        for packet in batch {
            let got = host.receive(now, random.next(), &packet);
            // The application says back what a client says.
            let i = got & 0xffff;
            if got & 0x70000 == 0x30000 || got & 0x70000 == OPENED {
                let mut text = [0; 100];
                let len = unsafe { (calls.read)(host.it, i, text.as_mut_ptr(), 100) };
                unsafe { (calls.write)(host.it, i, text.as_ptr(), len) };
            }
        }
        let sent = drain(&mut host, now);
        most_replies = most_replies.max(sent.len());
        for packet in sent {
            for client in clients.iter_mut() {
                let Some((flags, seq, ack, text)) = read_reply(&packet, &client.address, 5000) else { continue };
                if flags == SYN + ACK && client.answer.is_none() {
                    client.answer = Some((seq, now));
                    let mut answers = vec![segment(&client.address, 5000, &OWN, 80, [ack, seq.wrapping_add(1)], ACK, b"")];
                    answers.push(segment(&client.address, 5000, &OWN, 80, [ack, seq.wrapping_add(1)], ACK + PSH, b"hello"));
                    for answer in answers {
                        count += 1;
                        coming.push(Reverse((now + client.trip, count, answer)));
                    }
                } else if text == b"hello" && client.echoed.is_none() {
                    client.echoed = Some(now + client.trip / 2);
                }
            }
        }
        now += gap;
    }
    let count = |odd: usize, limit: u64| {
        clients.iter().zip(&starts).enumerate().filter(|(i, (c, start))| i % 2 == odd && c.echoed.is_some_and(|at| at < *start + limit)).count()
    };
    Result { first: [count(0, 900 * MS), count(1, 900 * MS)], all: [count(0, u64::MAX / 2), count(1, u64::MAX / 2)], most_replies }
}

/// With cookies all get in with their first SYN, from any distance. Without them the flood takes the place of each client that
/// is far away before its ACK comes.
fn test_flood(calls: Calls) {
    for burst in [1, 64] {
        let with = flood(calls, 64, 256, KEY, 20_000, burst);
        let without = flood(calls, 64, 256, 0, 20_000, burst);
        println!("20,000 forged SYNs a second in bursts of {burst}, 64 places: with cookies {:?}, without {:?} of 20 + 20 clients get in", with.all, without.all);
        assert_eq!((with.first, with.all), ([20, 20], [20, 20]), "{with:?}");
        assert_eq!(without.all[1], 0, "{without:?}");
    }
}

/// `net::setup::REPLIES` is 256, for bursts of 64. A queue as long as a burst loses nothing, and a shorter one does.
fn test_bursts(calls: Calls) {
    for (burst, replies, all) in [(64, 32, false), (64, 64, true), (64, 256, true), (256, 64, false), (256, 256, true)] {
        let got = flood(calls, 64, replies, KEY, 100_000, burst);
        println!("bursts of {burst} with room for {replies} replies: {:?} of 20 + 20 clients get in with their first SYN, and {:?} in 4 s", got.first, got.all);
        assert_eq!(got.first == [20, 20], all, "{got:?}");
        assert!(got.most_replies >= burst.min(replies));
    }
}

fn syn(host: &mut Host, now: u64, from: [u8; 4], seq: u32) -> usize {
    host.receive(now, 77, &segment(&from, 1000, &OWN, 80, [seq, 0], SYN, b""))
}

/// Fills the places with half-open connections.
fn filled(calls: Calls, places: u8, replies: usize) -> Host {
    let mut host = host(calls, places.into(), replies, KEY);
    for i in 0..places {
        assert_eq!(syn(&mut host, i.into(), [10, 9, 9, i], 5) & BEGAN, BEGAN);
        drain(&mut host, i.into());
    }
    host
}

const CLIENT: [u8; 4] = [10, 0, 0, 2];

/// The ISS of the cookie that `CLIENT` gets for a SYN with the number 1000.
fn invited(host: &mut Host, now: u64) -> u32 {
    assert_eq!(syn(host, now, CLIENT, 1000), INVITED);
    let sent = drain(host, now);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].len() <= 44);
    let (flags, seq, ack, text) = read_reply(&sent[0], &CLIENT, 1000).unwrap();
    assert_eq!((flags, ack, text), (SYN + ACK, 1001, vec![]));
    seq
}

fn answers(host: &mut Host, now: u64, ack: u32, flags: u8, text: &[u8]) -> usize {
    host.receive(now, 77, &segment(&CLIENT, 1000, &OWN, 80, [1001, ack], flags, text))
}

/// The first `places` SYNs get places, with an ISS that is random and not a cookie, and the next a cookie, which throws nobody
/// out. A free place, or one in TIME-WAIT that the application has let go of, is taken before.
fn test_when(calls: Calls) {
    let mut host = filled(calls, 4, 32);
    invited(&mut host, 2);
    assert_eq!([0, 1, 2, 3].map(|i| host.state(i)), [1; 4], "all as they were");
    // One of the half-open ones is reset, and so there is a place.
    host.receive(3, 77, &segment(&[10, 9, 9, 2], 1000, &OWN, 80, [6, 0], RST, b""));
    drain(&mut host, 3);
    assert_eq!(syn(&mut host, 4, [10, 9, 8, 1], 5) & BEGAN, BEGAN);
    assert_eq!(syn(&mut host, 5, [10, 9, 8, 2], 5), INVITED);
    // One is opened, and closed by us: it is in TIME-WAIT once the peer has closed too.
    drain(&mut host, 5);
    let mut host = filled(calls, 1, 32);
    let from = [10, 9, 9, 0];
    let ack = 78;
    assert_eq!(host.receive(6, 77, &segment(&from, 1000, &OWN, 80, [6, ack], ACK, b"")) & 0x70000, 0x30000);
    assert_eq!(syn(&mut host, 7, CLIENT, 1000), INVITED, "also with established connections only");
    drain(&mut host, 7);
    unsafe {
        (calls.end)(host.it, 0, 0);
        (calls.release)(host.it, 8, 0, 60_000_000);
    }
    drain(&mut host, 8);
    host.receive(9, 77, &segment(&from, 1000, &OWN, 80, [6, ack + 1], ACK + FIN, b""));
    drain(&mut host, 9);
    assert_eq!(syn(&mut host, 10, [10, 9, 7, 7], 5) & BEGAN, BEGAN, "the place in TIME-WAIT, state {}", host.state(0));
}

/// The text on the ACK is there at once, the connection goes on like any other, and the half-open one that has waited longest
/// has given way.
fn test_ack(calls: Calls) {
    for (flags, text) in [(ACK, &b""[..]), (ACK + PSH, b"hello"), (ACK + PSH + FIN, b"hello")] {
        let mut host = filled(calls, 4, 32);
        let iss = invited(&mut host, 5);
        let got = answers(&mut host, 200 * MS, iss.wrapping_add(1), flags, text);
        assert_eq!(got, OPENED, "in the place of the first");
        let mut out = [0; 9];
        assert_eq!(unsafe { (calls.read)(host.it, 0, out.as_mut_ptr(), 9) }, text.len());
        assert_eq!(&out[..text.len()], text);
        assert_eq!(unsafe { (calls.write)(host.it, 0, b"there".as_ptr(), 5) }, 5);
        let replies: Vec<_> = drain(&mut host, 201 * MS).iter().filter_map(|p| read_reply(p, &CLIENT, 1000)).collect();
        let (_, seq, ack, said) = replies.iter().find(|r| !r.3.is_empty()).unwrap().clone();
        assert_eq!((seq, ack, &said[..]), (iss.wrapping_add(1), 1001 + text.len() as u32 + (flags & FIN) as u32, &b"there"[..]));
    }
}

/// The ACK has a right cookie, and a timestamp option that is too short. That resets a connection (RFC 9293, MUST-7), so none
/// begins, and nobody gives way. The client's next one gets in.
fn test_malformed(calls: Calls) {
    let mut host = filled(calls, 4, 32);
    let iss = invited(&mut host, 2);
    let ack = |options: &[u8]| {
        let mut head = [1000u16, 80].map(u16::to_be_bytes).concat();
        head.extend([1001, iss.wrapping_add(1)].map(u32::to_be_bytes).concat());
        head.extend([0x50 + options.len() as u8 / 4 * 16, ACK, 0x10, 0, 0, 0, 0, 0]);
        head.extend(options);
        ip(&CLIENT, &OWN, 6, &[], &sealed(&CLIENT, &OWN, 6, head, 16))
    };
    let was = [0, 1, 2, 3].map(|i| host.state(i));
    assert_eq!(host.receive(3, 77, &ack(&[8, 3, 0, 1])), UNOWNED);
    assert_eq!([0, 1, 2, 3].map(|i| host.state(i)), was, "nobody gives way");
    let sent = drain(&mut host, 3);
    let (flags, seq, ..) = read_reply(&sent[0], &CLIENT, 1000).unwrap();
    assert_eq!((sent.len(), flags, seq), (1, RST, iss.wrapping_add(1)), "as any ACK without a connection");
    assert_eq!(host.receive(4, 77, &ack(&[])), OPENED);
    assert_eq!(host.state(0), 2);
}

/// The second finds the connection of the first. Once that is gone, the same ACK gets a RST: another connection would have the
/// same ISS, and Linux makes one. A new SYN gets in.
fn test_replay(calls: Calls) {
    let mut host = filled(calls, 4, 32);
    let iss = invited(&mut host, 2);
    assert_eq!(answers(&mut host, 3, iss.wrapping_add(1), ACK, b""), OPENED);
    assert_eq!(answers(&mut host, 4, iss.wrapping_add(1), ACK, b""), 0x30000, "the same connection");
    drain(&mut host, 5);
    host.receive(6, 77, &segment(&CLIENT, 1000, &OWN, 80, [1001, 0], RST, b""));
    drain(&mut host, 6);
    let minute = 60_000_000;
    // The application lets go of it.
    unsafe { (calls.release)(host.it, 7, 0, minute) };
    for now in [8, minute, 135_000_000] {
        assert_eq!(answers(&mut host, now, iss.wrapping_add(1), ACK + PSH, b"hello"), UNOWNED);
        drain(&mut host, now);
    }
    let mut host = filled(calls, 1, 32);
    let mut last = 0;
    for now in [2, 1 << 26, 2 << 26] {
        // The place is taken again.
        drain(&mut host, now);
        syn(&mut host, now, [10, 9, 8, 1], 5);
        drain(&mut host, now);
        let iss = invited(&mut host, now);
        assert_ne!(iss, last);
        last = iss;
        assert_eq!(answers(&mut host, now + 1, iss.wrapping_add(1), ACK, b""), OPENED, "the same client with a new cookie");
        drain(&mut host, now + 1);
        host.receive(now + 2, 77, &segment(&CLIENT, 1000, &OWN, 80, [1001, 0], RST, b""));
        drain(&mut host, now + 2);
        unsafe { (calls.release)(host.it, now + 3, 0, minute) };
    }
}

/// In a flood our application writes to a client and then aborts. The client has all but the first segment, and hears of no RST.
/// What it sends next opens nothing, so nobody's text can take the place of what it lacks. It gets the RST again.
fn test_once(calls: Calls) {
    let mut host = filled(calls, 4, 32);
    let iss = invited(&mut host, 2);
    let ack = iss.wrapping_add(1);
    let got = answers(&mut host, 3, ack, ACK, b"");
    assert_eq!(got & 0x70000, OPENED);
    let i = got & 0xffff;
    assert_eq!(unsafe { (calls.write)(host.it, i, [b'A'; 3000].as_ptr(), 3000) }, 3000);
    drain(&mut host, 4);
    unsafe {
        (calls.end)(host.it, i, 1);
        (calls.release)(host.it, 5, i, 1);
    }
    let lost: Vec<_> = drain(&mut host, 5).iter().filter_map(|p| read_reply(p, &CLIENT, 1000)).collect();
    assert!(lost.iter().any(|r| r.0 & RST != 0), "a RST: {lost:?}");
    for n in 0..2000u32 {
        let now = 1000 + n as u64 * 50;
        syn(&mut host, now, [11, 1, (n >> 8) as u8, n as u8], n);
        drain(&mut host, now);
    }
    let now = 200 * MS;
    assert_eq!(answers(&mut host, now, ack, ACK + PSH, b"GET /"), UNOWNED);
    let told: Vec<_> = drain(&mut host, now).iter().filter_map(|p| read_reply(p, &CLIENT, 1000)).collect();
    assert_eq!(told, [(RST, ack, 0, vec![])], "exactly what the client waits for, so it ends there");
}

/// All places have an established connection. The ACK gets no answer, and none of them goes. The client's next segment gets in
/// once there is a place.
fn test_full(calls: Calls) {
    let mut host = filled(calls, 1, 32);
    let iss = invited(&mut host, 2);
    assert_eq!(host.receive(3, 77, &segment(&[10, 9, 9, 0], 1000, &OWN, 80, [6, 78], ACK, b"")) & 0x70000, 0x30000);
    drain(&mut host, 3);
    assert_eq!(answers(&mut host, 4, iss.wrapping_add(1), ACK, b""), FULL);
    assert_eq!((drain(&mut host, 4).len(), host.state(0)), (0, 2));
    assert_eq!(answers(&mut host, 5, iss.wrapping_add(2), ACK, b""), UNOWNED, "a wrong one gets its RST");
    assert_eq!(drain(&mut host, 5).len(), 1);
    host.receive(6, 77, &segment(&[10, 9, 9, 0], 1000, &OWN, 80, [6, 0], RST, b""));
    drain(&mut host, 6);
    unsafe { (calls.release)(host.it, 7, 0, 1) };
    assert_eq!(answers(&mut host, 200 * MS, iss.wrapping_add(1), ACK + PSH, b"hello"), OPENED);
}

/// A wrong one, or an old one, gets the RST that any ACK gets at a listener, to the bit, whether there are cookies or not.
fn test_wrong(calls: Calls) {
    let reset = |host: &mut Host, now: u64, ack: u32| {
        assert_eq!(answers(host, now, ack, ACK, b""), UNOWNED);
        let sent = drain(host, now);
        // Half-open connections send their SYN-ACKs again meanwhile.
        let to_client: Vec<_> = sent.into_iter().filter(|p| p[16..20] == CLIENT).collect();
        assert_eq!(to_client.len(), 1);
        to_client[0].clone()
    };
    let mut host = filled(calls, 4, 32);
    let iss = invited(&mut host, 2);
    let mut never = self::host(calls, 4, 32, 0);
    let mut random = Random(9);
    for _ in 0..1000 {
        let ack = random.next() as u32;
        assert_eq!(reset(&mut host, 3, ack), reset(&mut never, 3, ack));
    }
    let late = 3 << 26;
    assert_eq!(reset(&mut host, late, iss.wrapping_add(1)), reset(&mut never, late, iss.wrapping_add(1)));
}

/// Whoever has a SYN-ACK to come sends a forged segment after his SYN. Whether that one finds a connection doesn't change when
/// his SYN-ACK is lost.
fn test_silence(calls: Calls) {
    for others in 28..36 {
        let lost = [80, 81].map(|port| {
            let mut host = filled(calls, 4, 32);
            assert_eq!(syn(&mut host, 2, CLIENT, 1000), INVITED);
            for n in 0..others {
                // For a half-open connection, or for a closed port.
                host.receive(3 + n, 77, &segment(&[10, 9, 9, 1], 1000, &OWN, port, [1 << 30, 1], ACK, b""));
            }
            drain(&mut host, 100).iter().all(|p| read_reply(p, &CLIENT, 1000).is_none())
        });
        assert_eq!(lost, [others >= 32; 2], "after {others}");
    }
}

/// Segments that need no reply, one at a time, and segments that get a RST at once.
fn test_large_queue(calls: Calls) {
    let own = OWN;
    let segments = [segment(&CLIENT, 9, &own, 81, [5, 0], RST, b""), segment(&CLIENT, 9, &own, 81, [5, 0], SYN, b"")];
    let mut hosts = [32, 65536].map(|replies| host(calls, 4, replies, KEY));
    // Each has been full once.
    for host in &mut hosts {
        (0..70_000).for_each(|_| { host.receive(1, 77, &segments[1]); });
        while host.transmit(1).is_some() {}
    }
    for (segment, name) in segments.iter().zip(["without a reply", "with a RST"]) {
        let mut best = [f64::MAX; 2];
        for _ in 0..50 {
            for (host, best) in hosts.iter_mut().zip(&mut best) {
                let start = std::time::Instant::now();
                for _ in 0..1000 {
                    host.receive(1, 77, segment);
                    while host.transmit(1).is_some() {}
                }
                *best = best.min(start.elapsed().as_nanos() as f64 / 1000.0);
            }
        }
        println!("a segment {name}: {:.0} ns with 32 places for replies, {:.0} ns with 65,536", best[0], best[1]);
        assert!(best[1] < 1.5 * best[0] + 20.0, "{best:?}");
    }
}
