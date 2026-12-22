// SPDX-License-Identifier: MIT

//! Tests of our `Station` against smoltcp's `Medium::Ethernet`: the wire formats, what each answers to random frames,
//! and streams between both over a bad Ethernet. The scenarios of `neighbors`, `routes` and `answers` are those of
//! smoltcp's own tests in `iface/neighbor.rs`, `iface/route.rs` and `iface/interface/tests` (0BSD), as far as they apply.

use crate::tests::{Calls, Random, Raw, address, datagram, fix_ip, ip, sealed, segment, sum, to_ip};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::*;
use std::collections::{BTreeMap, VecDeque};
use std::mem::transmute;

#[path = "strangers_link.rs"]
pub mod strangers_link;

type Mac = [u8; 6];
const OURS: Mac = [2, 0, 0, 0, 0, 1];
const PEER: Mac = [2, 0, 0, 0, 0, 2];
const OTHER: Mac = [2, 0, 0, 0, 0, 3];
const ALL: Mac = [255; 6];
const NONE: usize = usize::MAX;
const SECOND: u64 = 1_000_000;

#[derive(Clone, Copy)]
struct Frames {
    host: Calls,
    open: unsafe extern "C" fn(*const Mac, usize, *const [usize; 9]) -> Raw,
    close: unsafe extern "C" fn(Raw),
    ip: unsafe extern "C" fn(Raw) -> Raw,
    own: unsafe extern "C" fn(Raw, *const u8, usize, u8) -> bool,
    route: unsafe extern "C" fn(Raw, *const u8, usize, u8, *const u8) -> bool,
    receive: unsafe extern "C" fn(Raw, u64, u64, *const u8, usize, *mut [usize; 4]) -> usize,
    transmit: unsafe extern "C" fn(Raw, u64, *mut u8, usize) -> usize,
    deadline: unsafe extern "C" fn(Raw) -> u64,
    ping: unsafe extern "C" fn(Raw, *const u8, usize, u16, u16, *const u8, usize) -> bool,
    arp: unsafe extern "C" fn(*const u8, usize, *mut [u8; 28]) -> bool,
    icmp: unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut [u16; 4]) -> bool,
    neighbor: unsafe extern "C" fn(*const u8, usize, *mut [u8; 30]) -> bool,
}

impl Frames {
    fn load(host: Calls) -> Frames {
        let find = |name: &str| Calls::find(&format!("rattle_{name}"));
        unsafe {
            Frames {
                host,
                open: transmute(find("station_open")),
                close: transmute(find("station_close")),
                ip: transmute(find("station_ip")),
                own: transmute(find("station_own")),
                route: transmute(find("station_route")),
                receive: transmute(find("station_receive")),
                transmit: transmute(find("station_transmit")),
                deadline: transmute(find("station_deadline")),
                ping: transmute(find("station_ping")),
                arp: transmute(find("arp")),
                icmp: transmute(find("icmp")),
                neighbor: transmute(find("neighbor")),
            }
        }
    }
}

struct Station {
    calls: Frames,
    it: Raw,
    now: u64,
    more: [usize; 4],
}

impl Drop for Station {
    fn drop(&mut self) {
        unsafe { (self.calls.close)(self.it) }
    }
}

impl Station {
    /// It has 10.0.0.1/24 and fd00::1/64.
    fn new(calls: Frames, neighbors: usize) -> Station {
        let sizes = [2, 64, 65536, 4, 65536, 2, neighbors, 4, 64];
        let it = unsafe { (calls.open)(&OURS, 1500, &sizes) };
        let mut station = Station { calls, it, now: 0, more: [0; 4] };
        assert!(station.own(&address(false, 1), 24) && station.own(&address(true, 1), 64));
        station
    }
    fn own(&mut self, own: &[u8], bits: u8) -> bool {
        unsafe { (self.calls.own)(self.it, own.as_ptr(), own.len(), bits) }
    }
    fn route(&mut self, net: &[u8], bits: u8, gateway: &[u8]) -> bool {
        unsafe { (self.calls.route)(self.it, net.as_ptr(), net.len(), bits, gateway.as_ptr()) }
    }
    fn receive(&mut self, frame: &[u8]) -> usize {
        self.receive_with(99, frame)
    }
    fn receive_with(&mut self, random: u64, frame: &[u8]) -> usize {
        // Exactly as long as the frame, so that a read past its end would be past the allocation's.
        let frame = frame.to_vec().into_boxed_slice();
        unsafe { (self.calls.receive)(self.it, self.now, random, frame.as_ptr(), frame.len(), &mut self.more) }
    }
    fn next(&mut self) -> Option<Vec<u8>> {
        let mut out = vec![0xee; 1514];
        // It gives nothing after some steps without a frame, and then `deadline` says that there may be more.
        for _ in 0..100 {
            let len = unsafe { (self.calls.transmit)(self.it, self.now, out.as_mut_ptr(), out.len()) };
            if len != NONE {
                out.truncate(len);
                return Some(out);
            }
            if self.deadline() > self.now {
                return None;
            }
        }
        panic!("it says that there is more, but there isn't")
    }
    fn all(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.next()).take(1000).collect()
    }
    fn deadline(&self) -> u64 {
        unsafe { (self.calls.deadline)(self.it) }
    }
    fn ping(&mut self, to: &[u8], sequence: u16, data: &[u8]) -> bool {
        unsafe { (self.calls.ping)(self.it, to.as_ptr(), to.len(), 77, sequence, data.as_ptr(), data.len()) }
    }
    fn raw(&self) -> Raw {
        unsafe { (self.calls.ip)(self.it) }
    }
    fn bind(&mut self, i: usize, port: u16) {
        assert_eq!(unsafe { (self.calls.host.bind)(self.raw(), i, [].as_ptr(), 0, port) }, 0);
    }
    fn send(&mut self, i: usize, to: &[u8], port: u16, text: &[u8]) -> u32 {
        unsafe { (self.calls.host.send)(self.raw(), i, to.as_ptr(), to.len(), port, text.as_ptr(), text.len(), false) }
    }
    fn take(&mut self, i: usize) -> Option<Vec<u8>> {
        let (mut path, mut out) = ([0; 36], vec![0; 65536]);
        let len = unsafe { (self.calls.host.take)(self.raw(), i, false, out.as_mut_ptr(), out.len(), &mut path) };
        out.truncate(if len == NONE { return None } else { len });
        Some(out)
    }
    /// Tells it a neighbor's address as he does who asks for ours, and drops the answer.
    fn meet(&mut self, n: u8, v6: bool, mac: Mac) {
        self.receive(&asks(&address(v6, n), &address(v6, 1), mac));
        self.all();
    }
}

// ---- Frames by hand

fn frame(to: Mac, from: Mac, kind: u16, payload: &[u8]) -> Vec<u8> {
    [&to[..], &from, &kind.to_be_bytes(), payload].concat()
}

fn packet(to: Mac, from: Mac, packet: &[u8]) -> Vec<u8> {
    frame(to, from, if packet[0] / 16 == 4 { 0x800 } else { 0x86dd }, packet)
}

fn arp(operation: u16, from: Mac, source: &[u8], to: Mac, target: &[u8]) -> Vec<u8> {
    [&[0, 1, 8, 0, 6, 4][..], &operation.to_be_bytes(), &from, source, &to, target].concat()
}

fn group(target: &[u8]) -> Vec<u8> {
    [&[0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff][..], &target[13..]].concat()
}

fn group_mac(group: &[u8]) -> Mac {
    [0x33, 0x33, group[12], group[13], group[14], group[15]]
}

/// An ICMPv6 message to a neighbor.
fn icmp6(from: &[u8], to: &[u8], hops: u8, message: &[u8]) -> Vec<u8> {
    let mut packet = ip(from, to, 58, &[], &sealed(from, to, 58, message.to_vec(), 2));
    packet[7] = hops;
    packet
}

fn solicitation(from: &[u8], target: &[u8], mac: Mac) -> Vec<u8> {
    let message = [&[135, 0, 0, 0, 0, 0, 0, 0][..], target, &[1, 1], &mac].concat();
    let to = group(target);
    packet(group_mac(&to), mac, &icmp6(from, &to, 255, &message))
}

fn advertisement(flags: u8, from: &[u8], to: &[u8], target: &[u8], mac: Mac) -> Vec<u8> {
    let message = [&[136, 0, 0, 0, flags, 0, 0, 0][..], target, &[2, 1], &mac].concat();
    packet(OURS, mac, &icmp6(from, to, 255, &message))
}

/// The question who has `target`.
fn asks(from: &[u8], target: &[u8], mac: Mac) -> Vec<u8> {
    if target.len() == 4 { frame(ALL, mac, 0x806, &arp(1, mac, from, [0; 6], target)) } else { solicitation(from, target, mac) }
}

/// The answer to our question who has `target`.
fn tells(target: &[u8], mac: Mac) -> Vec<u8> {
    let us = address(target.len() == 16, 1);
    if target.len() == 4 { frame(OURS, mac, 0x806, &arp(2, mac, target, OURS, &us)) } else { advertisement(0x60, target, &us, target, mac) }
}

fn echo(v6: bool, from: &[u8], to: &[u8], is_answer: bool, data: &[u8]) -> Vec<u8> {
    let kind = match (v6, is_answer) { (false, false) => 8, (false, true) => 0, (true, false) => 128, (true, true) => 129 };
    let mut message = [&[kind, 0, 0, 0, 1, 2, 3, 4][..], data].concat();
    if v6 {
        return ip(from, to, 58, &[], &sealed(from, to, 58, message, 2));
    }
    let value = 65535 - sum(&[&message]);
    message[2..4].copy_from_slice(&value.to_be_bytes());
    ip(from, to, 1, &[], &message)
}

// ---- The wire formats

fn formats(calls: Frames) {
    let mut random = Random(1);
    let mut taken = [0; 3];
    for _ in 0..300_000 {
        // ARP: what one takes the other takes, and both write it alike.
        let mut bytes = arp(1 + random.below(2) as u16, PEER, &random.bytes(4), OTHER, &random.bytes(4));
        for _ in 0..random.below(3) {
            let at = random.below(bytes.len());
            bytes[at] = random.next() as u8;
        }
        bytes.truncate(if random.below(4) == 0 { random.below(29) } else { 28 });
        bytes.extend(if random.below(4) == 0 { random.bytes(9) } else { vec![] });
        let mut own = [0; 28];
        let is_taken = unsafe { (calls.arp)(bytes.as_ptr(), bytes.len(), &mut own) };
        let theirs = ArpPacket::new_checked(&bytes[..]).and_then(|packet| ArpRepr::parse(&packet)).ok().map(|repr| {
            let mut out = [0; 28];
            repr.emit(&mut ArpPacket::new_unchecked(&mut out[..]));
            out
        });
        assert_eq!(is_taken.then_some(own), theirs, "{bytes:?}");
        taken[0] += usize::from(is_taken);

        // ICMP, whose checksum both check
        let v6 = random.below(2) == 1;
        let both = [address(v6, 1), address(v6, 2)];
        let known: &[u8] = if v6 { &[1, 2, 3, 4, 128, 129] } else { &[0, 3, 8, 11, 12, 77] };
        let len = random.below(80);
        let mut bytes = [&[known[random.below(known.len())], random.next() as u8, 0, 0][..], &random.bytes(len)].concat();
        if v6 {
            bytes = sealed(&both[0], &both[1], 58, bytes, 2);
        } else {
            let value = 65535 - sum(&[&bytes]);
            bytes[2..4].copy_from_slice(&value.to_be_bytes());
        }
        if random.below(4) == 0 {
            let at = random.below(bytes.len());
            bytes[at] ^= 1 << random.below(8);
        }
        let mut own = [0; 4];
        let is_taken = unsafe { (calls.icmp)(both.concat().as_ptr(), both[0].len(), bytes.as_ptr(), bytes.len(), &mut own) };
        let theirs = if v6 {
            let [from, to] = [0, 1].map(|k| Ipv6Address::from(<[u8; 16]>::try_from(&both[k][..]).unwrap()));
            // smoltcp takes only the kinds that it knows, so a flipped bit in the kind is not for it to judge.
            Icmpv6Packet::new_checked(&bytes[..]).map(|packet| packet.verify_checksum(&from, &to)).ok()
        } else {
            Icmpv4Packet::new_checked(&bytes[..]).map(|packet| packet.verify_checksum()).ok()
        };
        if let Some(is_right) = theirs.or((bytes.len() < 8).then_some(false)) {
            assert_eq!(is_taken, is_right, "{bytes:?}");
        }
        if is_taken {
            let word = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
            assert_eq!(own, [bytes[0].into(), bytes[1].into(), word(4), word(6)]);
            taken[1] += 1;
        }

        // Neighbor discovery's options
        let is_question = random.below(2) == 0;
        let mut body = random.bytes(16);
        for _ in 0..random.below(4) {
            let size = 1 + random.below(3);
            let kind = 1 + random.below(6) as u8;
            body.extend([kind, size as u8]);
            body.extend(random.bytes(8 * size - 2));
        }
        if random.below(4) == 0 {
            body.truncate(random.below(body.len() + 1));
        }
        if body.len() > 17 && random.below(4) == 0 {
            body[17] = random.below(5) as u8;
        }
        let mut own = [0; 30];
        let is_taken = unsafe { (calls.neighbor)(body.as_ptr(), body.len(), &mut own) };
        let message = [&[if is_question { 135 } else { 136 }, 0, 0, 0, 0, 0, 0, 0][..], &body].concat();
        let theirs = Icmpv6Packet::new_checked(&message[..]).and_then(|packet| NdiscRepr::parse(&packet)).ok();
        let (target, mac) = match theirs {
            Some(NdiscRepr::NeighborSolicit { target_addr, lladdr }) => (target_addr, lladdr),
            Some(NdiscRepr::NeighborAdvert { target_addr, lladdr, .. }) => (target_addr, lladdr),
            _ => {
                // smoltcp refuses a message with an option that has nothing to do with it (here a redirect's), and that is
                // too short. RFC 4861, 7.1.1: "The contents of any defined options that are not specified to be used with
                // Neighbor Solicitation messages MUST be ignored and the packet processed as normal."
                let mut at = 16;
                let mut is_other = false;
                while at + 1 < body.len() && body[at + 1] != 0 {
                    is_other |= (3..6).contains(&body[at]);
                    at += usize::from(body[at + 1]) * 8;
                }
                assert!(!is_taken || is_other, "{body:?}");
                continue;
            }
        };
        // A link-layer option that is longer than one of Ethernet is refused by us, and cut by smoltcp.
        let is_long = |body: &[u8]| {
            let mut at = 16;
            while at + 1 < body.len() {
                if body[at] < 3 && body[at] > 0 && body[at + 1] != 1 {
                    return true;
                }
                at += usize::from(body[at + 1]) * 8;
            }
            false
        };
        if is_long(&body) {
            continue;
        }
        if !is_taken {
            // An MTU or prefix of a wrong length spoils the message for us, and only itself for smoltcp.
            let mut at = 16;
            let mut is_wrong = false;
            while at + 1 < body.len() {
                is_wrong |= (body[at] == 5 && body[at + 1] != 1) || (body[at] == 3 && body[at + 1] != 4);
                at += usize::from(body[at + 1]) * 8;
            }
            assert!(is_wrong, "{body:?}");
            continue;
        }
        taken[2] += 1;
        assert_eq!(target.octets(), own[..16]);
        let at = if is_question { 16 } else { 23 };
        assert_eq!(mac.map(|mac| mac.as_bytes()[..6].to_vec()), (own[at] == 1).then(|| own[at + 1..at + 7].to_vec()));
    }
    println!("random ARP, ICMP and neighbor discovery: read alike, of which {taken:?} of 300000 are taken");
}

// ---- smoltcp's scenarios

fn is_question(frame: &[u8]) -> bool {
    frame[12..14] == [8, 6] || (frame[12..14] == [0x86, 0xdd] && frame[20] == 58 && frame[54] == 135)
}

/// Whether we know a neighbor now: a packet to him goes out at once.
fn knows(it: &mut Station, n: u8, v6: bool) -> Option<Mac> {
    it.all();
    assert_eq!(it.send(0, &address(v6, n), 9, b"x"), 0);
    let sent = it.all().into_iter().find(|frame| frame[12..14] != [8, 6] && frame[if v6 { 20 } else { 23 }] == 17);
    sent.map(|frame| frame[..6].try_into().unwrap())
}

fn neighbors(calls: Frames) {
    for v6 in [false, true] {
        let new = |count| {
            let mut it = Station::new(calls, count);
            it.bind(0, 53);
            it
        };
        // test_fill and test_expire
        let mut it = new(3);
        assert_eq!(knows(&mut it, 2, v6), None);
        let mut it = new(3);
        it.meet(2, v6, PEER);
        assert_eq!(knows(&mut it, 2, v6), Some(PEER));
        assert_eq!(knows(&mut it, 3, v6), None);
        it.now = 120 * SECOND;
        assert_eq!(knows(&mut it, 2, v6), None);
        // test_replace: with us only an answer to our question replaces an address that is still right. We ask again in
        // its last 15 seconds.
        let mut it = new(3);
        it.meet(2, v6, PEER);
        it.meet(2, v6, OTHER);
        it.receive(&tells(&address(v6, 2), OTHER));
        assert_eq!(knows(&mut it, 2, v6), Some(PEER));
        it.now = 50 * SECOND;
        assert_eq!(knows(&mut it, 2, v6), Some(PEER));
        it.receive(&tells(&address(v6, 2), OTHER));
        assert_eq!(knows(&mut it, 2, v6), Some(OTHER));
        // test_evict: the one who goes is the one whose address is right for the shortest time, of those that we have sent
        // something of our own. One who only told us where he is goes before them.
        let mut it = new(3);
        for (n, at) in [(3, 50_000), (2, 100_000), (4, 200_000)] {
            it.now = at;
            it.meet(n, v6, [2, 0, 0, 0, 0, n]);
        }
        it.now = SECOND;
        for n in [3, 2, 4] {
            assert_eq!(knows(&mut it, n, v6), Some([2, 0, 0, 0, 0, n]));
        }
        assert_eq!(knows(&mut it, 5, v6), None);
        it.receive(&tells(&address(v6, 5), [2, 0, 0, 0, 0, 5]));
        assert_eq!(knows(&mut it, 5, v6), Some([2, 0, 0, 0, 0, 5]));
        assert_eq!(knows(&mut it, 2, v6), Some(PEER));
        assert_eq!(knows(&mut it, 4, v6), Some([2, 0, 0, 0, 0, 4]));
        assert_eq!(knows(&mut it, 3, v6), None);
        // test_hush: one question a second for each address, and no more than three.
        let mut it = new(3);
        let mut asked = vec![];
        for tick in 0..200 {
            it.now = tick * SECOND / 10;
            assert_eq!(it.send(0, &address(v6, 9), 9, b"x"), 0);
            let sent = it.all();
            assert!(sent.len() <= 1);
            if let Some(frame) = sent.first() {
                let mut expected = asks(&address(v6, 1), &address(v6, 9), OURS);
                if !v6 {
                    expected[22..28].copy_from_slice(&OURS);
                }
                assert_eq!(*frame, expected);
                asked.push(it.now);
            }
        }
        assert!(asked.windows(2).all(|two| two[1] - two[0] >= SECOND), "{asked:?}");
        // The waiting packets go out in order once the answer comes, and only those of this address.
        let mut it = new(3);
        for text in [b"1", b"2"] {
            it.send(0, &address(v6, 2), 9, text);
        }
        it.send(0, &address(v6, 3), 9, b"3");
        it.all();
        it.receive(&tells(&address(v6, 2), PEER));
        let sent = it.all();
        assert_eq!(sent.iter().map(|frame| (frame[0..6].to_vec(), *frame.last().unwrap())).collect::<Vec<_>>(), [(PEER.to_vec(), b'1'), (PEER.to_vec(), b'2')]);
        // They don't wait forever.
        it.now = 10 * SECOND;
        it.receive(&tells(&address(v6, 3), OTHER));
        assert!(it.all().iter().all(|frame| is_question(frame)));
        // Nobody can fill the table for good: others who ask for us don't hinder that we find somebody.
        let mut it = new(3);
        for n in 10..200 {
            it.meet(n, v6, [2, 0, 0, 0, 1, n]);
        }
        assert_eq!(knows(&mut it, 5, v6), None);
        it.receive(&tells(&address(v6, 5), PEER));
        assert_eq!(knows(&mut it, 5, v6), Some(PEER));
        // Nor do those that never answer, once they have had a second for it.
        let mut it = new(3);
        for n in 10..20 {
            assert_eq!(knows(&mut it, n, v6), None);
        }
        it.now = SECOND;
        assert_eq!(knows(&mut it, 5, v6), None);
        it.now = 3 * SECOND;
        let asked = it.all();
        it.receive(&tells(&address(v6, 5), PEER));
        assert_eq!(knows(&mut it, 5, v6), Some(PEER), "{asked:?}");
    }
}

/// Whom we ask for when we send to somebody.
fn hop(it: &mut Station, to: &[u8]) -> Option<Vec<u8>> {
    // Until it has given up on those before
    for _ in 0..10 {
        it.now += 10 * SECOND;
        it.all();
    }
    if it.send(0, to, 9, b"x") != 0 {
        return None;
    }
    let sent = it.all();
    let frame = sent.first()?;
    Some(if to.len() == 4 { frame[38..42].to_vec() } else { frame[62..78].to_vec() })
}

fn routes(calls: Frames) {
    // test_fill of `iface/route.rs`, and that the longest prefix wins
    for v6 in [false, true] {
        let of = |net: u8, n: u8| if v6 { [&[0xfd, 0, 0, 0, 0, 0, 0, net][..], &[0; 7], &[n]].concat() } else { vec![10, 0, net, n] };
        let mut it = Station::new(calls, 8);
        it.bind(0, 53);
        assert_eq!(hop(&mut it, &of(0, 9)), Some(of(0, 9)));
        for net in [1, 2] {
            assert_eq!(hop(&mut it, &of(net, 1)), None);
        }
        let bits = if v6 { 64 } else { 24 };
        assert!(it.route(&of(1, 0), bits, &of(0, 101)));
        for n in [1, 13, 42] {
            assert_eq!(hop(&mut it, &of(1, n)), Some(of(0, 101)));
        }
        assert_eq!(hop(&mut it, &of(2, 1)), None);
        assert!(it.route(&of(0, 0), 0, &of(0, 100)));
        assert_eq!(hop(&mut it, &of(1, 1)), Some(of(0, 101)));
        assert_eq!(hop(&mut it, &of(2, 1)), Some(of(0, 100)));
        assert_eq!(hop(&mut it, &of(0, 77)), Some(of(0, 77)));
        assert!(it.route(&of(1, 13), if v6 { 128 } else { 32 }, &of(0, 102)));
        assert_eq!(hop(&mut it, &of(1, 13)), Some(of(0, 102)));
        assert_eq!(hop(&mut it, &of(1, 14)), Some(of(0, 101)));
        assert!(it.route(&of(3, 0), bits, &of(0, 103)) && !it.route(&of(4, 0), bits, &of(0, 104)));
    }
}

fn answers(calls: Frames) {
    let new = || Station::new(calls, 8);
    let none = Vec::<Vec<u8>>::new();
    for v6 in [false, true] {
        let (us, peer) = (address(v6, 1), address(v6, 2));
        // test_handle_valid_arp_request, test_handle_valid_ndisc_request
        let mut it = new();
        assert_eq!(it.receive(&asks(&peer, &us, PEER)), 0);
        let expected = if v6 {
            // We say that our word overrides (RFC 4861, 7.2.4), and smoltcp doesn't.
            let message = [&[136, 0, 0, 0, 0x60, 0, 0, 0][..], &us, &[2, 1], &OURS].concat();
            packet(PEER, OURS, &icmp6(&us, &peer, 255, &message))
        } else {
            frame(PEER, OURS, 0x806, &arp(2, OURS, &us, PEER, &peer))
        };
        assert_eq!(it.all(), [expected]);
        // test_handle_other_arp_request
        let mut it = new();
        it.bind(0, 53);
        it.receive(&asks(&peer, &address(v6, 3), PEER));
        assert_eq!(it.all(), none);
        assert_eq!(knows(&mut it, 2, v6), None);
        // ndisc_neighbor_advertisement_ethernet: with us only if we have asked.
        let mut it = new();
        it.bind(0, 53);
        it.receive(&tells(&peer, PEER));
        assert_eq!(knows(&mut it, 2, v6), None);
        // ndisc_neighbor_advertisement_ethernet_multicast_addr
        it.receive(&tells(&peer, ALL));
        it.receive(&tells(&peer, [0x33, 0x33, 0, 0, 0, 0]));
        assert_eq!(knows(&mut it, 2, v6), None);
        it.receive(&tells(&peer, PEER));
        assert_eq!(knows(&mut it, 2, v6), Some(PEER));
        // A question from our own address, or from a group's or nobody's, teaches nothing.
        let mut it = new();
        it.bind(0, 53);
        for from in [us.clone(), vec![if v6 { 0xff } else { 0xe0 }; us.len()]] {
            it.receive(&asks(&from, &us, PEER));
        }
        it.receive(&asks(&address(v6, 7), &us, ALL));
        assert_eq!(it.all(), none);

        // icmp_echo_request, imcp_empty_echo_request, test_handle_ipv4_broadcast and test_icmp_reply_size
        for len in [0, 1, 4, 56, 1400, if v6 { 1452 } else { 1472 }] {
            let mut it = new();
            it.meet(2, v6, PEER);
            let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            assert_eq!(it.receive(&packet(OURS, PEER, &echo(v6, &peer, &us, false, &data))), 3);
            let mut sent = it.all();
            assert_eq!(sent.len(), 1);
            if !v6 {
                sent[0][20] = 0;
                fix_ip(&mut sent[0][14..]);
            }
            assert_eq!(sent[0], packet(PEER, OURS, &echo(v6, &us, &peer, true, &data)));
        }
        // icmp_echo_reply_as_input, and test_icmpv4_socket for our `ping`
        let mut it = new();
        it.meet(2, v6, PEER);
        it.receive(&packet(OURS, PEER, &echo(v6, &peer, &us, true, b"Lorem Ipsum")));
        assert_eq!(it.all(), none);
        assert!(it.ping(&peer, 5, b"abc"));
        let sent = it.all();
        let at = 14 + if v6 { 40 } else { 20 };
        assert_eq!((sent.len(), &sent[0][at + 4..]), (1, &[0, 77, 0, 5, b'a', b'b', b'c'][..]));

        // test_icmp_error_port_unreachable and tcp_not_accepted
        let mut it = new();
        it.meet(2, v6, PEER);
        let asked = datagram(&peer, 67, &us, 68, &[0x2a; 12]);
        it.receive(&packet(OURS, PEER, &asked));
        let sent = it.all();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][at..at + 2], if v6 { [1, 4] } else { [3, 3] });
        assert_eq!(sent[0][at + 8..], asked);
        // test_no_icmp_no_unicast and test_handle_udp_broadcast: none for a broadcast or a group, by either address
        let everyone = if v6 { [&[0xff, 2][..], &[0; 13], &[1]].concat() } else { vec![255; 4] };
        it.receive(&packet(ALL, PEER, &datagram(&peer, 67, &everyone, 68, b"x")));
        it.receive(&packet(ALL, PEER, &asked));
        it.receive(&packet(ALL, PEER, &echo(v6, &peer, &everyone, false, b"x")));
        // test_local_subnet_broadcasts, tcp_listen_drops_unspecified_src: nor to somebody who can't have sent it
        for from in [everyone.clone(), vec![0; us.len()], us.clone()] {
            it.receive(&packet(OURS, PEER, &datagram(&from, 67, &us, 68, b"x")));
            it.receive(&packet(OURS, PEER, &echo(v6, &from, &us, false, b"x")));
        }
        if !v6 {
            for from in [vec![10, 0, 0, 255], vec![127, 0, 0, 1], vec![224, 0, 0, 1], vec![240, 0, 0, 1]] {
                it.receive(&packet(OURS, PEER, &datagram(&from, 67, &us, 68, b"x")));
                it.receive(&packet(OURS, PEER, &echo(v6, &from, &us, false, b"x")));
                // `net` still answers a segment from there with a reset, so none is tried here.
            }
            it.receive(&packet(ALL, PEER, &datagram(&peer, 67, &[10, 0, 0, 255], 68, b"x")));
        }
        // An error is never answered with an error, nor is a frame for somebody else.
        let mut error = [&[if v6 { 1 } else { 3 }, if v6 { 4 } else { 3 }, 0, 0, 0, 0, 0, 0][..], &datagram(&us, 68, &peer, 67, b"x")].concat();
        let error = if v6 {
            icmp6(&peer, &us, 64, &error)
        } else {
            let value = 65535 - sum(&[&error]);
            error[2..4].copy_from_slice(&value.to_be_bytes());
            ip(&peer, &us, 1, &[], &error)
        };
        assert_eq!(it.receive(&packet(OURS, PEER, &error)), 5);
        assert_eq!(it.receive(&packet(OTHER, PEER, &asked)), 1);
        let late: Vec<_> = it.all().into_iter().filter(|frame| frame[at - if v6 { 34 } else { 11 }] != 6).collect();
        assert_eq!(late, none);
        // A flood of questions and echo requests doesn't keep UDP silent.
        let mut it = new();
        it.bind(0, 53);
        it.meet(2, v6, PEER);
        for text in [b"1", b"2"] {
            it.send(0, &peer, 9, text);
        }
        let mut udp = 0;
        for _ in 0..8 {
            for _ in 0..50 {
                it.receive(&asks(&peer, &us, PEER));
                it.receive(&packet(OURS, PEER, &echo(v6, &peer, &us, false, b"x")));
            }
            udp += usize::from(it.next().unwrap()[if v6 { 20 } else { 23 }] == 17);
        }
        assert_eq!(udp, 2);
    }
    // Neighbor discovery from beyond the link, or for duplicate address detection
    let mut it = new();
    let (us, peer) = (address(true, 1), address(true, 2));
    let mut far = solicitation(&peer, &us, PEER);
    far[21] = 254;
    it.receive(&far);
    assert_eq!(it.all(), none);
    let message = [&[135, 0, 0, 0, 0, 0, 0, 0][..], &us].concat();
    it.receive(&packet(group_mac(&group(&us)), PEER, &icmp6(&[0; 16], &group(&us), 255, &message)));
    let sent = it.all();
    let all_nodes = [&[0xff, 2][..], &[0; 13], &[1]].concat();
    assert_eq!((sent.len(), &sent[0][..6], &sent[0][38..54]), (1, &[0x33, 0x33, 0, 0, 0, 1][..], &all_nodes[..]));
}

// ---- smoltcp

#[derive(Default)]
struct Wires {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}

impl Device for Wires {
    type RxToken<'a> = crate::tests::Rx;
    type TxToken<'a> = crate::tests::Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(crate::tests::Rx, crate::tests::Tx<'_>)> {
        Some((crate::tests::Rx(self.incoming.pop_front()?), crate::tests::Tx(&mut self.outgoing)))
    }
    fn transmit(&mut self, _: Instant) -> Option<crate::tests::Tx<'_>> {
        Some(crate::tests::Tx(&mut self.outgoing))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

struct Theirs {
    device: Wires,
    iface: Interface,
    sockets: SocketSet<'static>,
    udp: SocketHandle,
    tcp: SocketHandle,
}

impl Theirs {
    fn new(mac: Mac, n: u8) -> Theirs {
        let mut device = Wires::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ethernet(EthernetAddress(mac))), &mut device, Instant::ZERO);
        iface.update_ip_addrs(|all| {
            all.push(IpCidr::new(to_ip(&address(false, n)), 24)).unwrap();
            all.push(IpCidr::new(to_ip(&address(true, n)), 64)).unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 65536]));
        let udp = sockets.add(udp::Socket::new(rx, tx));
        let [rx, tx] = [0, 0].map(|_| tcp::SocketBuffer::new(vec![0; 65536]));
        let tcp = sockets.add(tcp::Socket::new(rx, tx));
        Theirs { device, iface, sockets, udp, tcp }
    }
    fn poll(&mut self, now: u64) {
        self.iface.poll(Instant::from_micros(now as i64), &mut self.device, &mut self.sockets);
    }
}

// ---- Random frames to both

/// What a frame that goes out says, without what each stack may choose.
fn meaning(frame: &[u8]) -> String {
    let to = &frame[..6];
    match frame[12..14] {
        // smoltcp writes all ones for the address that it asks for, and we write zeros.
        [8, 6] => format!("ARP {to:?} {:?} {:?}", &frame[20..32], &frame[38..42]),
        [8, 0] => {
            let at = 14 + usize::from(frame[14] % 16) * 4;
            match (frame[23], frame[at]) {
                // smoltcp writes the header of the packet anew, so we compare what is behind its checksum.
                (1, 3) => format!("error {to:?} {:?} {:?} {:?}", &frame[26..34], &frame[at..at + 2], &frame[at + 20..frame.len().min(at + 36)]),
                (6, _) => format!("TCP {to:?} {:?}", &frame[at..at + 14]),
                _ => format!("IPv4 {to:?} {} {:?} {:?}", frame[23], &frame[26..34], &frame[at..]),
            }
        }
        _ => match (frame[20], frame[54]) {
            (58, 1 | 4) => format!("error {to:?} {:?} {:?} {:?}", &frame[22..54], &frame[54..56], &frame[66..frame.len().min(110)]),
            // smoltcp doesn't say that its answer overrides, so its checksum is another.
            (58, 136) => format!("advertisement {to:?} {:?} {:?}", &frame[22..54], &frame[62..]),
            (6, _) => format!("TCP {to:?} {:?}", &frame[54..68]),
            _ => format!("IPv6 {to:?} {} {:?} {:?}", frame[20], &frame[22..54], &frame[54..]),
        },
    }
}

fn random_frames(calls: Frames) {
    let mut random = Random(7);
    let (mut counts, mut differences) = ([0usize; 2], BTreeMap::<&str, usize>::new());
    for round in 0..60_000u64 {
        let mut it = Station::new(calls, 8);
        let mut theirs = Theirs::new(OURS, 1);
        it.now = 1000 + round;
        it.bind(0, 53);
        theirs.sockets.get_mut::<udp::Socket>(theirs.udp).bind(53).unwrap();
        let v6 = random.below(2) == 1;
        let (us, peer) = (address(v6, 1), address(v6, 2));
        // Both know the peer, since he has asked for us.
        let first = asks(&peer, &us, PEER);
        it.receive(&first);
        theirs.device.incoming.push_back(first);
        theirs.poll(it.now);
        assert_eq!(it.all().iter().map(|f| meaning(f)).collect::<Vec<_>>(), theirs.device.outgoing.drain(..).map(|f| meaning(&f)).collect::<Vec<_>>());

        let len = [0, 1, 8, 40, 600][random.below(5)];
        let data = random.bytes(len);
        let kind = random.below(6);
        let mut sent = match kind {
            0 => asks(&peer, &us, PEER),
            1 => packet(OURS, PEER, &echo(v6, &peer, &us, false, &data)),
            2 => packet(OURS, PEER, &datagram(&peer, 9, &us, 50 + random.below(6) as u16, &data)),
            3 => packet(OURS, PEER, &segment(&peer, 9, &us, 80, [5, 6], [2, 16, 4, 17][random.below(4)], &data)),
            4 => packet(OURS, PEER, &echo(v6, &peer, &us, true, &data)),
            _ => {
                let len = random.below(100);
                let bytes = random.bytes(len);
                frame(OURS, PEER, [0x800, 0x806, 0x86dd, 0x1234][random.below(4)], &bytes)
            }
        };
        // Most frames get some damage, half of them with checksums that are right after it.
        for _ in 0..random.below(4) {
            let at = random.below(sent.len().min(80));
            sent[at] = match random.below(4) {
                0 => 0,
                1 => 255,
                2 => sent[at] ^ (1 << random.below(8)),
                _ => random.next() as u8,
            };
        }
        if sent.len() > 34 && sent[12..14] == [8, 0] && random.below(2) == 0 && usize::from(sent[14] % 16) * 4 + 14 <= sent.len() {
            fix_ip(&mut sent[14..]);
        }
        if random.below(10) == 0 {
            sent.truncate(random.below(sent.len() + 1));
        }
        it.receive(&sent);
        theirs.device.incoming.push_back(sent.clone());
        theirs.poll(it.now);
        let mut own: Vec<_> = it.all().iter().map(|f| meaning(f)).collect();
        let mut other: Vec<_> = theirs.device.outgoing.drain(..).map(|f| meaning(&f)).collect();
        own.sort();
        other.sort();
        counts[0] += 1;
        counts[1] += usize::from(!own.is_empty());
        if own != other {
            let name = why(&sent, &own, &other).unwrap_or_else(|| panic!("round {round}, v6 {v6}, kind {kind}\n{sent:?}\nours {own:?}\ntheirs {other:?}"));
            *differences.entry(name).or_default() += 1;
        }
        // The datagram reaches the application at both, or at neither.
        let text = it.take(0);
        let got = theirs.sockets.get_mut::<udp::Socket>(theirs.udp).recv().ok().map(|(text, _)| text.to_vec());
        if text != got {
            let name = why(&sent, &own, &other).unwrap_or_else(|| panic!("round {round}: {sent:?}\nours took {text:?}\ntheirs {got:?}"));
            *differences.entry(name).or_default() += 1;
        }
    }
    println!("random frames: {} to both, of which we answered {}, and {differences:?}", counts[0], counts[1]);
}

/// The reasons why we answer another way than smoltcp, all on purpose.
fn why(sent: &[u8], own: &[String], other: &[String]) -> Option<&'static str> {
    let to = &sent[..6];
    if to[0] % 2 == 1 && to != ALL && to != [0x33, 0x33, 0xff, 0, 0, 1] && own.is_empty() {
        return Some("smoltcp takes a frame to any group");
    }
    let is_kind = |text: &String, v4: &str, v6: &str| text.starts_with("error") && (text.contains(v4) || text.contains(v6));
    if own.is_empty() && other.iter().all(|text| is_kind(text, "] [3, 2] [", "] [4, ")) && !other.is_empty() {
        return Some("smoltcp says that it doesn't know a protocol or an option");
    }
    if own.is_empty() && sent[12..14] == [8, 0] && [[10, 0, 0, 255], [255; 4]].contains(&sent[30..34].try_into().unwrap()) {
        return Some("smoltcp answers echo requests to a broadcast address");
    }
    if own.is_empty() && sent[12..14] == [8, 0] && ![1, 6, 17].contains(&sent[23]) && other.iter().all(|text| text.starts_with("ARP")) {
        return Some("smoltcp asks for whom to tell that it doesn't know a protocol or an option");
    }
    if sent[12..14] == [0x86, 0xdd] && other.is_empty() && own.iter().all(|text| text.starts_with("advertisement")) {
        // We answer the frame's sender, whom we need no route for.
        return Some("we answer a solicitation from another net, or for a group that isn't our address's");
    }
    let is_v6 = sent[12..14] == [0x86, 0xdd];
    if own.is_empty() && is_v6 && ![6, 17, 58].contains(&sent[20]) && other.iter().all(|text| text.contains("] [135, 0, ")) {
        return Some("smoltcp asks for whom to tell that it doesn't know a protocol or an option");
    }
    if own.is_empty() && is_v6 && sent.len() >= 54 && sent[38..54] != address(true, 1) && sent[38] != 255 {
        return Some("smoltcp takes a packet for another address");
    }
    if own.is_empty() && sent[12..14] == [8, 6] && [[10, 0, 0, 255], [10, 0, 0, 1]].contains(&sent[28..32].try_into().unwrap()) {
        return Some("smoltcp answers ARP from a broadcast address, or from its own");
    }
    None
}

// ---- A bad Ethernet

/// Our station and smoltcp's host exchange streams, and pings and datagrams, while frames get lost, repeated and late.
fn bad_network(calls: Frames, v6: bool, we_connect: bool, seed: u64) -> [usize; 3] {
    let mut random = Random(seed);
    let mut it = Station::new(calls, 4);
    let mut theirs = Theirs::new(PEER, 2);
    let host = calls.host;
    let (us, peer) = (address(v6, 1), address(v6, 2));
    it.bind(0, 53);
    let connection = if we_connect {
        theirs.sockets.get_mut::<tcp::Socket>(theirs.tcp).listen(80).unwrap();
        let i = unsafe { (host.connect)(it.raw(), 0, peer.as_ptr(), peer.len(), 50000, 80, random.next()) };
        assert_eq!(i, 0);
        i
    } else {
        assert_eq!(unsafe { (host.listen)(it.raw(), 0, [].as_ptr(), 0, 80) }, 0);
        let socket = theirs.sockets.get_mut::<tcp::Socket>(theirs.tcp);
        socket.connect(theirs.iface.context(), (to_ip(&us), 80), 50000).unwrap();
        0
    };
    let bodies = [random.bytes(100_000), random.bytes(100_000)];
    let (mut put, mut got) = ([0, 0], [Vec::<u8>::new(), vec![]]);
    let mut way: Vec<(u64, bool, Vec<u8>)> = vec![];
    let (mut pongs, mut frames, mut now) = (0, 0, 0);
    while got[0].len() < bodies[0].len() || got[1].len() < bodies[1].len() {
        now += 500;
        assert!(now < 600 * SECOND, "stuck: {:?} of {:?}", got.each_ref().map(Vec::len), put);
        it.now = now;
        if now % 100_000 == 0 {
            it.ping(&peer, (now / 100_000) as u16, b"0123456789");
        }
        // Our side
        if unsafe { (host.state)(it.raw(), connection) } != 99 {
            put[0] += unsafe { (host.write)(it.raw(), connection, bodies[0][put[0]..].as_ptr(), bodies[0].len() - put[0]) };
            let mut buffer = vec![0; 65536];
            let n = unsafe { (host.read)(it.raw(), connection, buffer.as_mut_ptr(), buffer.len()) };
            got[1].extend(&buffer[..n]);
        }
        // Theirs
        let socket = theirs.sockets.get_mut::<tcp::Socket>(theirs.tcp);
        if socket.may_send() {
            put[1] += socket.send_slice(&bodies[1][put[1]..]).unwrap();
        }
        while socket.can_recv() {
            socket.recv(|bytes| (bytes.len(), got[0].extend(bytes.iter()))).unwrap();
        }
        theirs.poll(now);
        let from_us = it.all().into_iter().map(|frame| (false, frame));
        let from_them = theirs.device.outgoing.drain(..).map(|frame| (true, frame));
        for (is_ours, frame) in from_us.chain(from_them).collect::<Vec<_>>() {
            frames += 1;
            for _ in 0..1 + usize::from(random.below(30) == 0) {
                if random.below(30) != 0 {
                    let mut frame = frame.clone();
                    if random.below(50) == 0 {
                        let at = random.below(frame.len());
                        frame[at] ^= 1 << random.below(8);
                    }
                    way.push((now + 1000 + if random.below(20) == 0 { 5000 } else { 0 }, is_ours, frame));
                }
            }
        }
        for (_, is_ours, frame) in way.extract_if(.., |(at, _, _)| *at <= now) {
            if !is_ours {
                theirs.device.incoming.push_back(frame);
            } else if it.receive(&frame) == 4 {
                // Its numbers and data are ours, since the checksum is right.
                let packet = &frame[14..];
                assert_eq!((it.more[0], &packet[it.more[2]..it.more[3]]), (77, &b"0123456789"[..]));
                pongs += 1;
            }
        }
    }
    assert!(got[0] == bodies[0] && got[1] == bodies[1], "the streams differ");
    [frames, pongs, now as usize / 1000]
}

pub fn run() {
    let calls = Frames::load(Calls::load());
    formats(calls);
    neighbors(calls);
    println!("smoltcp's scenarios for neighbors pass");
    routes(calls);
    println!("smoltcp's scenarios for routes pass");
    answers(calls);
    println!("smoltcp's scenarios for ARP, neighbor discovery and ICMP pass");
    random_frames(calls);
    for (v6, we_connect) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut totals = [0; 3];
        for seed in 0..30 {
            let counts = bad_network(calls, v6, we_connect, seed);
            (0..3).for_each(|k| totals[k] += counts[k]);
        }
        let [frames, pongs, time] = totals;
        let names = [if v6 { "IPv6" } else { "IPv4" }, if we_connect { "we connect" } else { "smoltcp connects" }];
        println!("bad Ethernet, {}, {}: 30 runs, {frames} frames, {pongs} pings answered, {time} ms", names[0], names[1]);
    }
    strangers_link::test(calls);
}
