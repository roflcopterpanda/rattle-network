// SPDX-License-Identifier: MIT

//! Tests of fragments: our `Host` against smoltcp both ways over IPv4, against itself for both IP versions, against a
//! simple model for random and hostile fragments, and what is known to have hurt others. smoltcp 0.14 only reads IPv6's
//! fragment header, and neither splits nor joins such packets, so for IPv6 the model is all there is to compare with.
//!
//! `scenarios` are smoltcp's own tests of `iface/fragmentation.rs` and `iface/interface/tests/ipv4.rs` (0BSD), as far as
//! they apply.

use crate::tests::{Calls, Random, Raw, Rx, Tx, address, datagram, fix_ip, ip, sum, to_ip};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::udp;
use smoltcp::time::Instant;
use smoltcp::wire::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::transmute;

const NONE: usize = usize::MAX;
const SECOND: u64 = 1_000_000;
// What `receive` gives.
const TAKEN: usize = 0;
const BROKEN: usize = 1;
const ECHO: usize = 2;
const PONG: usize = 3;
const KEPT: usize = 6;
const AGAIN: usize = 7;
const ENDED: usize = 8;
const REFUSED: usize = 9;

#[derive(Clone, Copy)]
struct Parts {
    open: unsafe extern "C" fn(*const u8, usize, usize, usize, usize, usize, u64) -> Raw,
    close: unsafe extern "C" fn(Raw),
    receive: unsafe extern "C" fn(Raw, u64, *const u8, usize, *mut [usize; 3]) -> usize,
    whole: unsafe extern "C" fn(Raw, usize, usize, *mut u8),
    transmit: unsafe extern "C" fn(Raw, u64, *mut u8, usize) -> usize,
    deadline: unsafe extern "C" fn(Raw) -> u64,
    bind: unsafe extern "C" fn(Raw, usize, u16) -> bool,
    send: unsafe extern "C" fn(Raw, usize, *const u8, usize, u16, *const u8, usize) -> bool,
    take: unsafe extern "C" fn(Raw, usize, *mut u8) -> usize,
    ping: unsafe extern "C" fn(Raw, *const u8, usize, u16, *const u8, usize) -> bool,
    pass: unsafe extern "C" fn(Raw, Raw, u64, *mut u8, usize),
    piece: unsafe extern "C" fn(*const u8, usize, *mut [usize; 6]) -> bool,
}

impl Parts {
    fn load() -> Parts {
        // It opens the library.
        Calls::load();
        let find = |name: &str| Calls::find(&format!("rattle_{name}"));
        unsafe {
            Parts {
                open: transmute(find("parts_open")),
                close: transmute(find("parts_close")),
                receive: transmute(find("parts_receive")),
                whole: transmute(find("parts_whole")),
                transmit: transmute(find("parts_transmit")),
                deadline: transmute(find("parts_deadline")),
                bind: transmute(find("parts_bind")),
                send: transmute(find("parts_send")),
                take: transmute(find("parts_take")),
                ping: transmute(find("parts_ping")),
                pass: transmute(find("parts_pass")),
                piece: transmute(find("piece")),
            }
        }
    }
}

struct Host {
    calls: Parts,
    it: Raw,
    now: u64,
    mtu: usize,
    more: [usize; 3],
}

impl Drop for Host {
    fn drop(&mut self) {
        unsafe { (self.calls.close)(self.it) }
    }
}

impl Host {
    /// It has 10.0.0.n/24 or fd00::n/64, and a socket for port 53.
    fn new(calls: Parts, v6: bool, n: u8, mtu: usize, slots: usize, size: usize) -> Host {
        Host::with_room(calls, v6, n, mtu, slots, size, 1 << 20)
    }
    fn with_room(calls: Parts, v6: bool, n: u8, mtu: usize, slots: usize, size: usize, room: usize) -> Host {
        let own = address(v6, n);
        let it = unsafe { (calls.open)(own.as_ptr(), own.len(), mtu, slots, size, room, u64::from(n) * 0x1234_5678_9abc_def1) };
        assert!(unsafe { (calls.bind)(it, 0, 53) });
        Host { calls, it, now: 0, mtu, more: [0; 3] }
    }
    fn receive(&mut self, packet: &[u8]) -> usize {
        // Exactly as long as the packet, so that a read past its end would be past the allocation's.
        let packet = packet.to_vec().into_boxed_slice();
        unsafe { (self.calls.receive)(self.it, self.now, packet.as_ptr(), packet.len(), &mut self.more) }
    }
    /// The data of an answer to a ping, which `receive` has just given.
    fn pong(&self, packet: &[u8]) -> Vec<u8> {
        let [from, to, is_joined] = self.more;
        if is_joined == 0 {
            return packet[from..to].to_vec();
        }
        let mut out = vec![0; to - from];
        unsafe { (self.calls.whole)(self.it, from, to, out.as_mut_ptr()) };
        out
    }
    fn next(&mut self) -> Option<Vec<u8>> {
        let mut out = vec![0xee; self.mtu];
        let len = unsafe { (self.calls.transmit)(self.it, self.now, out.as_mut_ptr(), out.len()) };
        (len != NONE).then(|| {
            out.truncate(len);
            out
        })
    }
    fn all(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.next()).take(100_000).collect()
    }
    fn deadline(&self) -> u64 {
        unsafe { (self.calls.deadline)(self.it) }
    }
    fn send(&mut self, to: &[u8], port: u16, text: &[u8]) -> bool {
        unsafe { (self.calls.send)(self.it, 0, to.as_ptr(), to.len(), port, text.as_ptr(), text.len()) }
    }
    fn take(&mut self) -> Option<Vec<u8>> {
        let mut out = vec![0; 65536];
        let len = unsafe { (self.calls.take)(self.it, 0, out.as_mut_ptr()) };
        out.truncate(if len == NONE { return None } else { len });
        Some(out)
    }
    fn ping(&mut self, to: &[u8], sequence: u16, data: &[u8]) -> bool {
        unsafe { (self.calls.ping)(self.it, to.as_ptr(), to.len(), sequence, data.as_ptr(), data.len()) }
    }
}

// ---- Fragments by hand

fn ident4(ident: u32) -> [u8; 2] {
    (ident as u16).to_be_bytes()
}

/// `text` at `at` of the payload of a packet with this number. Its length needn't be right.
pub fn fragment(from: &[u8], to: &[u8], protocol: u8, ident: u32, at: usize, more: bool, text: &[u8]) -> Vec<u8> {
    assert!(at % 8 == 0);
    if from.len() == 4 {
        let mut packet = ip(from, to, protocol, &[], text);
        packet[4..6].copy_from_slice(&ident4(ident));
        packet[6..8].copy_from_slice(&((at / 8) as u16 | if more { 0x2000 } else { 0 }).to_be_bytes());
        fix_ip(&mut packet);
        return packet;
    }
    let mut own = vec![protocol, 0];
    own.extend((at as u16 | u16::from(more)).to_be_bytes());
    own.extend(ident.to_be_bytes());
    own.extend(text);
    ip(from, to, 44, &[], &own)
}

/// The payload of an IP packet with a UDP datagram for port 53.
fn udp_payload(from: &[u8], to: &[u8], text: &[u8]) -> Vec<u8> {
    let whole = datagram(from, 5000, to, 53, text);
    whole[if from.len() == 4 { 20 } else { 40 }..].to_vec()
}

fn split(payload: &[u8], size: usize) -> Vec<(usize, bool, Vec<u8>)> {
    (0..payload.len()).step_by(size).map(|at| (at, at + size < payload.len(), payload[at..payload.len().min(at + size)].to_vec())).collect()
}

/// What a fragment says of itself: the number, the place, whether more follow, and its bytes.
fn read(calls: Parts, packet: &[u8]) -> Option<(usize, usize, bool, Vec<u8>)> {
    let mut out = [0; 6];
    unsafe { (calls.piece)(packet.as_ptr(), packet.len(), &mut out) }.then(|| (out[1], out[2], out[3] != 0, packet[out[4]..out[5]].to_vec()))
}

// ---- The formats

fn formats(calls: Parts) {
    let mut random = Random(3);
    let mut taken = [0; 2];
    for _ in 0..200_000 {
        let v6 = random.below(2) == 1;
        let [from, to] = [address(v6, 1), address(v6, 2)];
        let len = random.below(60);
        let text = random.bytes(len);
        let at = random.below(8192) * 8;
        let mut packet = fragment(&from, &to, 17, random.next() as u32, at, random.below(2) == 0, &text);
        // Extension headers before the fragment header, of which smoltcp's parsers read the lengths
        let mut before = 0;
        if v6 {
            let mut kind = 44;
            for _ in 0..random.below(3) {
                let own = [43, 60][random.below(2)];
                let size = 8 + 8 * random.below(3);
                let mut header = random.bytes(size);
                header[0] = kind;
                header[1] = (size / 8 - 1) as u8;
                packet.splice(40..40, header);
                kind = own;
                before += size;
            }
            packet[6] = kind;
            let len = (packet.len() - 40) as u16;
            packet[4..6].copy_from_slice(&len.to_be_bytes());
        }
        for _ in 0..random.below(3) {
            let i = random.below(packet.len().min(48 + before));
            packet[i] ^= 1 << random.below(8);
        }
        if !v6 && random.below(4) != 0 && usize::from(packet[0] % 16) * 4 <= packet.len() && packet[0] % 16 > 2 {
            fix_ip(&mut packet[..]);
        }
        if random.below(8) == 0 {
            packet.truncate(random.below(packet.len() + 1));
        }
        let theirs = if packet.first().is_some_and(|b| b / 16 == 4) {
            Ipv4Packet::new_checked(&packet[..]).ok().filter(|it| it.verify_checksum() && it.header_len() >= 20).and_then(|it| {
                let at = usize::from(it.frag_offset());
                (it.more_frags() || at != 0).then(|| (usize::from(it.ident()), at, it.more_frags(), it.payload().to_vec()))
            })
        } else {
            Ipv6Packet::new_checked(&packet[..]).ok().filter(|it| it.version() == 6).and_then(|it| {
                let (mut kind, mut rest) = (it.next_header(), it.payload());
                loop {
                    match kind {
                        IpProtocol::Ipv6Frag => {
                            // smoltcp's header begins after the first two bytes, and its offset counts units of 8.
                            let it = Ipv6FragmentHeader::new_checked(rest.get(2..8)?).ok()?;
                            return Some((it.ident() as usize, usize::from(it.frag_offset()) * 8, it.more_frags(), rest[8..].to_vec()));
                        }
                        IpProtocol::HopByHop | IpProtocol::Ipv6Route | IpProtocol::Ipv6Opts => {
                            let own = Ipv6ExtHeader::new_checked(rest).ok()?;
                            let len = 8 + 8 * usize::from(rest[1]);
                            kind = own.next_header();
                            rest = rest.get(len..)?;
                        }
                        _ => return None,
                    }
                }
            })
        };
        let ours = read(calls, &packet);
        taken[usize::from(v6)] += usize::from(ours.is_some());
        assert_eq!(ours, theirs, "{packet:?}");
    }
    println!("random fragments: read as smoltcp's parsers do, of which {taken:?} (IPv4, IPv6) of 200000 are taken");
}

// ---- Against smoltcp

#[derive(Default)]
struct Queues {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for Queues {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.incoming.pop_front()?), Tx(&mut self.outgoing)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.outgoing))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Smol {
    device: Queues,
    iface: Interface,
    sockets: SocketSet<'static>,
    udp: SocketHandle,
}

impl Smol {
    fn new(mtu: usize) -> Smol {
        let mut device = Queues { mtu, ..Queues::default() };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        iface.update_ip_addrs(|all| all.push(IpCidr::new(to_ip(&address(false, 2)), 24)).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 1 << 18]));
        let mut socket = udp::Socket::new(rx, tx);
        socket.bind(53).unwrap();
        let udp = sockets.add(socket);
        Smol { device, iface, sockets, udp }
    }
    /// It sends one fragment at a call, so this goes on until there are no more.
    fn all(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = vec![];
        for _ in 0..4 {
            loop {
                self.iface.poll(Instant::from_micros(now as i64), &mut self.device, &mut self.sockets);
                if self.device.outgoing.is_empty() {
                    break;
                }
                out.extend(self.device.outgoing.drain(..));
            }
        }
        out
    }
}

/// Lengths around those where a fragment more is needed, and random ones.
fn lengths(random: &mut Random, mtu: usize, most: usize) -> Vec<usize> {
    let part = (mtu - 20) / 8 * 8;
    let mut all = vec![0, 1, mtu - 29, mtu - 28, mtu - 27, most - 1, most];
    for k in 1..4 {
        all.extend((0..4).map(|d| k * part - 10 + d));
    }
    all.extend((0..12).map(|_| random.below(most + 1)));
    all.retain(|&len| len <= most);
    all
}

fn with_smoltcp(calls: Parts) {
    let mut random = Random(7);
    let (mut packets, mut count) = (0, 0);
    for mtu in [576, 1006, 1280, 1492, 1500, 4096, 9000] {
        let mut ours = Host::new(calls, false, 1, mtu, 4, 65535);
        let mut theirs = Smol::new(mtu);
        // Ours joins at most 128 fragments, and smoltcp's buffer has 65536 bytes with the header.
        let most = 65507.min(120 * ((mtu - 20) / 8 * 8));
        for len in lengths(&mut random, mtu, most) {
            ours.now += 1000;
            let text = random.bytes(len);
            assert!(ours.send(&address(false, 2), 53, &text), "{len}");
            let sent = ours.all();
            assert!(sent.iter().all(|packet| packet.len() <= mtu));
            assert_eq!(sent.len(), (len + 8).div_ceil(if len + 28 <= mtu { mtu } else { (mtu - 20) / 8 * 8 }), "{len}");
            packets += sent.len();
            theirs.device.incoming.extend(sent);
            // Nothing is left over from a datagram for the next one.
            theirs.all(ours.now);
            let got = theirs.sockets.get_mut::<udp::Socket>(theirs.udp).recv().map(|(got, _)| got.to_vec());
            assert_eq!(got.as_deref(), Ok(&text[..]), "{len} at {mtu}");
            count += 1;

            // And back
            let to = (to_ip(&address(false, 1)), 53);
            theirs.sockets.get_mut::<udp::Socket>(theirs.udp).send_slice(&text, to).unwrap();
            let sent = theirs.all(ours.now);
            let last = sent.len() - 1;
            packets += sent.len();
            for (i, packet) in sent.iter().enumerate() {
                assert_eq!(ours.receive(packet), if i == last { TAKEN } else { KEPT }, "{len} at {mtu}, {i} of {last}");
            }
            assert_eq!(ours.take().as_deref(), Some(&text[..]));

            // Pings that we send, which smoltcp answers. Each gets a new one: for an answer in fragments smoltcp 0.14.0
            // sums all of its buffer, with what is left there of longer packets, so its checksum is wrong then.
            let mut theirs = Smol::new(mtu);
            assert!(ours.ping(&address(false, 2), count as u16, &text));
            theirs.device.incoming.extend(ours.all());
            let answers = theirs.all(ours.now);
            packets += answers.len();
            let codes: Vec<usize> = answers.iter().map(|packet| ours.receive(packet)).collect();
            assert_eq!(codes.last(), Some(&PONG), "{len} at {mtu}, {codes:?}");
            assert_eq!(ours.pong(answers.last().unwrap()), text);
        }
    }
    println!("smoltcp, IPv4, 7 MTUs: {count} datagrams each way and {count} pings, in {packets} packets, are all right");
}

// ---- Against itself

/// Two of our hosts and a network that loses, copies, delays and damages packets.
fn alone(calls: Parts, v6: bool, rounds: u64) {
    let (mut sent_all, mut came, mut packets) = (0, 0, 0);
    for seed in 0..rounds {
        let mut random = Random(seed * 77 + 5);
        let mtu = if v6 { 1280 + random.below(300) } else { 576 + random.below(1000) };
        let bad = if seed % 4 == 0 { [0; 4] } else { [random.below(6), random.below(10), random.below(30), random.below(4)] };
        let mut hosts = [1, 2].map(|n| Host::new(calls, v6, n, mtu, 4, 65535));
        let mut sent = HashSet::new();
        let mut late: Vec<(u64, usize, Vec<u8>)> = vec![];
        let mut now = 0;
        for step in 0..60 {
            now += random.below(3000) as u64;
            hosts.iter_mut().for_each(|host| host.now = now);
            if step < 40 {
                let from = random.below(2);
                let len = [random.below(200), random.below(9000), random.below(mtu * 40)][random.below(3)];
                let text = [&(step as u32).to_be_bytes()[..], &random.bytes(len.min(65000))].concat();
                assert!(hosts[from].send(&address(v6, 2 - from as u8), 53, &text));
                sent.insert((1 - from, text));
                sent_all += 1;
            } else {
                now += 20_000;
            }
            for side in [0, 1] {
                for packet in hosts[side].all() {
                    assert!(packet.len() <= mtu);
                    packets += 1;
                    for _ in 0..1 + usize::from(random.below(100) < bad[1]) {
                        if random.below(100) < bad[0] {
                            continue;
                        }
                        let mut packet = packet.clone();
                        if random.below(100) < bad[3] {
                            let at = random.below(packet.len());
                            // Bits are only set: a checksum doesn't notice two that change in opposite ways.
                            packet[at] |= 1 << random.below(8);
                        }
                        let delay = if random.below(100) < bad[2] { random.below(20_000) as u64 } else { 0 };
                        late.push((now + delay, 1 - side, packet));
                    }
                }
            }
            late.sort_by_key(|it| it.0);
            while late.first().is_some_and(|it| it.0 <= now) {
                let (_, to, packet) = late.remove(0);
                hosts[to].receive(&packet);
            }
            for side in [0, 1] {
                while let Some(text) = hosts[side].take() {
                    // Never anything that nobody sent, however bad the network is. Without copies each comes once.
                    let is_there = if bad[1] == 0 { sent.remove(&(side, text.clone())) } else { sent.contains(&(side, text.clone())) };
                    assert!(is_there, "{} bytes that nobody sent", text.len());
                    came += 1;
                }
            }
        }
        assert!(bad != [0; 4] || sent.is_empty(), "{} are lost", sent.len());
        // What never became whole is gone a minute later, and so is every deadline.
        for host in &mut hosts {
            host.now = now + 61 * SECOND;
            for _ in 0..10 {
                host.all();
            }
            assert_eq!(host.deadline(), u64::MAX);
        }
    }
    println!("ours, {}: {rounds} runs over a bad network, {came} of {sent_all} datagrams came, in {packets} packets", if v6 { "IPv6" } else { "IPv4" });
}

/// Every size with every MTU that is small enough to try all.
fn every_size(calls: Parts) {
    let mut count = 0;
    for v6 in [false, true] {
        for mtu in if v6 { vec![1280, 1281, 1283, 1287, 1500] } else { (68..84).chain([576, 1500]).collect() } {
            let [mut a, mut b] = [1, 2].map(|n| Host::new(calls, v6, n, mtu, 1, 65535));
            for len in (0..if v6 { 6000 } else { 1500 }).step_by(if v6 { 7 } else { 1 }) {
                let text: Vec<u8> = (0..len).map(|i| (i * 31 + len) as u8).collect();
                assert!(a.send(&address(v6, 2), 53, &text));
                let mut sent = a.all();
                assert!(sent.iter().all(|packet| packet.len() <= mtu));
                if len % 2 == 0 {
                    sent.reverse();
                }
                sent.iter().for_each(|packet| assert!(b.receive(packet) != ENDED));
                assert_eq!(b.take(), Some(text), "{len} at {mtu}");
                count += 1;
            }
        }
    }
    println!("ours, 23 MTUs: {count} datagrams of all small sizes come in order and in reverse");
}

// ---- A model for one datagram's fragments

/// Bytes that came, by their place.
#[derive(Default)]
struct Model {
    bytes: HashMap<usize, u8>,
    ranges: Vec<(usize, usize)>,
    total: Option<usize>,
    is_dead: bool,
}

impl Model {
    /// What comes of a fragment that is right by itself, and the payload once all of it is there.
    fn take(&mut self, size: usize, at: usize, more: bool, text: &[u8]) -> (usize, Option<Vec<u8>>) {
        let end = at + text.len();
        let top = self.ranges.iter().map(|r| r.1).max().unwrap_or(0);
        let is_end_right = end <= size
            && match (more, self.total) {
                (true, Some(total)) => end < total,
                (true, None) => true,
                (false, Some(total)) => end == total,
                (false, None) => end > top,
            };
        if self.is_dead || !is_end_right {
            self.is_dead = true;
            return (ENDED, None);
        }
        if (at..end).any(|i| self.bytes.contains_key(&i)) {
            if self.ranges.contains(&(at, end)) && text.iter().enumerate().all(|(i, b)| self.bytes[&(at + i)] == *b) {
                return (AGAIN, None);
            }
            self.is_dead = true;
            return (ENDED, None);
        }
        if self.ranges.len() == 128 {
            self.is_dead = true;
            return (ENDED, None);
        }
        self.ranges.push((at, end));
        self.bytes.extend(text.iter().enumerate().map(|(i, b)| (at + i, *b)));
        self.total = if more { self.total } else { Some(end) };
        match self.total {
            Some(total) if self.bytes.len() == total => (TAKEN, Some((0..total).map(|i| self.bytes[&i]).collect())),
            _ => (KEPT, None),
        }
    }
}

fn is_right(at: usize, more: bool, text: &[u8], most: usize) -> bool {
    !text.is_empty() && !(more && text.len() % 8 != 0) && at + text.len() <= most && (at != 0 || text.len() >= 8)
}

/// Random fragments of a few datagrams: cut anywhere, twice, overlapping, with other bytes, with other ends.
fn random_fragments(calls: Parts) {
    let mut random = Random(11);
    let mut seen = [0; 10];
    for round in 0..20_000 {
        let v6 = round % 2 == 1;
        let (us, peer) = (address(v6, 1), address(v6, 2));
        let size = [600, 3000, 65535][random.below(3)];
        let mut host = Host::new(calls, v6, 1, 1500, 4, size);
        let len = [random.below(120), random.below(900), random.below(4000)][random.below(3)];
        let text = random.bytes(len);
        let payload = udp_payload(&peer, &us, &text);
        let mut pieces = vec![];
        let mut at = 0;
        while at < payload.len() {
            let end = payload.len().min(at + 8 * (1 + random.below(20)));
            pieces.push((at, end < payload.len(), payload[at..end].to_vec()));
            at = end;
        }
        for _ in 0..random.below(4) {
            let mut one = pieces[random.below(pieces.len())].clone();
            match random.below(7) {
                0 => {}
                1 => one.0 += 8 * random.below(4),
                2 => one.0 = one.0.saturating_sub(8 * random.below(4)),
                3 => one.1 = !one.1,
                4 => one.2.truncate(random.below(one.2.len() + 1)),
                5 => one.2.extend(random.bytes(8)),
                _ => one.2.iter_mut().take(1).for_each(|b| *b ^= 1),
            }
            pieces.push(one);
        }
        for i in (1..pieces.len()).rev() {
            pieces.swap(i, random.below(i + 1));
        }
        if random.below(8) == 0 {
            pieces.pop();
        }
        let mut model = Model::default();
        // What UDP takes of a payload: its checksum has to be right, and bytes after its own length are ignored. A
        // checksum doesn't notice if a fragment is at another's place.
        let read_udp = |bytes: &[u8]| {
            let len = usize::from(u16::from_be_bytes([*bytes.get(4)?, *bytes.get(5)?]));
            let bytes = bytes.get(..len).filter(|_| len >= 8)?;
            let sum = sum(&[&peer, &us, &(len as u32).to_be_bytes(), &[0, 0, 0, 17], bytes]);
            (sum == 65535 && bytes[2..4] == [0, 53]).then(|| bytes[8..].to_vec())
        };
        for (at, more, bytes) in pieces {
            let code = host.receive(&fragment(&peer, &us, 17, 5, at, more, &bytes));
            seen[code] += 1;
            if at == 0 && !more {
                // It is a whole packet: for IPv4 no fragment at all, and for IPv6 one that has nothing to do with others.
                assert_eq!(host.take(), read_udp(&bytes));
                continue;
            }
            if !is_right(at, more, &bytes, if v6 { 65535 } else { 65515 }) {
                assert_eq!(code, REFUSED);
                continue;
            }
            match model.take(size, at, more, &bytes) {
                (_, Some(whole)) => {
                    // UDP still checks what the fragments make.
                    assert!(code <= BROKEN);
                    assert_eq!(host.take(), read_udp(&whole));
                    model = Model::default();
                }
                (expected, None) => {
                    assert_eq!(code, expected);
                    assert_eq!(host.take(), None);
                }
            }
        }
    }
    println!("random fragments: 20000 datagrams as in the model: {seen:?} by what came of a fragment");
}

// ---- Attacks

fn attacks(calls: Parts) {
    for v6 in [false, true] {
        let (us, peer) = (address(v6, 1), address(v6, 2));
        let new = || Host::new(calls, v6, 1, 1500, 4, 65535);
        let give = |host: &mut Host, ident: u32, at: usize, more: bool, text: &[u8]| host.receive(&fragment(&peer, &us, 17, ident, at, more, text));
        let payload = udp_payload(&peer, &us, &[7; 92]);
        // Tiny fragments (RFC 1858, 3): the ports have to be in the first one.
        let mut host = new();
        assert_eq!(give(&mut host, 1, 0, true, &[]), REFUSED);
        assert_eq!(host.receive(&fragment(&peer, &us, 6, 1, 0, true, &[0; 16])), REFUSED);
        assert_eq!(host.receive(&fragment(&peer, &us, 6, 1, 0, true, &[0; 24])), KEPT);
        for text in [&payload[..12], &payload[..1]] {
            assert_eq!(give(&mut host, 2, 0, true, text), REFUSED);
        }
        // The second fragment that rewrites the first (RFC 1858, 4 and RFC 3128), and teardrop
        for (at, end) in [(8, 40), (0, 40), (24, 32), (8, 16)] {
            let mut host = new();
            assert_eq!(give(&mut host, 3, 0, true, &payload[..32]), KEPT);
            let mut bytes = payload[at..end].to_vec();
            bytes[0] ^= 1;
            assert_eq!(give(&mut host, 3, at, true, &bytes), ENDED);
            // None of the datagram comes later either (RFC 5722, 4), and no error is sent when its time is over.
            assert_eq!(give(&mut host, 3, 32, false, &payload[32..]), ENDED);
            host.now = 61 * SECOND;
            assert_eq!((host.take(), host.all().len(), host.deadline()), (None, 0, u64::MAX));
        }
        // Ping of death: a last fragment that ends behind what a packet can have
        let mut host = new();
        assert_eq!(give(&mut host, 4, 65528, false, &[0; 1000]), REFUSED);
        assert_eq!(give(&mut host, 4, 65528, true, &[0; 8]), REFUSED);
        assert_eq!(give(&mut host, 4, 65528, false, &[0; 7]), if v6 { KEPT } else { REFUSED });
        // More than one end
        let mut host = new();
        assert_eq!(give(&mut host, 5, 32, false, &payload[32..]), KEPT);
        assert_eq!(give(&mut host, 5, 32, false, &payload[32..]), AGAIN);
        assert_eq!(give(&mut host, 5, 96, false, &[1; 8]), ENDED);
        // Datagrams that differ in anything that names them don't mix.
        let mut host = new();
        assert_eq!(give(&mut host, 6, 0, true, &payload[..32]), KEPT);
        assert_eq!(give(&mut host, 7, 32, false, &payload[32..]), KEPT);
        assert_eq!(host.receive(&fragment(&address(v6, 3), &us, 17, 6, 32, false, &payload[32..])), KEPT);
        if !v6 {
            assert_eq!(host.receive(&fragment(&peer, &us, 1, 6, 32, false, &payload[32..])), KEPT);
        }
        assert_eq!(host.take(), None);
        assert_eq!(give(&mut host, 6, 32, false, &payload[32..]), TAKEN);
        assert_eq!(host.take(), Some(vec![7; 92]));
        // What isn't for us, or comes from nobody who could be answered, takes no slot.
        let mut host = new();
        assert!(host.receive(&fragment(&peer, &address(v6, 9), 17, 1, 0, true, &payload[..32])) <= BROKEN);
        let nobody = if v6 { vec![0; 16] } else { vec![0; 4] };
        assert!([BROKEN, 5].contains(&host.receive(&fragment(&nobody, &us, 17, 1, 0, true, &payload[..32]))));
        assert!([BROKEN, 5].contains(&host.receive(&fragment(&us, &us, 17, 1, 0, true, &payload[..32]))));
        assert_eq!(host.deadline(), u64::MAX);

        // One source with many numbers only takes its own slots once all are used.
        let mut host = new();
        let other = address(v6, 3);
        let theirs = udp_payload(&other, &us, &[9; 92]);
        assert_eq!(host.receive(&fragment(&other, &us, 17, 1, 0, true, &theirs[..32])), KEPT);
        for ident in 0..1000 {
            host.now += 1;
            assert_eq!(give(&mut host, ident, 0, true, &payload[..32]), KEPT);
        }
        assert_eq!(host.receive(&fragment(&other, &us, 17, 1, 32, false, &theirs[32..])), TAKEN);
        assert_eq!(host.take(), Some(vec![9; 92]));
        // In a flood within one microsecond the slots are taken in turn: with 4 of them, of the last four datagrams each
        // can still become whole, and of those before none can.
        let mut host = new();
        for n in 0..100u32 {
            let from = address(v6, 10 + n as u8);
            let bytes = udp_payload(&from, &us, &[9; 92]);
            assert_eq!(host.receive(&fragment(&from, &us, 17, n, 0, true, &bytes[..32])), KEPT);
        }
        for n in (96..100u32).chain([95]) {
            let from = address(v6, 10 + n as u8);
            let bytes = udp_payload(&from, &us, &[9; 92]);
            let code = host.receive(&fragment(&from, &us, 17, n, 32, false, &bytes[32..]));
            assert_eq!((code, host.take()), if n == 95 { (KEPT, None) } else { (TAKEN, Some(vec![9; 92])) }, "{n}");
        }
        // Many sources can take all, but a datagram that comes at once then still gets through, and a minute later all is
        // free again.
        for n in 0..1000u32 {
            host.now += 1;
            let mut from = address(v6, 4);
            let at = from.len() - 3;
            from[at..at + 2].copy_from_slice(&[(n >> 8) as u8, n as u8]);
            if !v6 {
                from[0] = 11;
            }
            assert_eq!(host.receive(&fragment(&from, &us, 17, n, 8, true, &[0; 1400])), KEPT);
        }
        assert_eq!(give(&mut host, 1, 0, true, &payload[..32]), KEPT);
        assert_eq!(give(&mut host, 1, 32, false, &payload[32..]), TAKEN);
        assert_eq!(host.take(), Some(vec![7; 92]));
        host.now += 61 * SECOND;
        for _ in 0..4 {
            assert_eq!(host.all().len(), 0);
        }
        assert_eq!(host.deadline(), u64::MAX);
    }
    // RFC 6946: an atomic fragment is a packet of its own, whatever else has its number.
    let (us, peer) = (address(true, 1), address(true, 2));
    let mut host = Host::new(calls, true, 1, 1500, 1, 65535);
    let payload = udp_payload(&peer, &us, &[7; 92]);
    assert_eq!(host.receive(&fragment(&peer, &us, 17, 1, 0, true, &payload[..32])), KEPT);
    assert_eq!(host.receive(&fragment(&peer, &us, 17, 1, 0, false, &payload)), TAKEN);
    assert_eq!(host.receive(&fragment(&peer, &us, 17, 1, 32, false, &payload[32..])), TAKEN);
    assert_eq!((host.take(), host.take()), (Some(vec![7; 92]), Some(vec![7; 92])));
    println!("tiny fragments, teardrop, ping of death, two ends and floods: none does any harm");
}

/// "Time exceeded", and to whom.
fn too_late(calls: Parts) {
    for v6 in [false, true] {
        let (us, peer) = (address(v6, 1), address(v6, 2));
        let payload = udp_payload(&peer, &us, &[7; 2000]);
        let (kind, protocol, head, most) = if v6 { (3, 58, 40, 1232) } else { (11, 1, 20, 548) };
        for len in [64, 1400] {
            let mut host = Host::new(calls, v6, 1, 1500, 4, 65535);
            host.now = 5 * SECOND;
            let first = fragment(&peer, &us, 17, 8, 0, true, &payload[..len]);
            assert_eq!(host.receive(&first), KEPT);
            assert_eq!(host.receive(&fragment(&peer, &us, 17, 9, 64, true, &payload[64..128])), KEPT);
            assert_eq!(host.deadline(), 65 * SECOND);
            host.now = 65 * SECOND - 1;
            assert_eq!(host.all().len(), 0);
            // Of two datagrams that are late, only the one whose first fragment came gets an error.
            host.now = 65 * SECOND;
            let sent = [host.all(), host.all(), host.all()].concat();
            assert_eq!(sent.len(), 1);
            let error = &sent[0];
            assert_eq!(error[head - 2 * us.len()..head], [&us[..], &peer].concat());
            assert_eq!((error[if v6 { 6 } else { 9 }], error[head], error[head + 1]), (protocol, kind, 1));
            // IPv4's checksum and number are written anew, but are what they were.
            assert_eq!(error[head + 8..], first[..first.len().min(most)], "{len}");
            assert_eq!(host.deadline(), u64::MAX);
            assert_eq!(give_late(&mut host, &peer, &us, &payload), KEPT);
        }
        // None is about an ICMP error, but one is about a ping.
        for (message, count) in [(if v6 { 1 } else { 3 }, 0), (if v6 { 128 } else { 8 }, 1)] {
            let mut host = Host::new(calls, v6, 1, 1500, 4, 65535);
            let bytes = [&[message, 0, 0, 0, 0, 0, 0, 0][..], &[5; 56]].concat();
            assert_eq!(host.receive(&fragment(&peer, &us, protocol, 1, 0, true, &bytes)), KEPT);
            host.now = 60 * SECOND;
            assert_eq!(host.all().len(), count);
        }
        // And no more than 100 a second.
        let mut host = Host::new(calls, v6, 1, 1500, 200, 1000);
        for ident in 0..200 {
            assert_eq!(host.receive(&fragment(&peer, &us, 17, ident, 0, true, &payload[..64])), KEPT);
        }
        host.now = 60 * SECOND;
        let count: usize = (0..300).map(|_| host.all().len()).sum();
        assert_eq!((count, host.deadline()), (100, u64::MAX));
    }
    println!("datagrams that never became whole: gone after 60 s, with the error that is due");
}

/// The rest of a datagram whose time is over begins a new one.
fn give_late(host: &mut Host, peer: &[u8], us: &[u8], payload: &[u8]) -> usize {
    host.receive(&fragment(peer, us, 17, 8, 1400, false, &payload[1400..]))
}

// ---- What we send

fn sending(calls: Parts) {
    for v6 in [false, true] {
        let peer = address(v6, 2);
        let mut host = Host::new(calls, v6, 1, 1500, 4, 65535);
        // Numbers: all fragments of a datagram have the same, and it doesn't come again soon, nor can it be guessed from
        // the one before by adding.
        let (mut numbers, mut steps) = (vec![], HashSet::new());
        for _ in 0..if v6 { 100_000 } else { 65_536 } {
            assert!(host.send(&peer, 53, &[0; 1500]));
            let sent = host.all();
            let read: Vec<_> = sent.iter().map(|packet| read(calls, packet).unwrap()).collect();
            assert!(read.len() == 2 && read[0].0 == read[1].0);
            assert!(v6 || sent.iter().all(|packet| packet[6] & 0x40 == 0));
            numbers.push(read[0].0);
        }
        assert_eq!(numbers.iter().collect::<HashSet<_>>().len(), numbers.len());
        steps.extend(numbers.windows(2).map(|two| two[1].wrapping_sub(two[0]) & 0xffff));
        assert!(steps.len() > 30_000, "{}", steps.len());

        // A long datagram and short ones take turns.
        assert!(host.send(&peer, 53, &[1; 30_000]));
        (0..10).for_each(|_| assert!(host.send(&peer, 53, &[2; 10])));
        let kinds: Vec<bool> = host.all().iter().map(|packet| read(calls, packet).is_some()).collect();
        assert_eq!(kinds.iter().filter(|&&it| !it).count(), 10);
        assert!(kinds[..20].windows(2).all(|two| two[0] != two[1]), "{kinds:?}");

        // What no packet can have isn't sent, nor what has no room.
        assert!(!host.send(&peer, 53, &vec![0; if v6 { 65528 } else { 65508 }]));
        assert!(host.send(&peer, 53, &vec![0; if v6 { 65527 } else { 65507 }]));
        let count = (0..100).filter(|_| host.send(&peer, 53, &[0; 60_000])).count();
        assert!((10..64).contains(&count), "{count}");
        host.all();
        assert!(host.send(&peer, 53, &[0; 60_000]));
        host.all();

        // A long ping is answered with a long answer.
        let mut other = Host::new(calls, v6, 2, if v6 { 1280 } else { 576 }, 4, 65535);
        let data: Vec<u8> = (0..60_000).map(|i| (i % 251) as u8).collect();
        assert!(host.ping(&peer, 1, &data));
        let codes: Vec<usize> = host.all().iter().map(|packet| other.receive(packet)).collect();
        assert!(codes[..codes.len() - 1].iter().all(|&code| code == KEPT) && codes.last() == Some(&ECHO));
        let answers = other.all();
        let codes: Vec<usize> = answers.iter().map(|packet| host.receive(packet)).collect();
        assert_eq!(codes.last(), Some(&PONG));
        assert_eq!(host.pong(answers.last().unwrap()), data);
        // `parts.whole` still has room for the next one.
        assert!(host.ping(&peer, 2, &data));
    }
    println!("what we send: numbers that don't repeat, turns with short datagrams, and limits");
}

// ---- smoltcp's scenarios

fn scenarios(calls: Parts) {
    let (us, peer) = (address(false, 1), address(false, 2));
    let payload = udp_payload(&peer, &us, b"Hello World! Hello World!");
    let pieces = split(&payload, 16);
    let give = |host: &mut Host, ident: u32, (at, more, text): &(usize, bool, Vec<u8>)| host.receive(&fragment(&peer, &us, 17, ident, *at, *more, text));
    // packet_assembler_assemble and packet_assembler_out_of_order_assemble
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let mut host = Host::new(calls, false, 1, 1500, 4, 65535);
        let codes = order.map(|i| give(&mut host, 1, &pieces[i]));
        assert_eq!(codes, [KEPT, KEPT, TAKEN]);
        assert_eq!(host.take().as_deref(), Some(&b"Hello World! Hello World!"[..]));
    }
    // packet_assembler_overlap: smoltcp lets the later bytes win, and we drop the datagram.
    let mut host = Host::new(calls, false, 1, 1500, 4, 65535);
    assert_eq!(give(&mut host, 1, &pieces[0]), KEPT);
    assert_eq!(give(&mut host, 1, &(8, true, vec![1; 16])), ENDED);
    // packet_assembler_set_full: smoltcp refuses the datagram for which there is no buffer. With us it takes the oldest.
    let mut host = Host::new(calls, false, 1, 1500, 4, 65535);
    for ident in 0..5 {
        host.now += 1;
        assert_eq!(give(&mut host, ident, &pieces[0]), KEPT);
    }
    assert_eq!(give(&mut host, 4, &pieces[1]), KEPT);
    assert_eq!(give(&mut host, 4, &pieces[2]), TAKEN);
    // packet_assembler_set_assembling_many: a buffer is free once its datagram is whole.
    let mut host = Host::new(calls, false, 1, 1500, 1, 65535);
    for _ in 0..3 {
        for ident in 0..3 {
            assert_eq!([0, 1, 2].map(|i| give(&mut host, ident, &pieces[i])), [KEPT, KEPT, TAKEN]);
        }
    }
    // test_packet_len and test_ipv4_fragment_size: no packet is longer than the MTU, and all but the last have a
    // multiple of 8 bytes, whatever the MTU.
    for mtu in 1492..1508 {
        let mut host = Host::new(calls, false, 1, mtu, 4, 65535);
        for len in [100, mtu, mtu + 1, 65535] {
            assert!(host.send(&peer, 53, &vec![1; len - 28]));
            let sent = host.all();
            assert!(sent.iter().all(|packet| packet.len() <= mtu) && sent[..sent.len() - 1].iter().all(|packet| packet.len() % 8 == 4));
        }
    }
    // test_raw_socket_rx_fragmentation, with a UDP socket: the fragments of two datagrams come in turn.
    let mut host = Host::new(calls, false, 1, 1500, 4, 65535);
    let codes: Vec<usize> = pieces.iter().flat_map(|piece| [1, 2].map(|ident| give(&mut host, ident, piece))).collect();
    assert_eq!(codes, [KEPT, KEPT, KEPT, KEPT, TAKEN, TAKEN]);
    println!("smoltcp's scenarios for fragments pass");
}

pub fn run() {
    let calls = Parts::load();
    formats(calls);
    scenarios(calls);
    with_smoltcp(calls);
    every_size(calls);
    random_fragments(calls);
    attacks(calls);
    too_late(calls);
    sending(calls);
    alone(calls, false, 300);
    alone(calls, true, 300);
}

// ---- Speed

/// Packets on their way, whose buffers are used again.
#[derive(Default)]
struct Ring {
    packets: VecDeque<Vec<u8>>,
    free: Vec<Vec<u8>>,
}

struct Ends<'a>(&'a mut Ring, &'a mut Ring);
struct Taken<'a>(Vec<u8>, &'a mut Vec<Vec<u8>>);
struct Given<'a>(&'a mut Ring);

impl smoltcp::phy::RxToken for Taken<'_> {
    #[inline(always)]
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        let result = read(&self.0);
        self.1.push(self.0);
        result
    }
}

impl smoltcp::phy::TxToken for Given<'_> {
    #[inline(always)]
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = self.0.free.pop().unwrap_or_default();
        packet.resize(len, 0);
        let result = write(&mut packet);
        self.0.packets.push_back(packet);
        result
    }
}

impl Device for Ends<'_> {
    type RxToken<'a>
        = Taken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Given<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Taken<'_>, Given<'_>)> {
        let packet = self.0.packets.pop_front()?;
        Some((Taken(packet, &mut self.0.free), Given(self.1)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Given<'_>> {
        Some(Given(self.1))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

/// Gbit/s of datagrams with `len` bytes from one application to the other, in the best of 8 runs.
fn best(len: usize, mut one: impl FnMut()) -> f64 {
    let count = 200_000_000 / len;
    let mut run = || {
        let start = std::time::Instant::now();
        (0..count).for_each(|_| one());
        (count * len * 8) as f64 / start.elapsed().as_nanos() as f64
    };
    (0..8).map(|_| run()).fold(0.0, f64::max)
}

fn smoltcp_rate(len: usize) -> f64 {
    let mut hosts = [1, 2].map(|n| {
        let mut host = Smol::new(1500);
        host.iface.update_ip_addrs(|all| all[0] = IpCidr::new(to_ip(&address(false, n)), 24));
        host
    });
    let mut rings = [Ring::default(), Ring::default()];
    let (text, mut out) = (vec![7; len], vec![0; 65536]);
    let to = (to_ip(&address(false, 2)), 53);
    let mut now = 0;
    best(len, || {
        now += 1;
        hosts[0].sockets.get_mut::<udp::Socket>(hosts[0].udp).send_slice(&text, to).unwrap();
        // It sends one fragment at a call.
        while !hosts[1].sockets.get_mut::<udp::Socket>(hosts[1].udp).can_recv() {
            let [a, b] = &mut rings;
            let Smol { iface, sockets, .. } = &mut hosts[0];
            iface.poll(Instant::from_micros(now), &mut Ends(b, a), sockets);
            let Smol { iface, sockets, .. } = &mut hosts[1];
            iface.poll(Instant::from_micros(now), &mut Ends(a, b), sockets);
        }
        assert_eq!(hosts[1].sockets.get_mut::<udp::Socket>(hosts[1].udp).recv_slice(&mut out).unwrap().0, len);
    })
}

fn our_rate(calls: Parts, v6: bool, len: usize) -> f64 {
    let [mut a, b] = [1, 2].map(|n| Host::with_room(calls, v6, n, 1500, 4, 65535, 1 << 18));
    let (text, to) = (vec![7; len], address(v6, 2));
    let (mut packet, mut out) = (vec![0; 1500], vec![0; 65536]);
    best(len, || {
        a.now += 1;
        assert!(a.send(&to, 53, &text));
        unsafe {
            (calls.pass)(a.it, b.it, a.now, packet.as_mut_ptr(), packet.len());
            assert_eq!((calls.take)(b.it, 0, out.as_mut_ptr()), len);
        }
    })
}

/// Datagrams that go in fragments, at an MTU of 1500, in memory.
pub fn bench() {
    let calls = Parts::load();
    println!("{:34} {:>14} {:>14}   Gbit/s, the median of 9 rounds", "", "smoltcp 0.14.0", "ours");
    for v6 in [false, true] {
        for len in [1472 - 20 * usize::from(v6), 2000, 8000, 65507] {
            if !std::env::args().nth(2).is_none_or(|it| it == format!("{}-{len}", if v6 { 6 } else { 4 })) {
                continue;
            }
            let median = |mut all: Vec<f64>| {
                all.sort_by(f64::total_cmp);
                all[all.len() / 2]
            };
            let (mut theirs, mut own) = (vec![], vec![]);
            for _ in 0..9 {
                theirs.extend((!v6).then(|| smoltcp_rate(len)));
                own.push(our_rate(calls, v6, len));
            }
            let theirs = if v6 { "-".into() } else { format!("{:.1}", median(theirs)) };
            println!("{} UDP one way, {len:5} bytes {theirs:>16} {:>14.1}", if v6 { "IPv6" } else { "IPv4" }, median(own));
        }
    }
}
