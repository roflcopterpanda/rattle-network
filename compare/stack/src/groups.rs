// SPDX-License-Identifier: MIT

//! Tests of our groups, over IPv4 and IPv6: against a model of a router that knows only what we report, and against
//! smoltcp's formats and its hosts. `RATTLE_SO` names our library. The model reads reports as RFC 9776, 6.4 and RFC
//! 9777, 7.4 say, for a link with one host. It is written from these and not from our code.

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::udp;
use smoltcp::time::Instant;
use smoltcp::wire::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CString, c_char, c_int, c_void};
use std::mem::transmute;

#[path = "groups/attacks.rs"]
pub mod attacks;

type Raw = *mut c_void;
type Source = Option<IpAddress>;

unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> Raw;
    fn dlsym(library: Raw, name: *const c_char) -> Raw;
}

#[derive(Clone, Copy)]
struct Calls {
    open: unsafe extern "C" fn(usize, usize, usize, u64) -> Raw,
    close: unsafe extern "C" fn(Raw),
    disable_old_modes: unsafe extern "C" fn(Raw),
    bind: unsafe extern "C" fn(Raw, usize, u16) -> bool,
    join: unsafe extern "C" fn(Raw, u64, usize, *const u8, usize, *const u8, usize) -> u32,
    leave: unsafe extern "C" fn(Raw, u64, usize, *const u8, usize, *const u8, usize) -> bool,
    unbind: unsafe extern "C" fn(Raw, u64, usize),
    receive: unsafe extern "C" fn(Raw, u64, u64, *const u8, usize),
    transmit: unsafe extern "C" fn(Raw, u64, u64, *mut u8, usize) -> usize,
    deadline: unsafe extern "C" fn(Raw) -> u64,
    send: unsafe extern "C" fn(Raw, u64, usize, *const u8, *const u8, usize, u16, *const u8, usize) -> bool,
    take: unsafe extern "C" fn(Raw, usize, *mut [u8; 16], *mut u8, usize) -> usize,
}

impl Calls {
    fn load() -> Calls {
        let path = CString::new(std::env::var("RATTLE_SO").expect("RATTLE_SO names our library")).unwrap();
        let library = unsafe { dlopen(path.as_ptr(), 2) };
        assert!(!library.is_null(), "RATTLE_SO can't be loaded");
        let find = |name: &str| {
            let function = unsafe { dlsym(library, CString::new(format!("rattle_groups_{name}")).unwrap().as_ptr()) };
            assert!(!function.is_null(), "no {name}");
            function
        };
        unsafe {
            Calls {
                open: transmute(find("open")),
                close: transmute(find("close")),
                disable_old_modes: transmute(find("disable_old_modes")),
                bind: transmute(find("bind")),
                join: transmute(find("join")),
                leave: transmute(find("leave")),
                unbind: transmute(find("drop")),
                receive: transmute(find("receive")),
                transmit: transmute(find("transmit")),
                deadline: transmute(find("deadline")),
                send: transmute(find("send")),
                take: transmute(find("take")),
            }
        }
    }
}

/// xorshift64*
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545f4914f6cdd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 33) as usize % n
    }
    fn is(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

struct Ours {
    calls: Calls,
    it: Raw,
    random: Random,
}

impl Drop for Ours {
    fn drop(&mut self) {
        unsafe { (self.calls.close)(self.it) }
    }
}

fn bytes(it: &IpAddress) -> Vec<u8> {
    match it {
        IpAddress::Ipv4(it) => it.octets().to_vec(),
        IpAddress::Ipv6(it) => it.octets().to_vec(),
    }
}

fn from_bytes(it: &[u8]) -> IpAddress {
    match <[u8; 4]>::try_from(it) {
        Ok(four) => IpAddress::Ipv4(four.into()),
        Err(_) => IpAddress::Ipv6(<[u8; 16]>::try_from(it).unwrap().into()),
    }
}

impl Ours {
    fn new(calls: Calls, groups: usize, members: usize, sockets: usize, seed: u64) -> Ours {
        Ours { calls, it: unsafe { (calls.open)(groups, members, sockets, seed) }, random: Random(seed | 1) }
    }
    fn bind(&mut self, i: usize, port: u16) {
        assert!(unsafe { (self.calls.bind)(self.it, i, port) });
    }
    fn join(&mut self, now: u64, i: usize, group: IpAddress, source: Source) -> u32 {
        let (group, source) = (bytes(&group), source.map_or(vec![], |it| bytes(&it)));
        unsafe { (self.calls.join)(self.it, now, i, group.as_ptr(), group.len(), source.as_ptr(), source.len()) }
    }
    fn leave(&mut self, now: u64, i: usize, group: IpAddress, source: Source) -> bool {
        let (group, source) = (bytes(&group), source.map_or(vec![], |it| bytes(&it)));
        unsafe { (self.calls.leave)(self.it, now, i, group.as_ptr(), group.len(), source.as_ptr(), source.len()) }
    }
    fn close(&mut self, now: u64, i: usize) {
        unsafe { (self.calls.unbind)(self.it, now, i) }
    }
    fn receive(&mut self, now: u64, frame: &[u8]) {
        // Exactly as long as the frame, so that a read past its end would be past the allocation's.
        let frame = frame.to_vec().into_boxed_slice();
        unsafe { (self.calls.receive)(self.it, now, self.random.next(), frame.as_ptr(), frame.len()) }
    }
    fn deadline(&self) -> u64 {
        unsafe { (self.calls.deadline)(self.it) }
    }
    /// Some may be `None`s before it says that nothing is due.
    fn all(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut all = vec![];
        for _ in 0..10_000 {
            let mut out = vec![0xee; 1514];
            let len = unsafe { (self.calls.transmit)(self.it, now, self.random.next(), out.as_mut_ptr(), out.len()) };
            if len != usize::MAX {
                out.truncate(len);
                all.push(out);
            } else if self.deadline() > now {
                return all;
            }
        }
        panic!("it says that there is more, but there isn't")
    }
    fn send(&mut self, now: u64, i: usize, from: IpAddress, to: IpAddress, port: u16, text: &[u8]) -> bool {
        let (from, to) = (bytes(&from), bytes(&to));
        unsafe { (self.calls.send)(self.it, now, i, from.as_ptr(), to.as_ptr(), to.len(), port, text.as_ptr(), text.len()) }
    }
    fn take(&mut self, i: usize, six: bool) -> Option<(IpAddress, Vec<u8>)> {
        let (mut from, mut out) = ([0; 16], vec![0; 65536]);
        let len = unsafe { (self.calls.take)(self.it, i, &mut from, out.as_mut_ptr(), out.len()) };
        out.truncate(if len == usize::MAX { return None } else { len });
        Some((from_bytes(&from[..if six { 16 } else { 4 }]), out))
    }
}

// ---- Frames

fn mac(to: &IpAddress) -> [u8; 6] {
    match to {
        IpAddress::Ipv4(it) if it.is_multicast() => [1, 0, 0x5e, it.octets()[1] & 127, it.octets()[2], it.octets()[3]],
        IpAddress::Ipv6(it) if it.is_multicast() => [0x33, 0x33, it.octets()[12], it.octets()[13], it.octets()[14], it.octets()[15]],
        _ => [2, 0, 0, 0, 0, 1],
    }
}

fn sum(parts: &[&[u8]]) -> u16 {
    let mut total = 0u64;
    for part in parts {
        for two in part.chunks(2) {
            total += u64::from(two[0]) << 8 | u64::from(*two.get(1).unwrap_or(&0));
        }
    }
    while total > 65535 {
        total = (total & 65535) + (total >> 16);
    }
    total as u16
}

/// An IP packet in a frame, with a Router Alert if it is wanted.
fn frame(from: &IpAddress, to: &IpAddress, protocol: u8, hops: u8, alert: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = [&mac(to)[..], &[2, 0, 0, 0, 0, 9]].concat();
    if let IpAddress::Ipv4(_) = to {
        let options: &[u8] = if alert { &[0x94, 4, 0, 0] } else { &[] };
        let len = (20 + options.len() + payload.len()) as u16;
        let mut head = vec![0x45 + options.len() as u8 / 4, 0xc0, 0, 0, 0, 0, 0, 0, hops, protocol, 0, 0];
        head[2..4].copy_from_slice(&len.to_be_bytes());
        head.extend([bytes(from), bytes(to), options.to_vec()].concat());
        let check = !sum(&[&head]);
        head[10..12].copy_from_slice(&check.to_be_bytes());
        out.extend([&[8, 0], &head[..], payload].concat());
    } else {
        let options: &[u8] = if alert { &[protocol, 0, 5, 2, 0, 0, 1, 0] } else { &[] };
        let len = ((options.len() + payload.len()) as u16).to_be_bytes();
        let next = if alert { 0 } else { protocol };
        out.extend([&[0x86, 0xdd, 0x60, 0, 0, 0, len[0], len[1], next, hops], &bytes(from)[..], &bytes(to), options, payload].concat());
    }
    out
}

fn pseudo(from: &IpAddress, to: &IpAddress, protocol: u8, len: usize) -> Vec<u8> {
    let len = (len as u16).to_be_bytes();
    [&bytes(from)[..], &bytes(to), &[0, protocol, len[0], len[1]]].concat()
}

fn datagram(from: &IpAddress, to: &IpAddress, port: u16, text: &[u8]) -> Vec<u8> {
    let len = (8 + text.len()) as u16;
    let mut udp = [&4000u16.to_be_bytes()[..], &port.to_be_bytes(), &len.to_be_bytes(), &[0, 0], text].concat();
    let check = match !sum(&[&pseudo(from, to, 17, udp.len()), &udp]) { 0 => 65535, it => it };
    udp[6..8].copy_from_slice(&check.to_be_bytes());
    frame(from, to, 17, 1, false, &udp)
}

/// A question, by the RFCs' layouts. `old` is one of IGMPv2 or MLDv1. The code is the longest time in tenths of a second
/// for IGMP, and in milliseconds for MLD, and not in its floating-point form.
fn query(six: bool, old: bool, code: u16, group: Option<IpAddress>, sources: &[IpAddress]) -> Vec<u8> {
    let (from, none, all) = if six { (v6(0xfe80, 9), v6(0, 0), v6(0xff02, 1)) } else { (v4(10, 0, 9), v4(0, 0, 0), v4(224, 0, 1)) };
    let to = group.unwrap_or(all);
    let code = code.to_be_bytes();
    let mut body = if six { vec![130, 0, 0, 0, code[0], code[1], 0, 0] } else { vec![0x11, code[1], 0, 0] };
    body.extend(bytes(&group.unwrap_or(none)));
    if !old {
        body.extend([2, 125, 0, sources.len() as u8]);
        sources.iter().for_each(|it| body.extend(bytes(it)));
    }
    let check = !if six { sum(&[&pseudo(&from, &to, 58, body.len()), &body]) } else { sum(&[&body]) };
    body[2..4].copy_from_slice(&check.to_be_bytes());
    frame(&from, &to, if six { 58 } else { 2 }, 1, true, &body)
}

fn v4(a: u8, b: u8, c: u8) -> IpAddress {
    IpAddress::v4(a, b, 0, c)
}

fn v6(a: u16, b: u16) -> IpAddress {
    IpAddress::v6(a, 0, 0, 0, 0, 0, 0, b)
}

/// What a report says of a group, with the RFCs' numbers for its kind. The old messages are 101 for a report, and 102 for
/// a leave or a Done.
#[derive(Debug, Clone, PartialEq)]
struct Record {
    kind: u8,
    group: IpAddress,
    sources: BTreeSet<IpAddress>,
}

/// Reads a message of ours, and checks all around it. smoltcp has to be able to read it too, if it knows the format.
fn read(frame: &[u8]) -> Vec<Record> {
    let six = frame[12..14] == [0x86, 0xdd];
    let caps = ChecksumCapabilities::default();
    let (to, body, routers) = if six {
        let ip = Ipv6Packet::new_checked(&frame[14..]).unwrap();
        assert_eq!((ip.hop_limit(), ip.src_addr().octets()), (1, <[u8; 16]>::try_from(bytes(&v6(0xfe80, 1))).unwrap()));
        assert_eq!(ip.next_header(), IpProtocol::HopByHop);
        let hop = Ipv6ExtHeader::new_checked(ip.payload()).unwrap();
        let hop = Ipv6ExtHeaderRepr::parse(&hop).unwrap();
        assert_eq!((hop.next_header, hop.length), (IpProtocol::Icmpv6, 0));
        let options = Ipv6HopByHopHeader::new_checked(&ip.payload()[2..8]).unwrap();
        let options = Ipv6HopByHopRepr::parse(&options).unwrap();
        assert!(options.options.contains(&Ipv6OptionRepr::RouterAlert(Ipv6OptionRouterAlert::MulticastListenerDiscovery)));
        let body = &ip.payload()[8..];
        assert_eq!(sum(&[&pseudo(&ip.src_addr().into(), &ip.dst_addr().into(), 58, body.len()), body]), 65535);
        if body[0] == 143 {
            let icmp = Icmpv6Packet::new_checked(body).unwrap();
            let Icmpv6Repr::Mld(MldRepr::Report { nr_mcast_addr_rcrds, .. }) =
                Icmpv6Repr::parse(&ip.src_addr(), &ip.dst_addr(), &icmp, &caps).unwrap()
            else {
                panic!("smoltcp reads something else")
            };
            assert_eq!(nr_mcast_addr_rcrds, u16::from_be_bytes([body[6], body[7]]));
        }
        (IpAddress::from(ip.dst_addr()), body, [v6(0xff02, 0x16), v6(0xff02, 2)])
    } else {
        let ip = Ipv4Packet::new_checked(&frame[14..]).unwrap();
        assert!(ip.verify_checksum() && ip.hop_limit() == 1 && frame[34..38] == [0x94, 4, 0, 0]);
        assert_eq!((bytes(&ip.src_addr().into()), ip.next_header()), (vec![10, 0, 0, 1], IpProtocol::Igmp));
        assert_eq!(sum(&[ip.payload()]), 65535);
        if ip.payload()[0] != 0x22 {
            let repr = IgmpRepr::parse(&IgmpPacket::new_checked(ip.payload()).unwrap()).unwrap();
            let group = Ipv4Address::from(<[u8; 4]>::try_from(&ip.payload()[4..8]).unwrap());
            assert_eq!(repr, match ip.payload()[0] {
                0x17 => IgmpRepr::LeaveGroup { group_addr: group },
                0x16 => IgmpRepr::MembershipReport { group_addr: group, version: IgmpVersion::Version2 },
                _ => IgmpRepr::MembershipReport { group_addr: group, version: IgmpVersion::Version1 },
            });
        }
        (ip.dst_addr().into(), ip.payload(), [v4(224, 0, 22), v4(224, 0, 2)])
    };
    assert_eq!(frame[..12], [mac(&to), [2, 0, 0, 0, 0, 1]].concat());
    let (width, start) = if six { (16, 8) } else { (4, 4) };
    if let 0x12 | 0x16 | 0x17 | 131 | 132 = body[0] {
        assert_eq!(body.len(), start + width);
        let group = from_bytes(&body[start..]);
        let is_over = matches!(body[0], 0x17 | 132);
        assert_eq!(to, if is_over { routers[1] } else { group });
        return vec![Record { kind: 101 + is_over as u8, group, sources: BTreeSet::new() }];
    }
    assert_eq!((body[0], to), (if six { 143 } else { 0x22 }, routers[0]));
    let mut rest = &body[8..];
    let mut all = vec![];
    for _ in 0..u16::from_be_bytes([body[6], body[7]]) {
        let count = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        assert_eq!(rest[1], 0);
        if six {
            let theirs = MldAddressRecord::new_checked(rest).unwrap();
            assert_eq!((u8::from(theirs.record_type()), theirs.num_srcs() as usize), (rest[0], count));
            assert_eq!(IpAddress::from(theirs.mcast_addr()), from_bytes(&rest[4..20]));
        }
        let end = 4 + width * (count + 1);
        let sources: BTreeSet<_> = rest[4 + width..end].chunks(width).map(from_bytes).collect();
        assert_eq!(sources.len(), count);
        all.push(Record { kind: rest[0], group: from_bytes(&rest[4..4 + width]), sources });
        rest = &rest[end..];
    }
    assert!(rest.is_empty() && !all.is_empty());
    all
}

// ---- The model

/// What sockets, or a router, know: for each group the sources, or `None` for any.
type State = BTreeMap<IpAddress, BTreeSet<Source>>;

/// As a router that has one host on the link takes a report.
fn hear(router: &mut State, it: &Record) {
    let sources: BTreeSet<Source> = it.sources.iter().map(|it| Some(*it)).collect();
    let state = router.entry(it.group).or_default();
    match it.kind {
        2 | 4 => {
            assert!(it.sources.is_empty(), "we block no sources");
            *state = BTreeSet::from([None]);
        }
        101 => *state = BTreeSet::from([None]),
        1 | 3 => *state = sources,
        5 => state.extend(sources),
        6 => state.retain(|it| !sources.contains(it)),
        102 => state.clear(),
        kind => panic!("kind {kind}"),
    }
    if state.is_empty() {
        router.remove(&it.group);
    }
}

struct World {
    ours: Ours,
    six: bool,
    has_old_modes: bool,
    sockets: Vec<(u16, State)>,
    router: State,
    now: u64,
    sent: Vec<(u64, Record)>,
}

const GROUPS: usize = 12;
const SECOND: u64 = 1_000_000;

impl World {
    fn new(calls: Calls, six: bool, has_old_modes: bool, seed: u64) -> World {
        let mut ours = Ours::new(calls, 16, 16, 4, seed);
        if !has_old_modes {
            unsafe { (calls.disable_old_modes)(ours.it) }
        }
        let ports = [5000, 5000, 5001, 5000];
        ports.iter().enumerate().for_each(|(i, port)| ours.bind(i, *port));
        let sockets = ports.map(|port| (port, State::new())).to_vec();
        World { ours, six, has_old_modes, sockets, router: State::new(), now: SECOND, sent: vec![] }
    }

    /// The first 4 want sources. The last is one that is never reported.
    fn group(&self, i: usize) -> IpAddress {
        match (self.six, i) {
            (false, 0..4) => v4(232, 1, i as u8),
            (false, 4..11) => v4(239, 1, i as u8),
            (false, _) => v4(224, 0, 1),
            (true, 0..4) => v6(0xff35, i as u16 + 1),
            (true, 4..11) => v6(0xff15, i as u16),
            (true, _) => v6(0xff02, 1),
        }
    }
    fn source(&self, i: usize) -> IpAddress {
        if self.six { v6(0xfd00, i as u16 + 20) } else { v4(10, 0, i as u8 + 20) }
    }

    /// The merge of all sockets, as RFC 9776, 3.2 has it for those that only name wanted sources.
    fn merged(&self) -> State {
        let mut all = State::new();
        for (_, state) in &self.sockets {
            for (group, sources) in state.iter().filter(|it| *it.0 != self.group(GROUPS - 1)) {
                let into = all.entry(*group).or_default();
                into.extend(sources);
                if into.contains(&None) {
                    *into = BTreeSet::from([None]);
                }
            }
        }
        all
    }

    fn transmit(&mut self) {
        for frame in self.ours.all(self.now) {
            for it in read(&frame) {
                assert!(self.has_old_modes || it.kind < 100, "it talks to an old router: {it:?}");
                hear(&mut self.router, &it);
                self.sent.push((self.now, it));
            }
        }
    }

    /// Calls transmit whenever it is due, until some time later.
    fn wait(&mut self, time: u64) {
        let end = self.now + time;
        loop {
            self.transmit();
            let next = self.ours.deadline();
            assert!(next > self.now);
            if next > end {
                break;
            }
            self.now = next;
        }
        self.now = end;
    }

    fn change(&mut self, random: &mut Random) {
        let i = random.below(4);
        let group = self.group(random.below(GROUPS));
        let is_ssm = (0..4).any(|i| self.group(i) == group);
        let source = random.is(if is_ssm { 95 } else { 40 }).then(|| self.source(random.below(5)));
        let (now, state) = (self.now, &mut self.sockets[i].1);
        let has = state.get(&group).cloned().unwrap_or_default();
        match random.below(20) {
            0 => {
                self.ours.close(now, i);
                state.clear();
                self.ours.bind(i, self.sockets[i].0);
            }
            1..12 => {
                let got = self.ours.join(now, i, group, source);
                let is_there = has.contains(&None) || has.contains(&source) || source.is_none() && !has.is_empty();
                assert_eq!(got, if is_ssm && source.is_none() { 2 } else if is_there { 4 } else { 0 }, "{group} {source:?} {has:?}");
                if got == 0 {
                    state.entry(group).or_default().insert(source);
                }
            }
            _ => {
                assert_eq!(self.ours.leave(now, i, group, source), has.contains(&source));
                if let Some(it) = state.get_mut(&group) {
                    it.remove(&source);
                    if it.is_empty() {
                        state.remove(&group);
                    }
                }
            }
        }
    }

    fn data(&mut self, random: &mut Random) {
        let (group, source) = (self.group(random.below(GROUPS)), self.source(random.below(6)));
        let port = 5000 + random.below(3) as u16;
        let text: Vec<u8> = (0..random.below(1400)).map(|_| random.next() as u8).collect();
        self.ours.receive(self.now, &datagram(&source, &group, port, &text));
        for i in 0..4 {
            let (own, state) = &self.sockets[i];
            let has = state.get(&group).is_some_and(|it| it.contains(&None) || it.contains(&Some(source)));
            let want = (*own == port && has).then(|| (source, text.clone()));
            assert_eq!(self.ours.take(i, self.six), want, "socket {i}, {source} to {group}:{port}");
            assert_eq!(self.ours.take(i, self.six), None, "twice");
        }
    }

    /// Asks, and checks that all that has to be said is said in time.
    fn ask(&mut self, random: &mut Random, old: bool) {
        self.wait(5 * SECOND);
        let time = random.below(20) as u16 + 1;
        let group = random.is(60).then(|| self.group(random.below(GROUPS)));
        let sources: Vec<IpAddress> =
            if group.is_some() && !old && random.is(50) { (0..random.below(4) + 1).map(|i| self.source(i)).collect() } else { vec![] };
        let longest = u64::from(time) * SECOND / 10;
        self.sent.clear();
        let question = query(self.six, old, if self.six { time * 100 } else { time }, group, &sources);
        self.ours.receive(self.now, &question);
        let start = self.now;
        self.wait(longest);
        // An old question about one group changes nothing (RFC 9776, 7.2.1), so the answer is in the new format.
        let all = if old && group.is_none() && self.has_old_modes { unqualified(self.merged()) } else { self.merged() };
        let mut told = State::new();
        for (when, it) in &self.sent {
            assert!(*when > start && *when <= start + longest && matches!(it.kind, 1 | 2 | 101), "{it:?}");
            assert!(!told.contains_key(&it.group), "{} is told twice", it.group);
            hear(&mut told, it);
        }
        let asked: State = all.into_iter().filter(|it| group.is_none_or(|group| group == it.0)).collect();
        // Who asks for sources that nobody wants gets no answer, or our whole state (RFC 9776, 5.2).
        let is_wanted = asked.values().all(|has| has.contains(&None) || sources.is_empty() || sources.iter().any(|it| has.contains(&Some(*it))));
        if is_wanted || !told.is_empty() {
            assert_eq!(told, asked, "about {group:?} {sources:?}, old: {old}");
        }
    }
}

/// The old messages can't name sources.
fn unqualified(state: State) -> State {
    state.into_keys().map(|group| (group, BTreeSet::from([None]))).collect()
}

fn model(calls: Calls) {
    let mut random = Random(0x1234_5678_9abc);
    for round in 0..600 {
        let mut world = World::new(calls, round % 2 == 1, round % 4 < 2, random.next());
        for _ in 0..40 {
            match random.below(10) {
                0..5 => world.change(&mut random),
                5..8 => world.data(&mut random),
                8 => {
                    let time = random.below(2_000_000) as u64;
                    world.wait(time)
                }
                _ => world.ask(&mut random, false),
            }
        }
        // Both repeats have been sent by now, so the router knows all of it, though it has only heard changes.
        world.wait(5 * SECOND);
        assert_eq!(world.router, world.merged(), "round {round}");
        if round % 3 == 0 {
            world.ask(&mut random, true);
            world.change(&mut random);
            // Until the old router is forgotten. Then the router hears all of it in the new format. Without old modes there is
            // nothing to forget.
            world.wait(if world.has_old_modes { 400 } else { 5 } * SECOND);
            world.sent.clear();
            world.ask(&mut random, false);
        }
    }
    println!("ok    groups: 600 random runs agree with a router that knows only our reports");
}

/// Random changes to right frames, and random frames. Nothing may be sent but reports, and no membership may change.
fn noise(calls: Calls) {
    let mut random = Random(77);
    for round in 0..200 {
        let six = round % 2 == 1;
        let mut world = World::new(calls, six, round % 4 < 2, random.next());
        (0..20).for_each(|_| world.change(&mut random));
        world.wait(5 * SECOND);
        world.sent.clear();
        let start = world.now;
        for _ in 0..2000 {
            let group = world.group(random.below(GROUPS));
            let sources: Vec<IpAddress> = (0..random.below(5)).map(|i| world.source(i)).collect();
            let old = random.is(20);
            let mut frame = match random.below(3) {
                0 => datagram(&world.source(1), &group, 5000, b"text"),
                1 => query(six, old, random.next() as u16 & 0x7fff, Some(group), &sources),
                _ => query(six, old, random.next() as u16 & 0x7fff, None, &[]),
            };
            for _ in 0..random.below(4) {
                let at = random.below(frame.len());
                frame[at] = random.next() as u8;
            }
            if random.is(20) {
                frame.truncate(random.below(frame.len()));
            }
            world.ours.receive(world.now, &frame);
            let time = random.below(2000) as u64;
            world.wait(time);
        }
        let mut counts = BTreeMap::new();
        world.sent.iter().for_each(|it| *counts.entry(it.1.group).or_insert(0u64) += 1);
        let most = (world.now - start) / 100_000 + 2;
        assert!(counts.values().all(|count| *count <= most), "{counts:?}, at most {most}");
        (0..4).for_each(|i| while world.ours.take(i, six).is_some() {});
        let merged = world.merged();
        (0..20).for_each(|_| world.data(&mut random));
        // An old router is believed for 250 seconds and ten times its answers' time (RFC 9776, 8.12).
        world.wait(if world.has_old_modes { 1000 } else { 5 } * SECOND);
        world.router.clear();
        world.ours.receive(world.now, &query(six, false, 10, None, &[]));
        world.wait(2 * SECOND);
        assert_eq!(world.router, merged);
    }
    println!("ok    groups: 400000 frames of noise change no membership");
}

// ---- smoltcp

#[derive(Default)]
struct Port {
    from: VecDeque<Vec<u8>>,
    to: Vec<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl smoltcp::phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}
impl smoltcp::phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        self.0.push(vec![0; len]);
        write(self.0.last_mut().unwrap())
    }
}
impl Device for Port {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        self.from.pop_front().map(|it| (Rx(it), Tx(&mut self.to)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.to))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        (caps.medium, caps.max_transmission_unit) = (Medium::Ethernet, 1514);
        caps
    }
}

/// One old question that anybody on the link can forge, with old modes and without. We are in a group for any source, and in
/// one for a single source.
fn forged(calls: Calls) {
    for (six, has_old_modes, oldest) in
        [(false, true, false), (false, true, true), (false, false, false), (false, false, true), (true, true, false), (true, false, false)]
    {
        let mut world = World::new(calls, six, has_old_modes, 9);
        let (any, one, source) = (world.group(5), world.group(1), world.source(1));
        assert_eq!((world.ours.join(world.now, 0, any, None), world.ours.join(world.now, 1, one, Some(source))), (0, 0));
        world.wait(5 * SECOND);
        world.sent.clear();
        // An IGMPv1 question has a time of 0, which means 10 seconds (RFC 9776, 7.2.1), and the others here one second.
        let time = if oldest { 0 } else if six { 1000 } else { 10 };
        world.ours.receive(world.now, &query(six, true, time, None, &[]));
        world.wait(if oldest { 10 } else { 1 } * SECOND);
        let answers = |world: &World| world.sent.iter().map(|it| (it.1.group, (it.1.kind, it.1.sources.clone()))).collect::<BTreeMap<_, _>>();
        let new = BTreeMap::from([(any, (2, BTreeSet::new())), (one, (1, BTreeSet::from([source])))]);
        let old = BTreeMap::from([(any, (101, BTreeSet::new())), (one, (101, BTreeSet::new()))]);
        assert_eq!((answers(&world), world.sent.len()), (if has_old_modes { old.clone() } else { new.clone() }, 2), "{six} {oldest}");
        // Four minutes later a right question comes.
        world.wait(240 * SECOND);
        world.sent.clear();
        world.ours.receive(world.now, &query(six, false, if six { 1000 } else { 10 }, None, &[]));
        world.wait(SECOND);
        assert_eq!((answers(&world), world.sent.len()), (if has_old_modes { old } else { new }, 2), "{six} {oldest}");
    }
    println!("ok    groups: a forged old question silences sources for 4 minutes, and does nothing without old modes");
}

/// smoltcp's questions are answered, and each side's datagrams arrive at the other.
fn both(calls: Calls) {
    for six in [false, true] {
        let mut port = Port::default();
        let mut iface = Interface::new(Config::new(EthernetAddress([2, 0, 0, 0, 0, 2]).into()), &mut port, Instant::ZERO);
        let own = if six { v6(0xfe80, 2) } else { v4(10, 0, 2) };
        iface.update_ip_addrs(|all| all.push(IpCidr::new(own, if six { 64 } else { 24 })).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 1 << 16]));
        let handle = sockets.add(udp::Socket::new(rx, tx));
        sockets.get_mut::<udp::Socket>(handle).bind(5000).unwrap();
        let mut world = World::new(calls, six, true, 5);
        let group = world.group(5);
        assert_eq!(world.ours.join(world.now, 0, group, None), 0);
        iface.join_multicast_group(group).unwrap();
        world.wait(5 * SECOND);
        for size in 0..100 {
            let text = vec![size as u8; size * 14];
            sockets.get_mut::<udp::Socket>(handle).send_slice(&text, (group, 5000)).unwrap();
            iface.poll(Instant::from_micros(world.now as i64), &mut port, &mut sockets);
            port.to.drain(..).for_each(|it| world.ours.receive(world.now, &it));
            assert_eq!(world.ours.take(0, six), Some((own, text.clone())));
            let from = if six { v6(0xfe80, 1) } else { v4(10, 0, 1) };
            assert!(world.ours.send(world.now, 0, from, group, 5000, &text));
            port.from.extend(world.ours.all(world.now));
            iface.poll(Instant::from_micros(world.now as i64), &mut port, &mut sockets);
            let (got, meta) = sockets.get_mut::<udp::Socket>(handle).recv().expect("smoltcp gets nothing");
            assert!(got == text && meta.endpoint.addr == from && meta.local_address == Some(group));
        }
        // smoltcp's own bytes for a question.
        let mut body = vec![0; if six { 28 } else { 8 }];
        let caps = ChecksumCapabilities::default();
        let to = if let (IpAddress::Ipv6(from), IpAddress::Ipv6(to)) = (v6(0xfe80, 9), v6(0xff02, 1)) && six {
            let repr = MldRepr::Query {
                max_resp_code: 500, mcast_addr: Ipv6Address::UNSPECIFIED, s_flag: false, qrv: 2, qqic: 125, num_srcs: 0, data: &[],
            };
            Icmpv6Repr::Mld(repr).emit(&from, &to, &mut Icmpv6Packet::new_unchecked(&mut body), &caps);
            v6(0xff02, 1)
        } else {
            let repr = IgmpRepr::MembershipQuery {
                max_resp_time: smoltcp::time::Duration::from_millis(500), group_addr: Ipv4Address::UNSPECIFIED, version: IgmpVersion::Version2,
            };
            repr.emit(&mut IgmpPacket::new_unchecked(&mut body));
            v4(224, 0, 1)
        };
        world.sent.clear();
        let from = if six { v6(0xfe80, 9) } else { v4(10, 0, 9) };
        world.ours.receive(world.now, &frame(&from, &to, if six { 58 } else { 2 }, 1, true, &body));
        world.wait(SECOND / 2);
        assert!(world.sent.len() == 1 && world.sent[0].1.kind == if six { 2 } else { 101 }, "{:?}", world.sent);
    }
    println!("ok    groups: datagrams both ways with smoltcp, and its questions are answered");
}

/// What smoltcp 0.14.0 reports when it joins and leaves an IPv6 group: 3 is "TO_IN {}", which is how one leaves (RFC
/// 9777, 6.1), and 4 is "TO_EX {}", which is how one joins. So a router takes each for the other.
fn theirs() {
    let mut port = Port::default();
    let mut iface = Interface::new(Config::new(EthernetAddress([2, 0, 0, 0, 0, 2]).into()), &mut port, Instant::ZERO);
    iface.update_ip_addrs(|all| all.push(IpCidr::new(v6(0xfe80, 2), 64)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    iface.poll(Instant::ZERO, &mut port, &mut sockets);
    let mut kinds = vec![];
    for joins in [true, false] {
        port.to.clear();
        if joins { iface.join_multicast_group(v6(0xff15, 7)) } else { iface.leave_multicast_group(v6(0xff15, 7)) }.unwrap();
        iface.poll(Instant::from_secs(1 + !joins as i64), &mut port, &mut sockets);
        let record = &port.to[0][14 + 40 + 8 + 8..];
        assert_eq!(from_bytes(&record[4..20]), v6(0xff15, 7));
        kinds.push(record[0]);
    }
    println!("note  smoltcp's MLDv2 record is of kind {} when it joins, and {} when it leaves. Right are 4 and 3", kinds[0], kinds[1]);
}

pub fn run() {
    let calls = Calls::load();
    both(calls);
    model(calls);
    noise(calls);
    forged(calls);
    attacks::test(calls);
    theirs();
}
