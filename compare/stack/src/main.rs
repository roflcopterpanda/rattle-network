// SPDX-License-Identifier: MIT

//! The numbers to match: smoltcp's whole stack, with two hosts joined in memory on one core.
//! `cargo run --release`, and with RATTLE_SO it also runs ours (`tools/compare.sh stack`), whose hosts are in
//! `../rattle/src/stack.rt`. Both do the same work: IP headers and addresses, finding the socket, and serving sockets in turn. All checksums are computed and checked. The clock is virtual, so no time is spent
//! waiting or reading it, and a time here is the work of both hosts.
//! With the feature `fastcp` the same code runs that fork of smoltcp, and `linux.rs` has Linux's own sockets.

#[cfg(feature = "fastcp")]
extern crate fastcp as smoltcp;

#[cfg(feature = "frames")]
mod fragments;
#[cfg(feature = "frames")]
mod frames;
mod linux;
mod mix;
mod rivals;
#[cfg(not(feature = "fastcp"))]
mod tests;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::ffi::{CString, c_char, c_int, c_void};
use std::hint::black_box;
use std::mem::transmute;
use std::time::Instant as Clock;

/// Packets on their way in one direction, in buffers that are made once.
struct Wire {
    packets: Vec<Vec<u8>>,
    lens: Vec<usize>,
    first: usize,
    count: usize,
    /// How many of them were received, but are still borrowed by a socket.
    #[cfg(feature = "fastcp-borrows")]
    borrowed: usize,
}

impl Wire {
    fn new(mtu: usize, slots: usize) -> Self {
        Wire { packets: vec![vec![0; mtu]; slots], lens: vec![0; slots], first: 0, count: 0, #[cfg(feature = "fastcp-borrows")] borrowed: 0 }
    }
}

/// With the feature the hosts are on Ethernet, whose header comes on top of the MTU. Else they pass IP packets, and
/// smoltcp has no code for anything else.
#[cfg(feature = "ethernet")]
const MEDIUM: Medium = Medium::Ethernet;
#[cfg(not(feature = "ethernet"))]
const MEDIUM: Medium = Medium::Ip;
const HEADER: usize = if cfg!(feature = "ethernet") { 14 } else { 0 };

#[cfg(feature = "ethernet")]
fn hardware(side: usize) -> HardwareAddress {
    HardwareAddress::Ethernet(smoltcp::wire::EthernetAddress([2, 0, 0, 0, 0, side as u8 + 1]))
}
#[cfg(not(feature = "ethernet"))]
fn hardware(_: usize) -> HardwareAddress {
    HardwareAddress::Ip
}

struct Port<'a> {
    from: &'a mut Wire,
    to: &'a mut Wire,
    mtu: usize,
}

struct Rx<'a>(&'a mut Wire);
struct Tx<'a>(&'a mut Wire);

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        let at = self.0.first;
        let result = read(&self.0.packets[at][..self.0.lens[at]]);
        self.0.first = (at + 1) % self.0.packets.len();
        self.0.count -= 1;
        result
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let at = (self.0.first + self.0.count) % self.0.packets.len();
        self.0.lens[at] = len;
        self.0.count += 1;
        write(&mut self.0.packets[at][..len])
    }
}

impl Device for Port<'_> {
    type RxToken<'b> = Rx<'b> where Self: 'b;
    type TxToken<'b> = Tx<'b> where Self: 'b;

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        (self.from.count > 0 && self.to.count < self.to.packets.len()).then_some((Rx(self.from), Tx(self.to)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.to.count < self.to.packets.len()).then_some(Tx(self.to))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = MEDIUM;
        caps.max_transmission_unit = self.mtu + HEADER;
        caps
    }
}

/// Two hosts, whose sockets with the same index talk to each other. Host 0 is the client.
struct Pair {
    wires: [Wire; 2],
    hosts: [(Interface, SocketSet<'static>, Vec<SocketHandle>); 2],
    v6: bool,
    mtu: usize,
    now: i64,
    /// The clock goes on by a microsecond with every poll, or if this is set with every 16th.
    is_slow: bool,
    /// Where the UDP sockets begin in the handles.
    datagrams: usize,
}

impl Pair {
    fn new(v6: bool, mtu: usize, count: usize, mut socket: impl FnMut(&mut SocketSet<'static>) -> SocketHandle) -> Self {
        let mut wires = [Wire::new(mtu + HEADER, 256), Wire::new(mtu + HEADER, 256)];
        let hosts = [0, 1].map(|side| {
            let [a, b] = &mut wires;
            let mut iface = Interface::new(Config::new(hardware(side)), &mut Port { from: a, to: b, mtu }, Instant::ZERO);
            iface.update_ip_addrs(|all| all.push(IpCidr::new(address(v6, side), if v6 { 64 } else { 24 })).unwrap());
            let mut sockets = SocketSet::new(vec![]);
            let handles = (0..count).map(|_| socket(&mut sockets)).collect();
            (iface, sockets, handles)
        });
        Pair { wires, hosts, v6, mtu, now: 0, is_slow: false, datagrams: 0 }
    }

    fn tcp(&mut self, side: usize, i: usize) -> &mut tcp::Socket<'static> {
        let (_, sockets, handles) = &mut self.hosts[side];
        sockets.get_mut(handles[i])
    }

    fn udp(&mut self, side: usize, i: usize) -> &mut udp::Socket<'static> {
        let (_, sockets, handles) = &mut self.hosts[side];
        sockets.get_mut(handles[self.datagrams + i])
    }

    fn connected(v6: bool, mtu: usize, buffer: usize, count: usize) -> Pair {
        let mut pair = Pair::closed(v6, mtu, buffer, count);
        pair.open();
        pair
    }

    fn closed(v6: bool, mtu: usize, buffer: usize, count: usize) -> Pair {
        Pair::new(v6, mtu, count, |sockets| {
            let [rx, tx] = [0, 0].map(|_| tcp::SocketBuffer::new(vec![0; buffer]));
            let mut socket = tcp::Socket::new(rx, tx);
            socket.set_nagle_enabled(false);
            rivals::tune(&mut socket);
            sockets.add(socket)
        })
    }

    /// Opens all connections, one after the other.
    fn open(&mut self) {
        let (v6, pair) = (self.v6, self);
        for i in 0..pair.hosts[0].2.len() {
            pair.tcp(1, i).listen(80).unwrap();
            let (iface, sockets, handles) = &mut pair.hosts[0];
            let socket = sockets.get_mut::<tcp::Socket>(handles[i]);
            socket.connect(iface.context(), (address(v6, 1), 80), 50_000 + i as u16).unwrap();
            while !(pair.tcp(0, i).may_send() && pair.tcp(1, i).may_send()) {
                pair.poll(0);
                pair.poll(1);
            }
        }
    }

    fn bound(v6: bool, count: usize) -> Pair {
        let mut pair = Pair::new(v6, 1500, count, |sockets| {
            let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 256], vec![0; 1 << 18]));
            sockets.add(udp::Socket::new(rx, tx))
        });
        (0..2 * count).for_each(|i| pair.udp(i % 2, i / 2).bind(1000 + i as u16 / 2).unwrap());
        // On Ethernet each asks for the other's address before anything is timed.
        for side in if HEADER == 0 { 0..0 } else { 0..2 } {
            pair.send(side, 0, &[0; 18]);
            for _ in 0..3 {
                pair.poll(side);
                pair.poll(1 - side);
            }
            pair.take(1 - side, 0, &mut [0; 18]);
        }
        pair
    }
}

fn address(v6: bool, side: usize) -> IpAddress {
    if v6 { IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, side as u16 + 1) } else { IpAddress::v4(10, 0, 0, side as u8 + 1) }
}

/// Two hosts, of either stack.
trait Hosts {
    fn poll(&mut self, side: usize);
    /// Takes as much of `text` as there is room for.
    fn write(&mut self, side: usize, i: usize, text: &[u8]);
    fn read(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize;
    /// Sends a datagram to the other host's socket `i`.
    fn send(&mut self, side: usize, i: usize, text: &[u8]);
    /// Receives a datagram, which has to be there.
    fn take(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize;
}

impl Hosts for Pair {
    #[inline(always)]
    fn poll(&mut self, side: usize) {
        self.now += 1;
        let [a, b] = &mut self.wires;
        let (from, to) = if side == 0 { (a, b) } else { (b, a) };
        let (iface, sockets, _) = &mut self.hosts[side];
        let now = if self.is_slow { self.now / 16 } else { self.now };
        let now = Instant::from_micros(now);
        #[cfg(feature = "fastcp-borrows")]
        rivals::borrow(iface, sockets, now, side, from, to, self.mtu);
        #[cfg(not(feature = "fastcp-borrows"))]
        iface.poll(now, &mut Port { from, to, mtu: self.mtu }, sockets);
    }
    #[inline(always)]
    fn write(&mut self, side: usize, i: usize, text: &[u8]) {
        self.tcp(side, i).send_slice(text).unwrap();
    }
    #[inline(always)]
    fn read(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize {
        #[cfg(feature = "fastcp-borrows")]
        return rivals::take(self.tcp(side, i), out);
        #[cfg(not(feature = "fastcp-borrows"))]
        self.tcp(side, i).recv_slice(out).unwrap()
    }
    #[inline(always)]
    fn send(&mut self, side: usize, i: usize, text: &[u8]) {
        let to = (address(self.v6, 1 - side), 1000 + i as u16);
        self.udp(side, i).send_slice(text, to).unwrap();
    }
    #[inline(always)]
    fn take(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize {
        self.udp(side, i).recv_slice(out).unwrap().0
    }
}

#[repr(C)]
struct World {
    _it: [u8; 0],
}

#[derive(Clone, Copy)]
struct Calls {
    /// IPv6, the MTU, each buffer's size, and the numbers of UDP sockets and of connections.
    open: unsafe extern "C" fn(bool, usize, usize, usize, usize) -> *mut World,
    poll: unsafe extern "C" fn(*mut World, usize),
    write: unsafe extern "C" fn(*mut World, usize, usize, *const u8, usize) -> usize,
    read: unsafe extern "C" fn(*mut World, usize, usize, *mut u8, usize) -> usize,
    send: unsafe extern "C" fn(*mut World, usize, usize, *const u8, usize) -> bool,
    take: unsafe extern "C" fn(*mut World, usize, usize, *mut u8, usize) -> usize,
    close: unsafe extern "C" fn(*mut World),
}

unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}

impl Calls {
    fn load() -> Option<Calls> {
        let path = CString::new(std::env::var("RATTLE_SO").ok()?).unwrap();
        let library = unsafe { dlopen(path.as_ptr(), 2) };
        assert!(!library.is_null(), "RATTLE_SO can't be loaded");
        let find = |name: &str| {
            let function = unsafe { dlsym(library, CString::new(name).unwrap().as_ptr()) };
            assert!(!function.is_null(), "no {name}");
            function
        };
        unsafe {
            Some(Calls {
                open: transmute(find("rattle_stack_open")),
                poll: transmute(find("rattle_stack_poll")),
                write: transmute(find("rattle_stack_write")),
                read: transmute(find("rattle_stack_read")),
                send: transmute(find("rattle_stack_send")),
                take: transmute(find("rattle_stack_take")),
                close: transmute(find("rattle_stack_close")),
            })
        }
    }
}

struct Ours {
    calls: Calls,
    world: *mut World,
}

impl Ours {
    fn connected(calls: Calls, v6: bool, mtu: usize, buffer: usize, count: usize) -> Ours {
        let mut ours = Ours { calls, world: unsafe { (calls.open)(v6, mtu, buffer, 0, count) } };
        for i in 0..count {
            ours.write(0, i, b"x");
            ours.poll(0);
            ours.poll(1);
            assert_eq!(ours.read(1, i, &mut [0; 9]), 1, "connection {i} isn't open");
            ours.poll(1);
        }
        ours
    }

    fn bound(calls: Calls, v6: bool, count: usize) -> Ours {
        Ours { calls, world: unsafe { (calls.open)(v6, 1500, 1 << 18, count, 0) } }
    }
}

impl Drop for Ours {
    fn drop(&mut self) {
        unsafe { (self.calls.close)(self.world) }
    }
}

impl Hosts for Ours {
    #[inline(always)]
    fn poll(&mut self, side: usize) {
        unsafe { (self.calls.poll)(self.world, side) }
    }
    #[inline(always)]
    fn write(&mut self, side: usize, i: usize, text: &[u8]) {
        unsafe { (self.calls.write)(self.world, side, i, text.as_ptr(), text.len()) };
    }
    #[inline(always)]
    fn read(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize {
        unsafe { (self.calls.read)(self.world, side, i, out.as_mut_ptr(), out.len()) }
    }
    #[inline(always)]
    fn send(&mut self, side: usize, i: usize, text: &[u8]) {
        assert!(unsafe { (self.calls.send)(self.world, side, i, text.as_ptr(), text.len()) });
    }
    #[inline(always)]
    fn take(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize {
        unsafe { (self.calls.take)(self.world, side, i, out.as_mut_ptr(), out.len()) }
    }
}

/// Gbit/s from one application's buffers to the other's, over `count` connections in turn.
fn bulk(mut pair: impl Hosts, buffer: usize, count: usize) -> f64 {
    let data: Vec<u8> = (0..buffer).map(|i| (i * 31 >> 3) as u8).collect();
    let mut into = vec![0; buffer];
    let mut run = |total: usize| {
        let mut got = 0;
        let start = Clock::now();
        while got < total {
            for i in 0..count {
                pair.write(0, i, &data);
            }
            pair.poll(0);
            pair.poll(1);
            for i in 0..count {
                got += pair.read(1, i, &mut into);
            }
            black_box(&into);
            pair.poll(1);
        }
        got as f64 * 8.0 / start.elapsed().as_nanos() as f64
    };
    run(50_000_000);
    run(200_000_000)
}

/// The ns of a round trip, a request to the other application and its reply, in the best of 12 runs. The sockets take
/// turns.
fn round_trips(count: usize, mut trip: impl FnMut(usize)) -> f64 {
    let mut run = || {
        let start = Clock::now();
        (0..10_000).for_each(|n| trip(n % count));
        start.elapsed().as_nanos() as f64 / 1e4
    };
    (0..12).map(|_| run()).fold(f64::MAX, f64::min)
}

fn tcp_trips(mut pair: impl Hosts, len: usize, count: usize) -> f64 {
    let mut bytes = vec![7; len];
    round_trips(count, |i| {
        for side in [0, 1] {
            pair.write(side, i, &bytes);
            pair.poll(side);
            pair.poll(1 - side);
            assert_eq!(pair.read(1 - side, i, &mut bytes), len);
        }
    })
}

fn udp_trips(mut pair: impl Hosts, len: usize, count: usize) -> f64 {
    let mut bytes = vec![7; len];
    round_trips(count, |i| {
        for side in [0, 1] {
            pair.send(side, i, &bytes);
            pair.poll(side);
            pair.poll(1 - side);
            assert_eq!(pair.take(1 - side, i, &mut bytes), len);
        }
    })
}

/// Millions of datagrams a second from one application to the other, in batches of 64 from each socket in turn.
fn udp_rate(mut pair: impl Hosts, len: usize, count: usize) -> f64 {
    let mut bytes = vec![7; len];
    let mut run = || {
        let start = Clock::now();
        for n in 0..5_000 {
            for _ in 0..64 {
                pair.send(0, n % count, &bytes);
            }
            pair.poll(0);
            pair.poll(1);
            for _ in 0..64 {
                assert_eq!(pair.take(1, n % count, &mut bytes), len);
            }
        }
        320_000.0 * 1e3 / start.elapsed().as_nanos() as f64
    };
    (0..8).map(|_| run()).fold(0.0, f64::max)
}

const ROUNDS: usize = 11;

/// The best and the median of the rounds.
fn sum_up(mut all: Vec<f64>, is_rate: bool) -> String {
    all.sort_by(f64::total_cmp);
    if is_rate {
        all.reverse();
    }
    format!("{:7.1} {:7.1}", all[0], all[all.len() / 2])
}

/// What to time: the IP version, the MTU, each buffer's size, the bytes a message (or the seed of mixed traffic), and the number
/// of sockets.
#[derive(Clone, Copy)]
struct Case {
    kind: &'static str,
    v6: bool,
    mtu: usize,
    buffer: usize,
    len: usize,
    count: usize,
}

impl Case {
    fn run(self, pair: impl Hosts) -> f64 {
        match self.kind {
            "bulk" => bulk(pair, self.buffer, self.count),
            "tcp" => tcp_trips(pair, self.len, self.count),
            "udp" => udp_trips(pair, self.len, self.count),
            "mix" | "mix-udp" | "mix-both" => mix::run(pair, self, false),
            _ => udp_rate(pair, self.len, self.count),
        }
    }

    fn is_rate(self) -> bool {
        matches!(self.kind, "bulk" | "rate")
    }

    fn is_udp(self) -> bool {
        self.kind == "udp" || self.kind == "rate"
    }

    fn smoltcp(self) -> f64 {
        if self.kind.starts_with("mix") {
            return self.run(mix::pair(self));
        }
        if self.kind == "open" {
            let mut pair = Pair::closed(self.v6, self.mtu, self.buffer, self.count);
            let start = Clock::now();
            pair.open();
            return start.elapsed().as_nanos() as f64 / self.count as f64;
        }
        self.run(if self.is_udp() { Pair::bound(self.v6, self.count) } else { Pair::connected(self.v6, self.mtu, self.buffer, self.count) })
    }

    fn ours(self, calls: Calls) -> f64 {
        self.run(if self.is_udp() {
            Ours::bound(calls, self.v6, self.count)
        } else {
            Ours::connected(calls, self.v6, self.mtu, self.buffer, self.count)
        })
    }

    /// The same in the proved program `../whole`, which RATTLE_WHOLE names.
    fn proved(self) -> Option<f64> {
        Some(self.elsewhere(std::process::Command::new(std::env::var("RATTLE_WHOLE").ok()?)))
    }

    /// smoltcp in a process of its own, as our program is. In this one it would find its memory warm from the last round.
    fn alone(self) -> f64 {
        self.elsewhere(std::process::Command::new(std::env::current_exe().unwrap()).arg("one"))
    }

    /// From what `one` was given.
    fn read(args: &[String]) -> Case {
        let n = |i: usize| args[i].parse::<usize>().unwrap();
        let kind = ["bulk", "tcp", "udp", "rate", "open", "call", "mix", "mix-udp", "mix-both"].into_iter().find(|kind| *kind == args[0]).unwrap();
        Case { kind, v6: n(1) == 6, mtu: n(2), buffer: n(3), len: n(4), count: n(5) }
    }

    /// What a program that takes a case as its arguments measures. It prints thousandths.
    fn elsewhere(self, program: impl std::borrow::BorrowMut<std::process::Command>) -> f64 {
        let text = self.print(program);
        text.trim().parse::<f64>().unwrap_or_else(|_| panic!("{text}")) / 1e3
    }

    fn print(self, mut program: impl std::borrow::BorrowMut<std::process::Command>) -> String {
        let numbers = [if self.v6 { 6 } else { 4 }, self.mtu, self.buffer, self.len, self.count];
        let output =
            program.borrow_mut().arg(self.kind).args(numbers.map(|n| n.to_string())).output().unwrap();
        if !output.status.success() {
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
        }
        String::from_utf8(output.stdout).unwrap()
    }
}

/// Runs both stacks in turn, so that noise on the machine hits both. An argument picks the rows whose names have it.
fn compare(name: String, case: Case, calls: Option<Calls>) {
    if !std::env::args().nth(1).is_none_or(|part| name.contains(&part)) {
        return;
    }
    let (mut theirs, mut own) = (vec![], vec![]);
    for _ in 0..ROUNDS {
        theirs.push(if std::env::var("RATTLE_WHOLE").is_ok() { case.alone() } else { case.smoltcp() });
        own.extend(calls.map(|calls| case.ours(calls)).or_else(|| case.proved()));
    }
    let own = if own.is_empty() { String::new() } else { sum_up(own, case.is_rate()) };
    println!("{name:54} {} {own}", sum_up(theirs, case.is_rate()));
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("one") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return rivals::answer(Case::read(&args));
    }
    if std::env::args().nth(1).as_deref() == Some("linux") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return linux::answer(args[0] == "on", Case::read(&args[1..]));
    }
    if std::env::args().nth(1).as_deref() == Some("rivals") {
        return rivals::table(&std::env::args().nth(2).unwrap_or_default());
    }
    #[cfg(not(feature = "fastcp"))]
    if std::env::args().nth(1).as_deref() == Some("test") {
        return tests::run();
    }
    #[cfg(not(feature = "fastcp"))]
    if std::env::args().nth(1).as_deref() == Some("tails") {
        return tests::tails::table(tests::Calls::load());
    }
    #[cfg(not(feature = "fastcp"))]
    if std::env::args().nth(1).as_deref() == Some("attacks") {
        return tests::attacks::run();
    }
    #[cfg(not(feature = "fastcp"))]
    if std::env::args().nth(1).as_deref() == Some("strangers") {
        tests::strangers::run();
        return;
    }
    #[cfg(feature = "frames")]
    if std::env::args().nth(1).as_deref() == Some("frames") {
        return frames::run();
    }
    #[cfg(feature = "frames")]
    if std::env::args().nth(1).as_deref() == Some("fragments") {
        return fragments::run();
    }
    #[cfg(feature = "frames")]
    if std::env::args().nth(1).as_deref() == Some("fragments-bench") {
        return fragments::bench();
    }
    let calls = Calls::load();
    let ours = if calls.is_some() || std::env::var("RATTLE_WHOLE").is_ok() { "ours" } else { "" };
    println!("{:54} {:>15} {ours:>15}   best and median of {ROUNDS} rounds", "", "smoltcp 0.14.0");
    for v6 in [false, true] {
        let ip = if v6 { "IPv6" } else { "IPv4" };
        for (mtu, buffer) in [(1500, 65536), (1500, 1 << 20), (9000, 1 << 20), (65535, 1 << 20)] {
            let name = format!("{ip} TCP, MTU {mtu:5}, {:4} KiB, Gbit/s", buffer >> 10);
            compare(name, Case { kind: "bulk", v6, mtu, buffer, len: 0, count: 1 }, calls);
        }
        for len in [1, 64, 1024] {
            let name = format!("{ip} TCP round trip, {len:4} bytes, ns");
            compare(name, Case { kind: "tcp", v6, mtu: 1500, buffer: 65536, len, count: 1 }, calls);
        }
        for len in [18, 1024] {
            let case = Case { kind: "udp", v6, mtu: 1500, buffer: 1 << 18, len, count: 1 };
            compare(format!("{ip} UDP round trip, {len:4} bytes, ns"), case, calls);
            compare(format!("{ip} UDP one way, {len:4} bytes, million/s"), Case { kind: "rate", ..case }, calls);
        }
    }
    for count in [16, 256] {
        let tcp = Case { kind: "bulk", v6: false, mtu: 1500, buffer: 16384, len: 64, count };
        compare(format!("IPv4 TCP, MTU  1500,   16 KiB, {count:3} sockets, Gbit/s"), tcp, calls);
        compare(format!("IPv4 TCP round trip,   64 bytes, {count:3} sockets, ns"), Case { kind: "tcp", ..tcp }, calls);
        let udp = Case { kind: "udp", buffer: 1 << 18, len: 18, ..tcp };
        compare(format!("IPv4 UDP round trip,   18 bytes, {count:3} sockets, ns"), udp, calls);
        compare(format!("IPv4 UDP one way,   18 bytes, {count:3} sockets, million/s"), Case { kind: "rate", ..udp }, calls);
    }
    // Only our proved program has these.
    if std::env::var("RATTLE_WHOLE").is_err() || HEADER != 0 {
        return;
    }
    for count in [1, 256, 1000, 10_000] {
        for (kind, name) in [("mix", "TCP"), ("mix-udp", "UDP"), ("mix-both", "TCP and UDP")] {
            if kind == "mix" || count <= 256 {
                let case = Case { kind, v6: false, mtu: 1500, buffer: mix::buffer(count), len: mix::SEED, count };
                compare(format!("IPv4 {name}, mixed, {count:5} sockets, ns a message"), case, None);
            }
        }
    }
}
