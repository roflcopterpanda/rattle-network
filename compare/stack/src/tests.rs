// SPDX-License-Identifier: MIT

//! Tests of our whole stack against smoltcp's, packet by packet and over a network that loses, repeats, reorders and
//! spoils packets. The scenarios of `buffers` and `sockets` are those of smoltcp's own tests in `storage/packet_buffer.rs`
//! and `socket/udp.rs` (0BSD), with what each expects.

#[path = "tails.rs"]
pub(crate) mod tails;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::storage::{PacketBuffer, PacketMetadata};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CString, c_char, c_int, c_void};
use std::mem::transmute;

#[path = "attacks.rs"]
pub mod attacks;

#[path = "cookies.rs"]
pub mod cookies;

#[path = "strangers.rs"]
pub mod strangers;

pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

// ---- Our side

pub type Raw = *mut c_void;

#[derive(Clone, Copy)]
pub struct Calls {
    pub open: unsafe extern "C" fn(*const u8, usize, usize, *const [usize; 7], u64, u64) -> Raw,
    pub close: unsafe extern "C" fn(Raw),
    pub receive: unsafe extern "C" fn(Raw, u64, u64, *const u8, usize) -> usize,
    pub transmit: unsafe extern "C" fn(Raw, u64, *mut u8, usize) -> usize,
    pub deadline: unsafe extern "C" fn(Raw) -> u64,
    pub own: unsafe extern "C" fn(Raw, *const u8, usize) -> bool,
    pub bind: unsafe extern "C" fn(Raw, usize, *const u8, usize, u16) -> u32,
    pub unbind: unsafe extern "C" fn(Raw, usize),
    pub send: unsafe extern "C" fn(Raw, usize, *const u8, usize, u16, *const u8, usize, bool) -> u32,
    pub take: unsafe extern "C" fn(Raw, usize, bool, *mut u8, usize, *mut [u8; 36]) -> usize,
    pub hops: unsafe extern "C" fn(Raw, usize, u8),
    pub dropped: unsafe extern "C" fn(Raw, usize) -> u64,
    pub port: unsafe extern "C" fn(Raw, *const u8, usize, u16, u64) -> u16,
    pub listen: unsafe extern "C" fn(Raw, usize, *const u8, usize, u16) -> u32,
    pub connect: unsafe extern "C" fn(Raw, u64, *const u8, usize, u16, u16, u64) -> usize,
    pub write: unsafe extern "C" fn(Raw, usize, *const u8, usize) -> usize,
    pub read: unsafe extern "C" fn(Raw, usize, *mut u8, usize) -> usize,
    pub end: unsafe extern "C" fn(Raw, usize, u32) -> bool,
    pub release: unsafe extern "C" fn(Raw, u64, usize, u64),
    pub ended: unsafe extern "C" fn(Raw) -> usize,
    pub state: unsafe extern "C" fn(Raw, usize) -> u32,
}

unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}

impl Calls {
    pub fn find(name: &str) -> Raw {
        let path = CString::new(std::env::var("RATTLE_SO").expect("RATTLE_SO names our library")).unwrap();
        let library = unsafe { dlopen(path.as_ptr(), 2) };
        assert!(!library.is_null(), "RATTLE_SO can't be loaded");
        let function = unsafe { dlsym(library, CString::new(name).unwrap().as_ptr()) };
        assert!(!function.is_null(), "no {name}");
        function
    }
    pub fn load() -> Calls {
        let find = |name: &str| Calls::find(&format!("rattle_host_{name}"));
        unsafe {
            Calls {
                open: transmute(find("open")),
                close: transmute(find("close")),
                receive: transmute(find("receive")),
                transmit: transmute(find("transmit")),
                deadline: transmute(find("deadline")),
                own: transmute(find("own")),
                bind: transmute(find("bind")),
                unbind: transmute(find("unbind")),
                send: transmute(find("send")),
                take: transmute(find("take")),
                hops: transmute(find("hops")),
                dropped: transmute(find("dropped")),
                port: transmute(find("port")),
                listen: transmute(find("listen")),
                connect: transmute(find("connect")),
                write: transmute(find("write")),
                read: transmute(find("read")),
                end: transmute(find("end")),
                release: transmute(find("release")),
                ended: transmute(find("ended")),
                state: transmute(find("state")),
            }
        }
    }
}

const NONE: usize = usize::MAX;
const TAKEN: usize = 0x10000;
const DROPPED: usize = 0x20000;
const BEGAN: usize = 0x40000;

struct Host {
    calls: Calls,
    it: Raw,
    mtu: usize,
}

impl Drop for Host {
    fn drop(&mut self) {
        unsafe { (self.calls.close)(self.it) }
    }
}

/// The sizes are UDP's sockets, the datagrams in each queue and their bytes, and TCP's connections, their buffers and
/// the listeners.
impl Host {
    fn new(calls: Calls, own: &[u8], mtu: usize, sizes: [usize; 6]) -> Host {
        Host::with_timeout(calls, own, mtu, sizes, 0)
    }
    /// With a user timeout in microseconds, or none if it is 0.
    fn with_timeout(calls: Calls, own: &[u8], mtu: usize, sizes: [usize; 6], user_timeout: u64) -> Host {
        Host::with_cookies(calls, own, mtu, sizes, user_timeout, 32, 0)
    }
    /// With room for `replies` to strangers, and SYN cookies unless their key is 0.
    fn with_cookies(calls: Calls, own: &[u8], mtu: usize, sizes: [usize; 6], user_timeout: u64, replies: usize, key: u64) -> Host {
        let [a, b, c, d, e, f] = sizes;
        Host { calls, it: unsafe { (calls.open)(own.as_ptr(), own.len(), mtu, &[a, b, c, d, e, f, replies], user_timeout, key) }, mtu }
    }
    fn receive(&mut self, now: u64, random: u64, packet: &[u8]) -> usize {
        // Exactly as long as the packet, so that a read past its end would be past the allocation's.
        let packet = packet.to_vec().into_boxed_slice();
        unsafe { (self.calls.receive)(self.it, now, random, packet.as_ptr(), packet.len()) }
    }
    fn transmit(&mut self, now: u64) -> Option<Vec<u8>> {
        let mut out = vec![0xee; self.mtu];
        let len = unsafe { (self.calls.transmit)(self.it, now, out.as_mut_ptr(), out.len()) };
        if len == NONE {
            return None;
        }
        out.truncate(len);
        Some(out)
    }
    fn bind(&mut self, i: usize, local: &[u8], port: u16) -> u32 {
        unsafe { (self.calls.bind)(self.it, i, local.as_ptr(), local.len(), port) }
    }
    fn send(&mut self, i: usize, to: &[u8], port: u16, text: &[u8], in_place: bool) -> u32 {
        unsafe { (self.calls.send)(self.it, i, to.as_ptr(), to.len(), port, text.as_ptr(), text.len(), in_place) }
    }
    fn next(&mut self, i: usize, keep: bool) -> Option<([u8; 36], Vec<u8>)> {
        let (mut path, mut out) = ([0; 36], vec![0; 65536]);
        let len = unsafe { (self.calls.take)(self.it, i, keep, out.as_mut_ptr(), out.len(), &mut path) };
        if len == NONE {
            return None;
        }
        out.truncate(len);
        Some((path, out))
    }
    fn take(&mut self, i: usize) -> Option<Vec<u8>> {
        self.next(i, false).map(|(_, text)| text)
    }
    fn dropped(&self, i: usize) -> u64 {
        unsafe { (self.calls.dropped)(self.it, i) }
    }
    fn state(&self, i: usize) -> u32 {
        unsafe { (self.calls.state)(self.it, i) }
    }
}

// ---- Packets by hand

pub fn sum(parts: &[&[u8]]) -> u16 {
    let all = parts.concat();
    let total: u64 = all.chunks(2).map(|c| u64::from(c[0]) * 256 + c.get(1).map_or(0, |&b| u64::from(b))).sum();
    let mut total = total;
    while total > 65535 {
        total = total % 65536 + total / 65536;
    }
    total as u16
}

pub fn address(v6: bool, n: u8) -> Vec<u8> {
    if v6 { [&[0xfd][..], &[0; 14], &[n]].concat() } else { vec![10, 0, 0, n] }
}

pub fn ip(from: &[u8], to: &[u8], protocol: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
    if from.len() == 16 {
        let mut head = vec![0x60, 0, 0, 0, (payload.len() >> 8) as u8, payload.len() as u8, protocol, 64];
        head.extend(from);
        head.extend(to);
        return [&head, payload].concat();
    }
    let len = 20 + options.len() + payload.len();
    let mut head = vec![0x45 + options.len() as u8 / 4, 0, (len >> 8) as u8, len as u8, 0, 0, 0, 0, 64, protocol, 0, 0];
    head.extend(from);
    head.extend(to);
    head.extend(options);
    fix_ip(&mut head);
    [&head, payload].concat()
}

pub fn fix_ip(packet: &mut [u8]) {
    let len = usize::from(packet[0] % 16) * 4;
    packet[10..12].fill(0);
    let sum = 65535 - sum(&[&packet[..len]]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
}

/// `at` is where the checksum goes.
pub fn sealed(from: &[u8], to: &[u8], protocol: u8, mut bytes: Vec<u8>, at: usize) -> Vec<u8> {
    let len = (bytes.len() as u32).to_be_bytes();
    let mut value = 65535 - sum(&[from, to, &len, &[0, 0, 0, protocol], &bytes]);
    if value == 0 && protocol == 17 {
        value = 65535;
    }
    bytes[at..at + 2].copy_from_slice(&value.to_be_bytes());
    bytes
}

pub fn datagram(from: &[u8], from_port: u16, to: &[u8], port: u16, text: &[u8]) -> Vec<u8> {
    let len = 8 + text.len() as u16;
    let head = [from_port, port, len, 0].map(u16::to_be_bytes).concat();
    ip(from, to, 17, &[], &sealed(from, to, 17, [&head, text].concat(), 6))
}

pub fn segment(from: &[u8], from_port: u16, to: &[u8], port: u16, numbers: [u32; 2], flags: u8, text: &[u8]) -> Vec<u8> {
    let mut head = [from_port, port].map(u16::to_be_bytes).concat();
    head.extend(numbers.map(u32::to_be_bytes).concat());
    head.extend([0x50, flags, 0x10, 0, 0, 0, 0, 0]);
    ip(from, to, 6, &[], &sealed(from, to, 6, [&head, text].concat(), 16))
}

/// The payload of an IP packet without options.
fn inside(packet: &[u8]) -> &[u8] {
    &packet[if packet[0] / 16 == 4 { 20 } else { 40 }..]
}

// ---- smoltcp's side

#[derive(Default)]
struct Queues {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
    mtu: usize,
}

pub struct Rx(pub Vec<u8>);
pub struct Tx<'a>(pub &'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = vec![0; len];
        let result = write(&mut packet);
        self.0.push_back(packet);
        result
    }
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

struct Other {
    device: Queues,
    iface: Interface,
    sockets: SocketSet<'static>,
    udp: Vec<SocketHandle>,
    tcp: Vec<SocketHandle>,
    /// The socket of each stream, by the client's port.
    streams: HashMap<u16, usize>,
}

pub fn to_ip(bytes: &[u8]) -> IpAddress {
    match <[u8; 4]>::try_from(bytes) {
        Ok(v4) => IpAddress::Ipv4(v4.into()),
        Err(_) => IpAddress::Ipv6(<[u8; 16]>::try_from(bytes).unwrap().into()),
    }
}

impl Other {
    fn new(own: &[u8], mtu: usize, [sockets, datagrams, datagram_bytes, connections, stream_bytes, _]: [usize; 6]) -> Other {
        let mut device = Queues { mtu, ..Queues::default() };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        iface.update_ip_addrs(|all| all.push(IpCidr::new(to_ip(own), if own.len() == 16 { 64 } else { 24 })).unwrap());
        let mut set = SocketSet::new(vec![]);
        let udp = (0..sockets)
            .map(|_| {
                let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; datagrams], vec![0; datagram_bytes]));
                set.add(udp::Socket::new(rx, tx))
            })
            .collect();
        let tcp = (0..connections)
            .map(|_| {
                let [rx, tx] = [0, 0].map(|_| tcp::SocketBuffer::new(vec![0; stream_bytes]));
                set.add(tcp::Socket::new(rx, tx))
            })
            .collect();
        Other { streams: HashMap::new(), device, iface, sockets: set, udp, tcp }
    }
    fn udp(&mut self, i: usize) -> &mut udp::Socket<'static> {
        self.sockets.get_mut(self.udp[i])
    }
    fn tcp(&mut self, i: usize) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(self.tcp[i])
    }
    fn poll(&mut self, now: u64) {
        self.iface.poll(Instant::from_micros(now as i64), &mut self.device, &mut self.sockets);
    }
}

// ---- Scenarios

const LOCAL: u16 = 53;
const REMOTE: u16 = 49500;

/// One queue of a UDP socket, for incoming or for outgoing datagrams.
struct Queue {
    host: Host,
    is_incoming: bool,
    v6: bool,
}

impl Queue {
    fn new(calls: Calls, v6: bool, is_incoming: bool, entries: usize, bytes: usize) -> Queue {
        let mut host = Host::new(calls, &address(v6, 1), 1500, [1, entries, bytes, 0, 1, 0]);
        assert_eq!(host.bind(0, &[], LOCAL), 0);
        Queue { host, is_incoming, v6 }
    }
    fn put(&mut self, text: &[u8]) -> bool {
        let (us, peer) = (address(self.v6, 1), address(self.v6, 2));
        if self.is_incoming {
            let before = self.host.dropped(0);
            let result = self.host.receive(0, 0, &datagram(&peer, REMOTE, &us, LOCAL, text));
            assert!(result == TAKEN || result == DROPPED);
            assert_eq!(self.host.dropped(0) - before, u64::from(result == DROPPED));
            result == TAKEN
        } else {
            let result = self.host.send(0, &peer, REMOTE, text, text.len() % 2 == 1);
            assert!(result == 0 || result == 5, "{result}");
            result == 0
        }
    }
    fn peek(&mut self) -> Option<Vec<u8>> {
        assert!(self.is_incoming);
        self.host.next(0, true).map(|(_, text)| text)
    }
    fn get(&mut self) -> Option<Vec<u8>> {
        if self.is_incoming { self.host.take(0) } else { self.host.transmit(0).map(|packet| inside(&packet)[8..].to_vec()) }
    }
}

fn buffers(calls: Calls) {
    for (v6, is_incoming) in [(false, false), (false, true), (true, false), (true, true)] {
        let buffer = || Queue::new(calls, v6, is_incoming, 4, 16);
        // test_simple and test_peek
        let mut q = buffer();
        assert!(q.put(b"abcdef"));
        assert!(!q.put(&[1; 16]));
        if is_incoming {
            assert_eq!(q.peek().unwrap(), b"abcdef");
        }
        assert_eq!(q.get().unwrap(), b"abcdef");
        assert_eq!(q.get(), None);
        // test_padding and test_dequeue_with
        let mut q = buffer();
        assert!(q.put(&[1; 6]) && q.put(&[2; 8]));
        assert_eq!(q.get().unwrap(), [1; 6]);
        assert!(q.put(b"abcd"));
        assert_eq!(q.get().unwrap(), [2; 8]);
        assert_eq!(q.get().unwrap(), b"abcd");
        assert_eq!(q.get(), None);
        // test_padding_with_large_payload
        let mut q = buffer();
        assert!(q.put(&[1; 12]) && q.get().is_some() && q.put(b"abcdefghijkl"));
        assert_eq!(q.get().unwrap(), b"abcdefghijkl");
        // test_metadata_full_empty
        let mut q = buffer();
        assert!((0..4).all(|_| q.put(&[3])) && !q.put(&[3]));
        // test_window_too_small and test_contiguous_window_too_small
        for len in [16, 8] {
            let mut q = buffer();
            assert!(q.put(&[1; 4]) && q.put(&[2; 8]) && q.get().is_some());
            assert!(!q.put(&vec![3; len]));
            assert_eq!(q.get().unwrap(), [2; 8]);
            assert_eq!(q.get(), None);
        }
        // test_contiguous_window_wrap and test_enqueue_with_infallible_contiguous_window_wrap
        let mut q = buffer();
        assert!(q.put(&[1; 15]) && q.get().is_some() && q.put(&[2; 16]));
        assert_eq!(q.get().unwrap(), [2; 16]);
        // test_capacity_too_small
        assert!(!buffer().put(&[1; 32]));
        // test_contig_window_prioritized
        let mut q = buffer();
        assert!(q.put(&[1; 4]) && q.get().is_some() && q.put(&[2; 5]));
        // test_enqueue_fallible_full_metadata_fn_not_called. Smoltcp needs an entry for the gap at the end, and ours
        // doesn't. So this one goes in, and must come out whole after the others.
        let mut q = buffer();
        assert!(q.put(&[1; 12]) && q.put(&[2]) && q.put(&[3]) && q.put(&[4]) && q.get().unwrap().len() == 12);
        assert!(q.put(&[5; 5]));
        assert!(!q.put(&[6]));
        assert_eq!([q.get(), q.get(), q.get(), q.get()].map(Option::unwrap), [vec![2], vec![3], vec![4], vec![5; 5]]);
        assert_eq!(q.get(), None);
        // clear, by closing the socket
        let mut q = buffer();
        assert!(q.put(b"abcdef"));
        unsafe { (calls.unbind)(q.host.it, 0) };
        assert_eq!(q.host.take(0), None);
        assert_eq!(q.host.bind(0, &[], LOCAL), 0);
    }
}

fn sockets(calls: Calls) {
    for v6 in [false, true] {
        let (us, peer, other) = (address(v6, 1), address(v6, 2), address(v6, 3));
        let new = |packets: usize| Host::new(calls, &us, 1500, [3, packets, 16 * packets, 0, 1, 0]);
        // test_bind_unaddressable, test_bind_twice and test_closing, and two sockets with one address and port
        let mut host = new(1);
        assert_eq!(host.bind(0, &[], 0), 1);
        assert_eq!(host.bind(0, &[], 1), 0);
        assert_eq!(host.bind(0, &[], 2), 2);
        assert_eq!(host.bind(1, &[], 1), 3);
        assert_eq!(host.bind(1, &us, 1), 0);
        assert_eq!(host.bind(2, &us, 1), 3);
        unsafe { (calls.unbind)(host.it, 0) };
        assert_eq!(host.bind(2, &[], 1), 0);
        // test_send_unaddressable
        let mut host = new(1);
        assert_eq!(host.send(0, &peer, REMOTE, b"abcdef", false), 1);
        assert_eq!(host.bind(0, &[], LOCAL), 0);
        assert_eq!(host.send(0, &vec![0; us.len()], REMOTE, b"abcdef", false), 2);
        assert_eq!(host.send(0, &address(!v6, 2), REMOTE, b"abcdef", false), 2);
        assert_eq!(host.send(0, &peer, 0, b"abcdef", false), 3);
        assert_eq!(host.send(0, &peer, REMOTE, b"abcdef", false), 0);
        // test_send_dispatch, test_send_with_source and test_set_hop_limit, whose packets we write out
        for in_place in [false, true] {
            let mut host = new(1);
            assert_eq!(host.bind(0, &us, LOCAL), 0);
            assert_eq!(host.transmit(0), None);
            assert_eq!(host.send(0, &peer, REMOTE, b"abcdef", in_place), 0);
            assert_eq!(host.send(0, &peer, REMOTE, b"123456", in_place), 5);
            let expected = datagram(&us, LOCAL, &peer, REMOTE, b"abcdef");
            let mut sent = host.transmit(0).unwrap();
            if !v6 {
                // We say that routers may not fragment it.
                sent[6] = 0;
                fix_ip(&mut sent);
            }
            assert_eq!(sent, expected);
            assert_eq!(host.transmit(0), None);
            unsafe { (calls.hops)(host.it, 0, 0x2a) };
            assert_eq!(host.send(0, &peer, REMOTE, b"123456", in_place), 0);
            assert_eq!(host.transmit(0).unwrap()[if v6 { 7 } else { 8 }], 0x2a);
        }
        // test_recv_process and test_peek_process
        let mut host = new(1);
        assert_eq!(host.bind(0, &[], LOCAL), 0);
        assert_eq!(host.next(0, true), None);
        let packet = datagram(&peer, REMOTE, &us, LOCAL, b"abcdef");
        assert_eq!(host.receive(0, 0, &packet), TAKEN);
        assert_eq!(host.receive(0, 0, &packet), DROPPED);
        assert_eq!(host.dropped(0), 1);
        let mut path = [0; 36];
        path[..us.len()].copy_from_slice(&peer);
        path[16..16 + us.len()].copy_from_slice(&us);
        path[32..].copy_from_slice(&[REMOTE, LOCAL].map(u16::to_be_bytes).concat());
        assert_eq!(host.next(0, true), Some((path, b"abcdef".to_vec())));
        assert_eq!(host.next(0, false), Some((path, b"abcdef".to_vec())));
        assert_eq!(host.next(0, false), None);
        // test_doesnt_accept_wrong_port and test_doesnt_accept_wrong_ip
        assert_eq!(host.receive(0, 0, &datagram(&peer, REMOTE, &us, LOCAL + 1, b"abcdef")), 4);
        assert_eq!(host.receive(0, 0, &datagram(&peer, REMOTE, &other, LOCAL, b"abcdef")), 1);
        // test_send_large_packet
        let mut host = new(4);
        assert_eq!(host.bind(0, &us, LOCAL), 0);
        assert_eq!(host.send(0, &peer, REMOTE, &[7; 65], false), 5);
        assert_eq!(host.send(0, &peer, REMOTE, &[7; 64], false), 0);
        // What no packet could take isn't sent in parts.
        let mut host = Host::new(calls, &us, 1500, [1, 4, 9000, 0, 1, 0]);
        assert_eq!(host.bind(0, &us, LOCAL), 0);
        let most = 1500 - 8 - if v6 { 40 } else { 20 };
        assert_eq!(host.send(0, &peer, REMOTE, &vec![7; most + 1], false), 4);
        assert_eq!(host.send(0, &peer, REMOTE, &vec![7; most], false), 0);
        assert_eq!(host.transmit(0).unwrap().len(), 1500);
        // test_process_empty_payload
        let mut host = Host::new(calls, &us, 1500, [1, 1, 0, 0, 1, 0]);
        assert_eq!(host.bind(0, &[], LOCAL), 0);
        assert_eq!(host.receive(0, 0, &datagram(&peer, REMOTE, &us, LOCAL, &[])), TAKEN);
        assert_eq!(host.take(0).unwrap(), []);
        assert_eq!(host.send(0, &peer, REMOTE, &[], true), 0);
        assert_eq!(host.transmit(0).unwrap().len(), most_header(v6));
        // The socket with our address goes before the one for any.
        let mut host = new(1);
        assert_eq!((host.bind(0, &[], LOCAL), host.bind(1, &us, LOCAL)), (0, 0));
        assert_eq!(host.receive(0, 0, &packet), TAKEN + 1);
        unsafe { (calls.unbind)(host.it, 1) };
        assert_eq!(host.receive(0, 0, &packet), TAKEN);
        // Ports by chance: each is free, and they run out only when all are taken.
        let mut random = Random(1);
        let mut host = Host::new(calls, &us, 1500, [3000, 1, 0, 0, 1, 0]);
        let mut all = HashSet::new();
        for i in 0..3000 {
            let port = unsafe { (calls.port)(host.it, std::ptr::null(), 0, 0, random.next()) };
            assert!(port >= 49152 && all.insert(port));
            assert_eq!(host.bind(i, &[], port), 0);
        }
    }
}

/// Where nothing can go, whether by UDP, with the text at once or later, or by TCP.
fn destinations(calls: Calls) {
    let v4 = |a: [u8; 4]| a.to_vec();
    let v6 = |start: &[u8], end: &[u8]| [start, &vec![0; 16 - start.len() - end.len()], end].concat();
    let mut both = [false, true].map(|v6| Host::new(calls, &address(v6, 1), 1500, [1, 8, 256, 4, 64, 0]));
    let mut goes = |to: &[u8]| {
        let host = &mut both[usize::from(to.len() == 16)];
        host.bind(0, &[], LOCAL);
        let sent = [false, true].map(|in_place| host.send(0, to, REMOTE, b"x", in_place));
        let opened = unsafe { (calls.connect)(host.it, 1, to.as_ptr(), to.len(), LOCAL, REMOTE, 7) } != NONE;
        let mut out = 0;
        while let Some(packet) = host.transmit(1) {
            assert!(packet.windows(to.len()).any(|part| part == to));
            out += 1;
        }
        assert_eq!(out, sent.iter().filter(|&&status| status == 0).count() + usize::from(opened));
        (sent, opened)
    };
    const NOWHERE: ([u32; 2], bool) = ([2, 2], false);
    // This network, the loopback nets, and IPv4 addresses that are written as IPv6 ones.
    for to in [[0, 0, 0, 0], [0, 0, 0, 1], [0, 255, 255, 255], [127, 0, 0, 0], [127, 0, 0, 1], [127, 255, 255, 255]] {
        assert_eq!(goes(&v4(to)), NOWHERE, "{to:?}");
    }
    for end in [&[0][..], &[1], &[255, 255, 0, 0, 0, 0], &[255, 255, 10, 0, 0, 9], &[255, 255, 255, 255, 255, 255]] {
        assert_eq!(goes(&v6(&[], end)), NOWHERE, "{end:?}");
    }
    // Groups, which have other sockets, and 240.0.0.0/4.
    for to in [[224, 0, 0, 0], [224, 0, 0, 251], [239, 1, 1, 1], [239, 255, 255, 255], [240, 0, 0, 0], [240, 0, 0, 1], [255, 255, 255, 254]] {
        assert_eq!(goes(&v4(to)), NOWHERE, "{to:?}");
    }
    for start in [[0xff, 0], [0xff, 2], [0xff, 0xff]] {
        assert_eq!(goes(&v6(&start, &[0xfb])), NOWHERE, "{start:?}");
    }
    // Broadcasts are for UDP.
    for to in [[255, 255, 255, 255], [10, 0, 0, 255]] {
        assert_eq!(goes(&v4(to)), ([0, 0], false), "{to:?}");
    }
    // Their neighbors are right ones.
    for to in [v4([1, 0, 0, 0]), v4([126, 255, 255, 255]), v4([128, 0, 0, 0]), v4([223, 255, 255, 255]), v6(&[0xfe, 0xff], &[1]), v6(&[], &[2]), v6(&[], &[1, 0, 0, 0, 0, 0, 0]), v6(&[], &[255, 254, 255, 255, 255, 255])] {
        assert_eq!(goes(&to), ([0, 0], true), "{to:?}");
    }
}

/// What a socket sends comes from the address that it is bound to, and from no other.
fn sources(calls: Calls) {
    for v6 in [false, true] {
        let (first, second, peer) = (address(v6, 1), address(v6, 2), address(v6, 9));
        let mut host = Host::new(calls, &first, 1500, [1, 4, 256, 0, 1, 0]);
        for own in [&second, &address(!v6, 1)] {
            assert!(unsafe { (calls.own)(host.it, own.as_ptr(), own.len()) });
        }
        // Nobody has these, and they aren't for all addresses either.
        for unspecified in [&[0; 4][..], &[0; 16]] {
            assert_eq!(host.bind(0, unspecified, LOCAL), 5);
        }
        let mut from = |local: &[u8], to: &[u8]| {
            assert_eq!(host.bind(0, local, LOCAL), 0);
            let sent = [false, true].map(|in_place| {
                let result = host.send(0, to, REMOTE, b"pong", in_place);
                let mut packet = host.transmit(0);
                assert_eq!(packet.is_some(), result == 0);
                if let Some(packet) = &mut packet && packet[0] / 16 == 4 {
                    packet[6] = 0;
                    fix_ip(packet);
                }
                packet
            });
            unsafe { (calls.unbind)(host.it, 0) };
            sent
        };
        let packet = |own: &[u8]| Some(datagram(own, LOCAL, &peer, REMOTE, b"pong"));
        assert_eq!(from(&first, &peer), [packet(&first), packet(&first)]);
        assert_eq!(from(&second, &peer), [packet(&second), packet(&second)]);
        assert_eq!(from(&[], &peer), [packet(&first), packet(&first)]);
        // It is of the other version, or nobody's of ours.
        assert_eq!(from(&address(!v6, 1), &peer), [None, None]);
        assert_eq!(from(&address(v6, 3), &peer), [None, None]);
        if !v6 {
            assert_eq!(from(&[10, 0, 0, 255], &peer), [None, None]);
            let [all, _] = from(&second, &[255; 4]);
            assert_eq!(all, Some(datagram(&second, LOCAL, &[255; 4], REMOTE, b"pong")));
        }
    }
}

fn most_header(v6: bool) -> usize {
    if v6 { 48 } else { 28 }
}

/// Random puts and gets against a plain list, and against smoltcp's buffer as long as both have the same in them.
fn random_buffers(calls: Calls) {
    let mut random = Random(2);
    let (mut same, mut better, mut worse) = (0, 0, 0);
    for round in 0..600 {
        let (entries, bytes) = (1 + random.below(8), 1 + random.below(64));
        let mut ours = Queue::new(calls, round % 2 == 0, round % 4 < 2, entries, bytes);
        let mut model = VecDeque::new();
        let mut theirs = Some(PacketBuffer::new(vec![PacketMetadata::EMPTY; entries], vec![0u8; bytes]));
        let mut had_empty = false;
        for _ in 0..200 {
            had_empty &= !model.is_empty();
            if random.below(2) == 0 {
                let most = if random.below(4) == 0 { bytes + 4 } else { bytes / 3 + 1 };
                let len = random.below(1 + most);
                let text = random.bytes(len);
                let is_in = ours.put(&text);
                if is_in {
                    model.push_back(text.clone());
                } else {
                    assert!(model.len() == entries || len > 0 && model.iter().map(Vec::len).sum::<usize>() + len > bytes / 2 || len > bytes);
                }
                if let Some(it) = &mut theirs {
                    let is_in_theirs = it.enqueue(len, ()).map(|room| room.copy_from_slice(&text)).is_ok();
                    // An empty datagram that waits keeps its place with us, where smoltcp starts anew at the front. So
                    // the two may differ until everything has been taken.
                    had_empty |= is_in && len == 0;
                    assert!(is_in || !is_in_theirs || had_empty, "smoltcp takes {len} bytes and we don't");
                    if is_in != is_in_theirs {
                        if is_in { better += 1 } else { worse += 1 }
                        theirs = None;
                    } else {
                        same += 1;
                    }
                }
            } else {
                let expected = model.pop_front();
                assert_eq!(ours.get(), expected);
                if let Some(it) = &mut theirs {
                    assert_eq!(it.dequeue().ok().map(|(_, text)| text.to_vec()), expected);
                }
            }
        }
    }
    println!("random buffers: as smoltcp {same} times, {better} times we took one that it didn't, and {worse} times it did");
}

/// What a socket would get, for right and wrong packets.
fn random_packets(calls: Calls) {
    let mut random = Random(3);
    let mut counts = HashMap::<usize, usize>::new();
    for v6 in [false, true] {
        let us = address(v6, 1);
        let sizes = [40, 64, 65536, 2, 4096, 0];
        let mut ours = Host::new(calls, &us, 1500, sizes);
        let mut theirs = Other::new(&us, 1500, sizes);
        let port = |i: usize| 1000 + 7 * i as u16;
        for i in 0..40 {
            assert_eq!(ours.bind(i, if i % 2 == 0 { &us } else { &[] }, port(i)), 0);
            theirs.udp(i).bind(port(i)).unwrap();
        }
        for round in 0..60_000u64 {
            let from = address(v6, 2 + random.below(3) as u8);
            let to = if random.below(12) == 0 { address(v6, 9) } else { us.clone() };
            let port = if random.below(8) == 0 { random.next() as u16 } else { port(random.below(40)) };
            let most = [20, 1400][random.below(2)];
            let len = random.below(most);
            let text = random.bytes(len);
            let from_port = 1 + random.below(65535) as u16;
            let mut packet = datagram(&from, from_port, &to, port, &text);
            let kind = random.below(12);
            if kind == 0 {
                let flags = random.below(64) as u8;
                packet = segment(&from, from_port, &to, port, [random.next() as u32, random.next() as u32], flags, &text);
            } else if kind == 1 {
                packet = ip(&from, &to, 200, &[], &text);
            } else if kind == 2 && !v6 {
                packet = ip(&from, &to, 17, &[1; 8], &packet[20..].to_vec());
            } else if kind == 3 && !v6 {
                // A fragment, the first or a later one.
                let at = random.below(2) as u8;
                packet[6] = if at == 0 { 0x20 } else { 0 };
                packet[7] = at;
                fix_ip(&mut packet);
            } else if kind == 4 {
                // Without a checksum, which IPv4 allows.
                let at = packet.len() - text.len() - 2;
                packet[at..at + 2].fill(0);
                if v6 {
                    // IPv6 forbids it (RFC 8200, 8.1), but smoltcp takes it.
                    assert_eq!(ours.receive(round, 0, &packet), if to == us { 3 } else { 1 });
                    continue;
                }
            } else if kind == 5 {
                let at = random.below(packet.len());
                // Neither side reads the traffic class, the flow label, the hop limit or the identification.
                if v6 && (at == 0 || at == 1 || at == 2 || at == 3 || at == 7) || !v6 && at == 0 {
                    continue;
                }
                packet[at] ^= 1 << random.below(8);
            } else if kind == 6 {
                packet.truncate(random.below(packet.len()));
            } else if kind == 7 {
                packet.extend(random.bytes(1 + len % 9));
            }
            let result = ours.receive(round, random.next(), &packet);
            *counts.entry(if result >= TAKEN { TAKEN } else { result }).or_default() += 1;
            theirs.device.incoming.push_back(packet.clone());
            theirs.poll(round);
            for i in 0..40 {
                if result == TAKEN + i || theirs.udp(i).can_recv() {
                    let expected = theirs.udp(i).recv().map(|(text, from)| (text.to_vec(), from.endpoint.port)).ok();
                    let got = ours.next(i, false).map(|(path, text)| (text, u16::from_be_bytes([path[32], path[33]])));
                    assert_eq!(got, expected, "socket {i}, {packet:02x?}");
                }
            }
            // It answers with an ICMP message where we say that nobody has the packet, and with a RST where we do.
            let answer = theirs.device.outgoing.pop_front();
            let own = ours.transmit(round);
            assert_eq!(ours.transmit(round), None);
            let protocol = answer.as_ref().map(|a| a[if v6 { 6 } else { 9 }]);
            match protocol {
                Some(6) => {
                    let (own, answer) = (own.unwrap(), answer.unwrap());
                    let (a, b) = (inside(&own), inside(&answer));
                    let cause = inside(&packet);
                    if cause[13] & 0x12 == 0 {
                        // Without an ACK, a RST names what it is for (RFC 9293, 3.10.7.1). smoltcp's doesn't.
                        let end = u32::from_be_bytes(cause[4..8].try_into().unwrap())
                            .wrapping_add(text.len() as u32 + u32::from(cause[13] & 1));
                        assert_eq!((&a[4..8], &a[8..12], a[13]), (&[0; 4][..], &end.to_be_bytes()[..], 0x14), "{packet:02x?}");
                    } else {
                        // The ports, the sequence and acknowledgment numbers, and the flags.
                        assert_eq!((&a[..12], a[13]), (&b[..12], b[13]), "{packet:02x?}");
                    }
                }
                Some(_) => assert!(own.is_none() && (result == 4 || result == 2), "{result}, {packet:02x?}"),
                // A segment with both SYN and FIN is no packet for smoltcp, and to us it is one that nobody waits for.
                None if result == 6 && inside(&packet)[13] & 7 == 3 => assert!(own.is_some()),
                None => assert!(own.is_none() && result != 4, "{result}, {own:02x?}, {packet:02x?}"),
            }
        }
    }
    println!("random packets: {counts:?} by result, with {TAKEN} for a socket's");
}

// ---- Over a bad network

trait End {
    fn deliver(&mut self, now: u64, random: u64, packet: &[u8]);
    fn poll(&mut self, now: u64) -> Vec<Vec<u8>>;
    fn deadline(&mut self, now: u64) -> u64;
    fn send(&mut self, i: usize, to: &[u8], port: u16, text: &[u8]) -> bool;
    fn take(&mut self, i: usize) -> Option<(u16, Vec<u8>)>;
    fn connect(&mut self, now: u64, i: usize, to: &[u8], port: u16, random: u64);
    /// Which socket has this stream, by the client's port, if one has.
    fn stream(&mut self, n: usize) -> Option<usize>;
    fn write(&mut self, i: usize, text: &[u8]) -> usize;
    fn read(&mut self, i: usize) -> Vec<u8>;
    fn close(&mut self, i: usize);
    /// Whether the peer has closed, and all is read.
    fn has_ended(&mut self, i: usize) -> bool;
    fn is_over(&mut self, i: usize) -> bool;
    /// Closing before this drops what was written (RFC 9293, 3.10.4).
    fn is_open(&mut self, i: usize) -> bool;
    /// How many bytes a smoltcp has that the peer has not acknowledged.
    fn holds(&mut self, i: usize) -> usize;
    fn describe(&mut self, i: usize) -> String;
}

struct Ours {
    host: Host,
    streams: HashMap<u16, usize>,
}

const FIRST: u16 = 40000;

impl End for Ours {
    fn deliver(&mut self, now: u64, random: u64, packet: &[u8]) {
        let result = self.host.receive(now, random, packet);
        if result >= BEGAN {
            let port = inside(packet);
            self.streams.insert(u16::from_be_bytes([port[0], port[1]]), result - BEGAN);
        }
    }
    fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut all = vec![];
        while let Some(packet) = self.host.transmit(now) {
            all.push(packet);
        }
        all
    }
    fn deadline(&mut self, _: u64) -> u64 {
        unsafe { (self.host.calls.deadline)(self.host.it) }
    }
    fn send(&mut self, i: usize, to: &[u8], port: u16, text: &[u8]) -> bool {
        self.host.send(i, to, port, text, text.len() % 2 == 0) == 0
    }
    fn take(&mut self, i: usize) -> Option<(u16, Vec<u8>)> {
        self.host.next(i, false).map(|(path, text)| (u16::from_be_bytes([path[32], path[33]]), text))
    }
    fn connect(&mut self, now: u64, i: usize, to: &[u8], port: u16, random: u64) {
        let local = FIRST + i as u16;
        let got = unsafe { (self.host.calls.connect)(self.host.it, now, to.as_ptr(), to.len(), local, port, random) };
        assert!(got != NONE);
        self.streams.insert(local, got);
    }
    fn stream(&mut self, n: usize) -> Option<usize> {
        self.streams.get(&(FIRST + n as u16)).copied().filter(|&i| self.host.state(i) != 99)
    }
    fn write(&mut self, i: usize, text: &[u8]) -> usize {
        unsafe { (self.host.calls.write)(self.host.it, i, text.as_ptr(), text.len()) }
    }
    fn read(&mut self, i: usize) -> Vec<u8> {
        let mut out = vec![0; 5000];
        let len = unsafe { (self.host.calls.read)(self.host.it, i, out.as_mut_ptr(), out.len()) };
        out.truncate(len);
        out
    }
    fn close(&mut self, i: usize) {
        unsafe { (self.host.calls.end)(self.host.it, i, 0) };
    }
    fn has_ended(&mut self, i: usize) -> bool {
        self.host.state(i) >= 5
    }
    fn is_over(&mut self, i: usize) -> bool {
        self.host.state(i) >= 8
    }
    fn is_open(&mut self, i: usize) -> bool {
        self.host.state(i) >= 2
    }
    fn holds(&mut self, _: usize) -> usize {
        0
    }
    fn describe(&mut self, i: usize) -> String {
        format!("our state {}", self.host.state(i))
    }
}

impl End for Other {
    fn deliver(&mut self, now: u64, _: u64, packet: &[u8]) {
        self.device.incoming.push_back(packet.to_vec());
        Other::poll(self, now);
    }
    fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        Other::poll(self, now);
        self.device.outgoing.drain(..).collect()
    }
    fn deadline(&mut self, now: u64) -> u64 {
        let wait = self.iface.poll_delay(Instant::from_micros(now as i64), &self.sockets);
        wait.map_or(u64::MAX, |wait| now + wait.total_micros())
    }
    fn send(&mut self, i: usize, to: &[u8], port: u16, text: &[u8]) -> bool {
        self.udp(i).send_slice(text, (to_ip(to), port)).is_ok()
    }
    fn take(&mut self, i: usize) -> Option<(u16, Vec<u8>)> {
        self.udp(i).recv().ok().map(|(text, from)| (from.endpoint.port, text.to_vec()))
    }
    fn connect(&mut self, _: u64, i: usize, to: &[u8], port: u16, _: u64) {
        let socket: &mut tcp::Socket = self.sockets.get_mut(self.tcp[i]);
        socket.connect(self.iface.context(), (to_ip(to), port), FIRST + i as u16).unwrap();
    }
    fn stream(&mut self, n: usize) -> Option<usize> {
        // A closed socket has no ports, though there may be bytes to read.
        let port = FIRST + n as u16;
        if !self.streams.contains_key(&port)
            && let Some(i) = (0..self.tcp.len()).find(|&i| {
                let socket = self.tcp(i);
                socket.local_endpoint().is_some_and(|e| e.port == port) || socket.remote_endpoint().is_some_and(|e| e.port == port)
            })
        {
            self.streams.insert(port, i);
        }
        self.streams.get(&port).copied()
    }
    fn write(&mut self, i: usize, text: &[u8]) -> usize {
        if self.tcp(i).can_send() { self.tcp(i).send_slice(text).unwrap() } else { 0 }
    }
    fn read(&mut self, i: usize) -> Vec<u8> {
        let mut out = vec![0; 5000];
        let len = if self.tcp(i).can_recv() { self.tcp(i).recv_slice(&mut out).unwrap() } else { 0 };
        out.truncate(len);
        out
    }
    fn close(&mut self, i: usize) {
        self.tcp(i).close();
    }
    fn has_ended(&mut self, i: usize) -> bool {
        use tcp::State::*;
        matches!(self.tcp(i).state(), CloseWait | Closing | LastAck | TimeWait | Closed) && !self.tcp(i).can_recv()
    }
    fn is_over(&mut self, i: usize) -> bool {
        matches!(self.tcp(i).state(), tcp::State::TimeWait | tcp::State::Closed)
    }
    fn is_open(&mut self, i: usize) -> bool {
        self.tcp(i).may_send()
    }
    fn holds(&mut self, i: usize) -> usize {
        self.tcp(i).send_queue()
    }
    fn describe(&mut self, i: usize) -> String {
        format!("smoltcp's state {}", self.tcp(i).state())
    }
}

const STREAMS: usize = 6;
const SOCKETS: usize = 5;
const SIZES: [usize; 6] = [SOCKETS, 16, 9000, STREAMS, 7000, 1];

/// Two sides, of which `kinds` says which is ours. The second one listens at port 80.
fn pair(calls: Calls, own: &[Vec<u8>; 2], kinds: [bool; 2], mtu: usize, sizes: [usize; 6]) -> Vec<Box<dyn End>> {
    let mut ends: Vec<Box<dyn End>> = vec![];
    for side in 0..2 {
        if kinds[side] {
            let mut host = Host::new(calls, &own[side], mtu, sizes);
            for i in 0..sizes[0] {
                assert_eq!(host.bind(i, &[], 1000 + i as u16), 0);
            }
            assert!(side == 0 || unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) } == 0);
            ends.push(Box::new(Ours { host, streams: HashMap::new() }));
        } else {
            let mut other = Other::new(&own[side], mtu, sizes);
            (0..sizes[0]).for_each(|i| other.udp(i).bind(1000 + i as u16).unwrap());
            for i in 0..sizes[3] {
                let socket = other.tcp(i);
                socket.set_timeout(None);
                socket.set_ack_delay(Some(Duration::from_millis(10)));
                // A stale zero window makes smoltcp's timer for retransmission one for probes, and the next window stops
                // that while data is in flight. The answers to these get it out of there, as duplicate acknowledgments.
                socket.set_keep_alive(Some(Duration::from_secs(5)));
                if side == 1 {
                    socket.listen(80).unwrap();
                }
            }
            ends.push(Box::new(other));
        }
    }
    ends
}

/// Both windows are 0, and both sides probe that. The probes are under way when both applications read everything, so
/// there is room again when they arrive. `lost` says which of the next packets get lost, one bit for each. The probe is a byte of
/// text, or a FIN.
///
/// It gives how long both connections took to end after the last loss, in microseconds, and with how many packets, or `None` if
/// they didn't within an hour.
fn crossed_probes(calls: Calls, v6: bool, kinds: [bool; 2], is_fin: bool, lost: u32) -> Option<(u64, u32)> {
    let own = [address(v6, 1), address(v6, 2)];
    let mut ends = pair(calls, &own, kinds, 1500, [1, 4, 4096, 1, 4096, 1]);
    let text: Vec<u8> = (0..if is_fin { 4096 } else { 4196 }).map(|k| (k % 251) as u8).collect();
    let mut written = [0; 2];
    let mut got = [vec![], vec![]];
    let mut is_closed = [false; 2];
    let mut flying: Vec<(u64, usize, Vec<u8>)> = vec![];
    let mut probes: Vec<(usize, Vec<u8>)> = vec![];
    let mut now = 1;
    // When both have read, how many packets went out since then, and when the last one was lost.
    let mut since: Option<u64> = None;
    let mut count = 0;
    let mut last = 0;
    ends[0].connect(now, 0, &own[1], 80, 0x1234_5678_9abc);
    while now < since.unwrap_or(0) + 3_600_000_000 {
        for side in 0..2 {
            let Some(i) = ends[side].stream(0).filter(|&i| ends[side].is_open(i) || is_closed[side]) else { continue };
            // More than fits only goes to the buffer once the window is shut.
            if written[side] < 4096 || now > 500_000 {
                written[side] += ends[side].write(i, &text[written[side]..text.len().min(if written[side] < 4096 { 4096 } else { 9999 })]);
                if written[side] == text.len() && now > 500_000 && !is_closed[side] {
                    ends[side].close(i);
                    is_closed[side] = true;
                }
            }
            if since.is_some() {
                got[side].extend(ends[side].read(i));
                assert!(text.starts_with(&got[side]));
            }
        }
        if since.is_some() && (0..2).all(|side| got[side] == text && ends[side].stream(0).is_none_or(|i| ends[side].is_over(i))) {
            return Some((now - last, count));
        }
        for side in 0..2 {
            for packet in ends[side].poll(now) {
                let tcp = inside(&packet);
                let len = tcp.len() - (tcp[12] >> 4) as usize * 4;
                if since.is_some() {
                    count += 1;
                    if count <= 32 && lost >> (count - 1) & 1 == 1 {
                        last = now;
                        continue;
                    }
                } else if now > 500_000 && (len == 1 || len == 0 && tcp[13] & 1 == 1) {
                    if probes.iter().all(|p| p.0 != side) {
                        probes.push((side, packet));
                    }
                    continue;
                }
                flying.push((now + 1000, 1 - side, packet));
            }
        }
        if since.is_none() && probes.len() == 2 {
            since = Some(now);
            last = now;
            // The updates of the window leave first.
            flying.extend(probes.drain(..).map(|(side, packet)| (now + 5000, 1 - side, packet)));
            continue;
        }
        let timers = ends[0].deadline(now).min(ends[1].deadline(now));
        now = flying.iter().map(|f| f.0).min().unwrap_or(u64::MAX).min(timers).clamp(now + 1, now + 20_000);
        while let Some(k) = (0..flying.len()).filter(|&k| flying[k].0 <= now).min_by_key(|&k| flying[k].0) {
            let (_, side, packet) = flying.remove(k);
            ends[side].deliver(now, 77, &packet);
        }
    }
    assert!(since.is_some(), "no probes");
    None
}

/// Streams both ways and datagrams at once. `kinds` says which side is ours.
///
/// It gives `None` if a smoltcp keeps text and never sends it again: its timer for retransmission is lost (see below).
fn network(calls: Calls, v6: bool, kinds: [bool; 2], seed: u64) -> Option<[usize; 4]> {
    let mut random = Random(seed);
    let mtu = [1280, 1500, 4000][random.below(3)];
    let own = [address(v6, 1), address(v6, 2)];
    let mut ends = pair(calls, &own, kinds, mtu, SIZES);
    let (loss, spoil) = (random.below(20), random.below(10));
    let texts: [Vec<Vec<u8>>; 2] = [0, 1].map(|_| {
        (0..STREAMS)
            .map(|_| {
                let len = random.below(60_000);
                random.bytes(len)
            })
            .collect()
    });
    let mut written = [[0; STREAMS]; 2];
    let mut got: [Vec<Vec<u8>>; 2] = [vec![vec![]; STREAMS], vec![vec![]; STREAMS]];
    let mut is_closed = [[false; STREAMS]; 2];
    let mut has_ended = [[false; STREAMS]; 2];
    let mut now = 1u64;
    for i in 0..STREAMS {
        let start = random.next();
        ends[0].connect(now, i, &own[1], 80, start);
    }
    // When a packet arrives, to which side, and how often each datagram may come.
    let mut flying: Vec<(u64, usize, Vec<u8>)> = vec![];
    let mut sent: HashMap<Vec<u8>, usize> = HashMap::new();
    let (mut packets, mut datagrams, mut arrived) = (0, 0, 0);
    let mut steps = 0;
    loop {
        steps += 1;
        if steps > 200_000 {
            // Our side has nothing left to send, and has said again and again what it waits for.
            let is_theirs = kinds != [true, true] && (0..STREAMS).all(|n| {
                let (us, them) = if kinds[0] { (0, 1) } else { (1, 0) };
                let left = [us, them].map(|side| texts[1 - side][n].len() - got[side][n].len());
                has_ended[us][n] || left[1] == 0 && ends[them].stream(n).is_some_and(|i| ends[them].holds(i) >= left[0].max(1))
            });
            if is_theirs {
                return None;
            }
            let states: Vec<_> = (0..2 * STREAMS)
                .map(|k| ends[k % 2].stream(k / 2).map(|i| ends[k % 2].describe(i)))
                .collect();
            panic!("stuck at {now}: {states:?} {has_ended:?} {is_closed:?} {written:?}, {datagrams}, seed {seed}, {kinds:?}");
        }
        for side in 0..2 {
            // The applications
            for n in 0..STREAMS {
                let Some(i) = ends[side].stream(n) else { continue };
                if random.below(3) == 0 {
                    let text = &texts[side][n][written[side][n]..];
                    let count = text.len().min(random.below(3000));
                    written[side][n] += ends[side].write(i, &text[..count]);
                    if written[side][n] == texts[side][n].len() && !is_closed[side][n] && ends[side].is_open(i) {
                        ends[side].close(i);
                        is_closed[side][n] = true;
                    }
                }
                if random.below(3) == 0 {
                    let text = ends[side].read(i);
                    got[side][n].extend(&text);
                    assert!(texts[1 - side][n].starts_with(&got[side][n]), "stream {n} of {side}, seed {seed}, {kinds:?}");
                    if text.is_empty() && ends[side].has_ended(i) {
                        has_ended[side][n] = true;
                        // The other side has said that this is all.
                        assert!(
                            got[side][n].len() == texts[1 - side][n].len(),
                            "stream {n} of {side} ends after {} of {} bytes, seed {seed}, {kinds:?}, {}, at {now}, {loss} {spoil} {written:?} {is_closed:?}",
                            got[side][n].len(),
                            texts[1 - side][n].len(),
                            ends[side].describe(i),
                        );
                    }
                }
            }
            if datagrams < 300 && random.below(4) == 0 {
                let (i, to) = (random.below(SOCKETS), random.below(SOCKETS));
                let len = random.below(1200);
                let mut text = vec![side as u8, i as u8, to as u8, (datagrams >> 8) as u8, datagrams as u8];
                text.extend(random.bytes(len));
                if ends[side].send(i, &own[1 - side], 1000 + to as u16, &text) {
                    datagrams += 1;
                    sent.insert(text, 0);
                }
            }
            for i in 0..SOCKETS {
                if random.below(3) == 0
                    && let Some((port, text)) = ends[side].take(i)
                {
                    arrived += 1;
                    let left = sent.get_mut(&text).expect("a datagram that nobody sent");
                    assert!(*left > 0, "a datagram came twice, seed {seed}");
                    *left -= 1;
                    assert_eq!((text[0], port, text[2]), (1 - side as u8, 1000 + u16::from(text[1]), i as u8));
                }
            }
            // The network
            for mut packet in ends[side].poll(now) {
                packets += 1;
                assert!(packet.len() <= mtu);
                let is_udp = packet[if v6 { 6 } else { 9 }] == 17;
                let text = if is_udp { inside(&packet)[8..].to_vec() } else { vec![] };
                if random.below(100) < loss {
                    continue;
                }
                let copies = 1 + usize::from(random.below(20) == 0);
                if random.below(100) < spoil {
                    let bit = random.below(8 * packet.len());
                    packet[bit / 8] ^= 1 << (bit % 8);
                    // It may be only its hop limit that is another now, so one more may come.
                }
                for _ in 0..copies {
                    if is_udp {
                        *sent.get_mut(&text).unwrap() += 1;
                    }
                    flying.push((now + 1000 + random.below(20_000) as u64, 1 - side, packet.clone()));
                }
            }
        }
        let all_ended = has_ended.iter().flatten().all(|&x| x) && is_closed.iter().flatten().all(|&x| x);
        let is_over = |ends: &mut Vec<Box<dyn End>>| {
            (0..STREAMS).all(|n| (0..2).all(|side| ends[side].stream(n).is_none_or(|i| ends[side].is_over(i))))
        };
        if all_ended && datagrams >= 300 && is_over(&mut ends) {
            break;
        }
        // On to the next packet or timer, or a little for the applications.
        let next = flying.iter().map(|f| f.0).min().unwrap_or(u64::MAX);
        let timers = ends[0].deadline(now).min(ends[1].deadline(now));
        now = next.min(timers).min(now + 5000).max(now + 1);
        while let Some(k) = (0..flying.len()).filter(|&k| flying[k].0 <= now).min_by_key(|&k| flying[k].0) {
            let (_, side, packet) = flying.swap_remove(k);
            let start = random.next();
            ends[side].deliver(now, start, &packet);
        }
    }
    let bytes = got.iter().flatten().map(Vec::len).sum();
    Some([packets, bytes, datagrams, arrived])
}

pub fn run() {
    let calls = Calls::load();
    buffers(calls);
    println!("smoltcp's scenarios for packet buffers pass");
    sockets(calls);
    destinations(calls);
    sources(calls);
    println!("smoltcp's scenarios for UDP sockets pass");
    random_buffers(calls);
    random_packets(calls);
    for (kinds, name) in [([true, true], "ours with ours"), ([true, false], "our client with smoltcp"), ([false, true], "smoltcp's client with ours")] {
        let mut totals = [0; 4];
        let mut stalls = 0;
        for seed in 0..60 {
            match network(calls, seed % 2 == 1, kinds, seed) {
                Some(counts) => (0..4).for_each(|k| totals[k] += counts[k]),
                None => stalls += 1,
            }
        }
        assert!(stalls <= 3, "{stalls} stalls are too many to be smoltcp's bug alone");
        let [packets, bytes, datagrams, arrived] = totals;
        println!(
            "bad network, {name}: 60 runs, {stalls} stalls of smoltcp, {packets} packets, {bytes} bytes in streams, {arrived} \
             arrivals of {datagrams} datagrams"
        );
    }
    for (kinds, name) in [([true, true], "ours with ours"), ([true, false], "our client with smoltcp"), ([false, true], "smoltcp's client with ours")] {
        let (mut slowest, mut most) = (0, 0);
        for (v6, is_fin, lost) in (0..1024).map(|k| (k & 256 != 0, k & 512 != 0, k & 255)) {
            let (took, count) = crossed_probes(calls, v6, kinds, is_fin, lost)
                .unwrap_or_else(|| panic!("crossed probes, {name}, IPv6 {v6}, FIN {is_fin}, lost {lost:08b}: stuck"));
            slowest = slowest.max(took);
            most = most.max(count);
        }
        println!("crossed probes, {name}: all end, {:.1} s after the last loss at most, with {most} packets at most", slowest as f64 / 1e6);
        // The timers have doubled a few times by then. smoltcp's start from a second, and probe with ours.
        assert!(slowest < if kinds == [true, true] { 4_000_000 } else { 17_000_000 });
        assert!(most <= 40);
    }
    tails::check(calls);
    rules(calls);
}

// ---- Rules of the RFCs that no random run is sure to need. Each was broken once.

const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

fn drain(host: &mut Host, now: u64) -> Vec<Vec<u8>> {
    (0..1000).map_while(|_| host.transmit(now)).collect()
}

/// A host with a listener at port 80.
fn listening(calls: Calls, connections: usize) -> Host {
    listening_with(calls, connections, 0)
}

fn listening_with(calls: Calls, connections: usize, user_timeout: u64) -> Host {
    let host = Host::with_timeout(calls, &address(false, 1), 1500, [1, 4, 4096, connections, 4096, 1], user_timeout);
    assert_eq!(unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) }, 0);
    host
}

/// Lets `ms` milliseconds pass, and sends what there is at each deadline.
fn pass(host: &mut Host, now: &mut u64, ms: u64) {
    let end = *now + ms * 1000;
    while *now < end {
        drain(host, *now);
        *now = unsafe { (host.calls.deadline)(host.it) }.clamp(*now + 1, end);
    }
}

/// RFC 1122, 3.2.1.3: "A host MUST silently discard an incoming datagram containing an IP source address that is invalid",
/// and RFC 9293, MUST-63.
fn test_invalid_sources(calls: Calls) {
    let own = address(false, 1);
    let mut wrong = vec![];
    for source in [[255, 255, 255, 255], [224, 0, 0, 1], [0, 0, 0, 0], [10, 0, 0, 1], [127, 0, 0, 1]] {
        for (port, flags, what) in [(80, SYN, "SYN"), (81, SYN, "SYN to a closed port"), (81, ACK, "ACK")] {
            let mut host = listening(calls, 4);
            host.receive(1, 77, &segment(&source, 1000, &own, port, [5, 6], flags, b""));
            let sent = drain(&mut host, 1).len();
            if sent != 0 || host.state(0) != 99 {
                wrong.push(format!("a {what} from {source:?}: {sent} replies, connection {}", host.state(0)));
            }
        }
        let mut host = listening(calls, 4);
        host.bind(0, &[], 53);
        if host.receive(1, 77, &datagram(&source, 1000, &own, 53, b"hi")) & TAKEN != 0 {
            wrong.push(format!("a datagram from {source:?} is taken"));
        }
    }
    let own = address(true, 1);
    let source = [&[0xff, 2][..], &[0; 13], &[1]].concat();
    let mut host = Host::new(calls, &own, 1500, [1, 4, 4096, 4, 4096, 1]);
    host.receive(1, 77, &segment(&source, 1000, &own, 81, [5, 6], SYN, b""));
    if !drain(&mut host, 1).is_empty() {
        wrong.push("a RST to ff02::1".into());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// RFC 9293, MUST-46: "reject as an error a local OPEN call for an invalid remote IP address (e.g., a broadcast or
/// multicast address)".
fn test_connect_to_no_host(calls: Calls) {
    for to in [[255, 255, 255, 255], [224, 0, 0, 1], [240, 0, 0, 1], [127, 0, 0, 1], [0, 0, 0, 0], [10, 0, 0, 1], [10, 0, 0, 255]] {
        let host = listening(calls, 4);
        let got = unsafe { (calls.connect)(host.it, 1, to.as_ptr(), 4, 50_000, 80, 7) };
        assert_eq!(got, NONE, "a connection to {to:?}");
    }
}

/// Four SYNs, whose senders never answer, take the four places. They are free again after a while, with a user
/// timeout or without. Before that the next SYN takes the place of the oldest, but never that of an established
/// connection. (RFC 4987, 3.4.)
fn test_syn_flood(calls: Calls) {
    for user_timeout in [0, 900_000_000] {
        syn_flood(calls, user_timeout);
    }
}

fn syn_flood(calls: Calls, user_timeout: u64) {
    let own = address(false, 1);
    let mut host = listening_with(calls, 4, user_timeout);
    let mut now = 1;
    for i in 0..4 {
        assert_ne!(host.receive(now, 77, &segment(&[10, 9, 9, i], 1000, &own, 80, [5, 0], SYN, b"")) & BEGAN, 0);
    }
    pass(&mut host, &mut now, 16 * 60 * 1000);
    assert_eq!([0, 1, 2, 3].map(|i| host.state(i)), [99; 4], "16 minutes later");

    let mut open = [0; 4];
    for i in 0..4 {
        now += 1000;
        let got = host.receive(now, 77, &segment(&[10, 9, 8, i], 1000, &own, 80, [5, 0], SYN, b""));
        assert_ne!(got & BEGAN, 0, "SYN {i} finds no place");
        open[i as usize] = got - BEGAN;
        drain(&mut host, now);
        if i == 1 {
            let place = open[1];
            host.receive(now, 77, &segment(&[10, 9, 8, 1], 1000, &own, 80, [6, 78], ACK, b""));
            assert_eq!(host.state(place), 2);
        }
    }
    let flood: Vec<usize> = (0..7u8).map(|i| {
        now += 1000;
        let got = host.receive(now, 77, &segment(&[10, 8, 8, i], 1000, &own, 80, [5, 0], SYN, b""));
        assert_ne!(got & BEGAN, 0, "SYN {i} of the flood is refused");
        got - BEGAN
    }).collect();
    assert_eq!(flood, [open[0], open[2], open[3], open[0], open[2], open[3], open[0]]);
    assert_eq!(host.state(open[1]), 2, "the established connection");
    assert_eq!(unsafe { (calls.ended)(host.it) }, usize::MAX, "nobody hears of half-open ones");
}

/// The application has released, and the peer acknowledges the FIN and is gone. After its patience the place is free, and
/// the peer gets a RST. A connection that is only closed stays, since the peer may send for as long as it wants.
fn test_release(calls: Calls) {
    let (own, peer) = (address(false, 1), address(false, 2));
    for is_released in [false, true] {
        let mut host = listening(calls, 1);
        let mut now = 1;
        host.receive(now, 77, &segment(&peer, 1000, &own, 80, [5, 0], SYN, b""));
        drain(&mut host, now);
        host.receive(now, 77, &segment(&peer, 1000, &own, 80, [6, 78], ACK, b""));
        assert_eq!(host.state(0), 2);
        if is_released { unsafe { (calls.release)(host.it, now, 0, 60_000_000) } } else { unsafe { (calls.end)(host.it, 0, 0) }; }
        drain(&mut host, now);
        host.receive(now, 77, &segment(&peer, 1000, &own, 80, [6, 79], ACK, b""));
        assert_eq!(host.state(0), 4);
        pass(&mut host, &mut now, 59_990);
        assert_eq!(host.state(0), 4);
        pass(&mut host, &mut now, 24 * 3600 * 1000);
        assert_eq!(host.state(0), if is_released { 99 } else { 4 }, "FIN-WAIT-2 for a day");
        assert_eq!(unsafe { (calls.ended)(host.it) }, usize::MAX);
    }
}

/// RFC 9293, 3.9.1 and MUST-20: the application hears once that a connection is over, and why, and can still read what came.
fn test_reasons(calls: Calls) {
    let (own, peer) = (address(false, 1), address(false, 2));
    for (reason, what) in ["done", "a RST", "silence", "abort"].into_iter().enumerate() {
        let mut host = listening_with(calls, 1, 900_000_000);
        let mut now = 1;
        host.receive(now, 77, &segment(&peer, 1000, &own, 80, [5, 0], SYN, b""));
        drain(&mut host, now);
        host.receive(now, 77, &segment(&peer, 1000, &own, 80, [6, 78], ACK, b"text"));
        assert_eq!(unsafe { (calls.ended)(host.it) }, usize::MAX);
        match reason {
            0 => {
                host.receive(now, 77, &segment(&peer, 1000, &own, 80, [10, 78], ACK | 1, b""));
                unsafe { (calls.end)(host.it, 0, 0) };
                drain(&mut host, now);
                host.receive(now, 77, &segment(&peer, 1000, &own, 80, [11, 79], ACK, b""));
            }
            1 => _ = host.receive(now, 77, &segment(&peer, 1000, &own, 80, [10, 78], RST, b"")),
            2 => {
                unsafe { (calls.write)(host.it, 0, b"hello".as_ptr(), 5) };
                pass(&mut host, &mut now, 3600 * 1000);
            }
            _ => _ = unsafe { (calls.end)(host.it, 0, 1) },
        }
        drain(&mut host, now);
        assert_eq!(host.state(0), 9, "{what}");
        assert_eq!(unsafe { (calls.ended)(host.it) }, reason * 65536, "{what}");
        assert_eq!(unsafe { (calls.ended)(host.it) }, usize::MAX, "{what}, twice");
        let mut text = [0; 9];
        assert_eq!(unsafe { (calls.read)(host.it, 0, text.as_mut_ptr(), 9) }, 4, "{what}");
        unsafe { (calls.release)(host.it, now, 0, 0) };
        assert_eq!(host.state(0), 99);
    }
}

/// A driver that sends one packet for each that comes, as one with a full ring does.
fn test_refusals_take_turns(calls: Calls) {
    let (own, peer) = (address(false, 1), address(false, 2));
    let mut host = listening(calls, 1);
    host.receive(1, 77, &segment(&peer, 1000, &own, 80, [5, 0], SYN, b""));
    drain(&mut host, 1);
    host.receive(1, 77, &segment(&peer, 1000, &own, 80, [6, 78], ACK, b""));
    unsafe { (calls.write)(host.it, 0, b"hello".as_ptr(), 5) };
    for now in 2..10_000 {
        host.receive(now, 77, &segment(&[10, 9, 9, 9], 1000, &own, 81, [5, 0], SYN, b""));
        if host.transmit(now).is_some_and(|p| p.ends_with(b"hello")) {
            return;
        }
    }
    panic!("9998 packets went out, and all were refusals");
}

/// The plan says that a search takes a bounded number of steps on average, since tables are at most half full. Slots that
/// are `Gone` aren't counted there, and connections that come and go leave more and more of them.
fn test_table_stays_fast(calls: Calls) {
    let own = address(false, 1);
    let count = 512;
    let mut host = Host::new(calls, &own, 1500, [1, 4, 4096, count, 64, 1]);
    assert_eq!(unsafe { (calls.listen)(host.it, 0, std::ptr::null(), 0, 80) }, 0);
    let from = |n: usize| {
        let mut random = Random(n as u64);
        ([10, 1, random.next() as u8, random.next() as u8], 1 + random.below(65535) as u16)
    };
    // A packet that belongs to no connection, whose reply is taken too.
    let time = |host: &mut Host| {
        (0..20).map(|_| {
            let start = std::time::Instant::now();
            for n in 0..200usize {
                host.receive(1, 77, &segment(&[10, 7, 7, n as u8], 9, &own, 81, [5, 0], RST, b""));
            }
            start.elapsed().as_nanos() as f64 / 200.0
        }).fold(f64::MAX, f64::min)
    };
    let mut open: VecDeque<(usize, usize)> = VecDeque::new();
    let add = |host: &mut Host, open: &mut VecDeque<(usize, usize)>, n: usize| {
        let (address, port) = from(n);
        let got = host.receive(1, 77, &segment(&address, port, &own, 80, [5, 0], SYN, b""));
        assert_ne!(got & BEGAN, 0, "{got:x}");
        open.push_back((n, got - BEGAN));
    };
    (0..count).for_each(|n| add(&mut host, &mut open, n));
    drain(&mut host, 1);
    let before = time(&mut host);
    let mut random = Random(1);
    for n in count..count * 200 {
        let (old, i) = open.swap_remove_back(random.below(count)).unwrap();
        let (address, port) = from(old);
        host.receive(1, 77, &segment(&address, port, &own, 80, [6, 0], RST, b""));
        drain(&mut host, 1);
        assert_eq!(host.state(i), 99, "a half-open connection that was reset");
        add(&mut host, &mut open, n);
        drain(&mut host, 1);
    }
    let after = time(&mut host);
    println!("a miss in a table for {count} connections: {before:.0} ns, and {after:.0} ns after they were replaced 199 times");
    assert!(after < 4.0 * before, "with 512 connections before and after, a miss takes {before:.0} ns and then {after:.0} ns");
}

/// Runs all of them, and then fails if any did.
fn rules(calls: Calls) {
    let all: [(&str, fn(Calls)); 7] = [
        ("invalid source addresses", test_invalid_sources),
        ("OPEN to what is no other host", test_connect_to_no_host),
        ("a SYN flood", test_syn_flood),
        ("FIN-WAIT-2 after a release", test_release),
        ("why a connection is over", test_reasons),
        ("refusals take turns with connections", test_refusals_take_turns),
        ("the table stays fast", test_table_stays_fast),
    ];
    let failed: Vec<&str> =
        all.iter().chain(strangers::RULES).chain(cookies::RULES).filter(|(_, run)| std::panic::catch_unwind(|| run(calls)).is_err()).map(|(name, _)| *name).collect();
    assert!(failed.is_empty(), "{} of {} rules are broken: {failed:#?}", failed.len(), all.len() + strangers::RULES.len() + cookies::RULES.len());
}
