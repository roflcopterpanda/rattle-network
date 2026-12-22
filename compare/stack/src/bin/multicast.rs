// SPDX-License-Identifier: MIT

//! smoltcp's times for what `../../../multicast` does, and both side by side, each in a process of its own and in turns.
//! `tools/compare.sh multicast` runs it. RATTLE_GROUPS names our program. With `test` it runs the tests in
//! `../groups.rs` instead.

#[path = "../groups.rs"]
mod groups;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::udp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};
use std::hint::black_box;
use std::time::Instant as Clock;

const MTU: usize = 1514;
const SAMPLES: usize = 200_000;

/// Frames that wait on one wire, and those that were sent.
#[derive(Default)]
struct Port {
    from: Vec<Vec<u8>>,
    len_from: Vec<usize>,
    first: usize,
    count: usize,
    to: Vec<Vec<u8>>,
    len_to: Vec<usize>,
    sent: usize,
}

struct Rx<'a>(&'a [u8]);
struct Tx<'a>(&'a mut Vec<u8>, &'a mut usize, &'a mut usize);

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        (*self.1, *self.2) = (len, *self.2 + 1);
        write(&mut self.0[..len])
    }
}

impl Port {
    fn new() -> Port {
        let buffers = || vec![vec![0; MTU]; 64];
        Port { from: buffers(), len_from: vec![0; 64], to: buffers(), len_to: vec![0; 64], ..Port::default() }
    }

    fn put(&mut self, frame: &[u8]) {
        self.from[0][..frame.len()].copy_from_slice(frame);
        (self.len_from[0], self.first, self.count) = (frame.len(), 0, 1);
    }

    /// Hands over what one has sent as what the other gets.
    fn pass(&mut self, other: &mut Port) {
        std::mem::swap(&mut self.to, &mut other.from);
        std::mem::swap(&mut self.len_to, &mut other.len_from);
        (other.first, other.count, self.sent) = (0, self.sent, 0);
    }
}

impl Device for Port {
    type RxToken<'b> = Rx<'b>;
    type TxToken<'b> = Tx<'b>;

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        if self.first == self.count || self.sent == 64 {
            return None;
        }
        let at = self.first;
        self.first += 1;
        Some((Rx(&self.from[at][..self.len_from[at]]), Tx(&mut self.to[self.sent], &mut self.len_to[self.sent], &mut self.sent)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.sent < 64).then(|| Tx(&mut self.to[self.sent], &mut self.len_to[self.sent], &mut self.sent))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}

struct Host {
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: smoltcp::iface::SocketHandle,
    port: Port,
}

const LATER: Instant = Instant::from_millis_const(10_000);

fn own(v6: bool, n: u8) -> IpAddress {
    if v6 { IpAddress::v6(0xfe80, 0, 0, 0, 0, 0, 0, n as u16) } else { IpAddress::v4(10, 0, 0, n) }
}

fn group(v6: bool, i: usize) -> IpAddress {
    if v6 { IpAddress::v6(0xff15, 0, 0, 0, 0, 0, 1, i as u16) } else { IpAddress::v4(239, 1, (i / 256) as u8, i as u8) }
}

impl Host {
    fn new(v6: bool, n: u8) -> Host {
        let mut port = Port::new();
        let mac = HardwareAddress::Ethernet(EthernetAddress([2, 0, 0, 0, 0, n]));
        let mut iface = Interface::new(Config::new(mac), &mut port, Instant::ZERO);
        iface.update_ip_addrs(|all| all.push(IpCidr::new(own(v6, n), if v6 { 64 } else { 24 })).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 256], vec![0; 1 << 18]));
        let mut socket = udp::Socket::new(rx, tx);
        socket.bind(1000).unwrap();
        let handle = sockets.add(socket);
        Host { iface, sockets, handle, port }
    }

    fn poll(&mut self, now: Instant) {
        self.iface.poll(now, &mut self.port, &mut self.sockets);
    }

    #[inline(always)]
    fn send(&mut self, to: IpAddress, bytes: &[u8]) {
        self.sockets.get_mut::<udp::Socket>(self.handle).send_slice(bytes, (to, 1000)).unwrap();
    }

    #[inline(always)]
    fn take(&mut self, out: &mut [u8]) -> usize {
        self.sockets.get_mut::<udp::Socket>(self.handle).recv_slice(out).map_or(0, |it| it.0)
    }

    fn join(&mut self, v6: bool, count: usize) {
        (0..count).for_each(|i| self.iface.join_multicast_group(group(v6, i)).unwrap());
        for ms in 0..10_000 {
            self.poll(Instant::from_millis(ms));
            self.port.sent = 0;
        }
    }

    /// The frame of a datagram.
    fn frame(&mut self, to: IpAddress, bytes: &[u8]) -> Vec<u8> {
        self.send(to, bytes);
        self.poll(LATER);
        assert_eq!(self.port.sent, 1);
        self.port.sent = 0;
        self.port.to[0][..self.port.len_to[0]].to_vec()
    }
}

/// Ends the borrow of both ports, and passes the frames.
fn pass(from: &mut Host, to: &mut Host) {
    from.port.pass(&mut to.port);
}

fn one(kind: &str, v6: bool, len: usize, count: usize) -> [u64; 2] {
    let (mut client, mut server) = (Host::new(v6, 1), Host::new(v6, 2));
    server.join(v6, count);
    client.join(v6, 0); // It reports a group of its own over IPv6.
    let mut bytes = vec![7; len];
    if kind == "flow" {
        let mut all: Vec<u64> = (0..21)
            .map(|_| {
                let start = Clock::now();
                for n in 0..2_000 {
                    let to = group(v6, n % count);
                    (0..64).for_each(|_| client.send(to, &bytes));
                    client.poll(LATER);
                    pass(&mut client, &mut server);
                    server.poll(LATER);
                    (0..64).for_each(|_| assert_eq!(server.take(&mut bytes), len));
                }
                128_000_000_000 / start.elapsed().as_nanos() as u64
            })
            .collect();
        all.sort_unstable();
        return [all[all.len() / 2], all[0]];
    }
    // Each asks for the other's address.
    for side in [1, 2] {
        let to = own(v6, 3 - side);
        if side == 1 { client.send(to, &bytes) } else { server.send(to, &bytes) }
        for _ in 0..4 {
            client.poll(LATER);
            pass(&mut client, &mut server);
            server.poll(LATER);
            pass(&mut server, &mut client);
        }
        client.take(&mut bytes);
        server.take(&mut bytes);
    }
    client.port.sent = 0;
    let frames: Vec<Vec<u8>> = match kind {
        "unicast" => vec![client.frame(own(v6, 2), &bytes)],
        "stranger" => (0..count).map(|i| client.frame(group(v6, 5000 + i), &bytes)).collect(),
        _ => (0..count).map(|i| client.frame(group(v6, i), &bytes)).collect(),
    };
    let mut all = vec![];
    for _ in 0..2 {
        all.clear();
        for n in 0..SAMPLES {
            server.port.put(&frames[n % frames.len()]);
            let start = Clock::now();
            let mut got = len;
            if kind != "clock" {
                black_box(server.iface.poll_ingress_single(LATER, &mut server.port, &mut server.sockets));
            }
            if matches!(kind, "receive" | "unicast") {
                got = server.take(&mut bytes);
            }
            black_box(&bytes);
            all.push(start.elapsed().as_nanos() as u64);
            assert_eq!(got, len);
            server.port.sent = 0;
        }
    }
    all.sort_unstable();
    [all[SAMPLES / 2] * 1000, all[SAMPLES / 100 * 99] * 1000]
}

/// The median over the rounds of both numbers.
fn sum_up(mut all: Vec<[f64; 2]>) -> [f64; 2] {
    [0, 1].map(|i| {
        all.sort_by(|a, b| a[i].total_cmp(&b[i]));
        all[all.len() / 2][i]
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|it| it == "one") {
        let n = |i: usize| args[i].parse::<usize>().unwrap();
        let [a, b] = one(&args[1], n(2) == 6, n(3), n(4));
        return println!("{a} {b}");
    }
    if args.first().is_some_and(|it| it == "test") {
        return groups::run();
    }
    if args.first().is_some_and(|it| it == "attacks") {
        return groups::attacks::run(args.get(1).map_or("", |it| it));
    }
    let part = args.first().map_or("", |it| it);
    let ours = std::env::var("RATTLE_GROUPS").expect("RATTLE_GROUPS names our program");
    let run = |is_ours: bool, kind: &str, numbers: [usize; 3]| {
        let mut program = std::process::Command::new(if is_ours { ours.clone().into() } else { std::env::current_exe().unwrap() });
        if !is_ours {
            program.arg("one");
        }
        let output = program.arg(kind).args(numbers.map(|n| n.to_string())).output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let both: Vec<f64> = text.split_whitespace().map(|it| it.parse::<f64>().unwrap_or_else(|_| panic!("{text}")) / 1e3).collect();
        [both[0], both[1]]
    };
    println!("{:46} {:>15} {:>15}", "", "smoltcp 0.14.0", "ours");
    println!("{:46} {:>7} {:>7} {:>7} {:>7}", "ns, or million/s for flow", "median", "p99", "median", "p99");
    let mut rows = vec![];
    for v6 in [4, 6] {
        // smoltcp needs a place in its table for the group that neighbor discovery uses.
        let many = if v6 == 6 { 1023 } else { 1024 };
        rows.push(("clock", [v6, 18, 1]));
        for kind in ["receive", "flow"] {
            rows.extend([18, 64, 256, 1400].map(|len| (kind, [v6, len, 1])));
            rows.extend([16, 256, many].map(|count| (kind, [v6, 18, count])));
        }
        rows.extend([1, 16, 256, many].map(|count| ("stranger", [v6, 18, count])));
        rows.extend(["unicast", "link"].map(|kind| (kind, [v6, 18, 1])));
        rows.push(("unicast", [v6, 18, many]));
    }
    for (kind, numbers) in rows {
        let [v6, len, count] = numbers;
        let name = format!("IPv{v6} {kind}, {len} bytes, {count} groups");
        if !name.contains(part) {
            continue;
        }
        let (mut a, mut b) = (vec![], vec![]);
        for _ in 0..5 {
            // smoltcp has one station only, so `link` is ours alone.
            a.push(run(false, if kind == "link" { "unicast" } else { kind }, numbers));
            b.push(run(true, kind, numbers));
        }
        let ([a, c], [b, d]) = (sum_up(a), sum_up(b));
        println!("{name:46} {a:7.1} {c:7.1} {b:7.1} {d:7.1}");
    }
}
