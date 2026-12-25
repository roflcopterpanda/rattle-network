// SPDX-License-Identifier: MIT

//! Linux's own TCP and UDP in the place of a stack: two network namespaces, joined by a veth pair, whose sockets one thread uses in
//! turn. What a host sends is received in the same system call, by a softirq on the same processor, so nobody sleeps or wakes
//! anybody up, and a time is all the work of both hosts, as it is for the stacks in memory. It also has the system calls, and
//! Ethernet headers. It needs root, `ip` and `ethtool`, and changes nothing outside of its namespaces.

use super::{Case, Clock, Hosts, black_box, mix};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;

const CLONE_NEWNET: i32 = 0x4000_0000;
const RLIMIT_NOFILE: i32 = 7;

unsafe extern "C" {
    fn unshare(flags: i32) -> i32;
    fn setns(descriptor: i32, kind: i32) -> i32;
    fn getrlimit(what: i32, limits: *mut [u64; 2]) -> i32;
    fn setrlimit(what: i32, limits: *const [u64; 2]) -> i32;
    fn getppid() -> i32;
}

fn run(line: &str) {
    let words: Vec<&str> = line.split_whitespace().collect();
    let output = Command::new(words[0]).args(&words[1..]).output().unwrap();
    assert!(output.status.success(), "{line}: {}", String::from_utf8_lossy(&output.stderr));
}

fn sides() -> [File; 2] {
    [1, 2].map(|_| {
        assert_eq!(unsafe { unshare(CLONE_NEWNET) }, 0, "no network namespace: {}", std::io::Error::last_os_error());
        File::open("/proc/thread-self/ns/net").unwrap()
    })
}

fn enter(side: &File) {
    assert_eq!(unsafe { setns(side.as_raw_fd(), CLONE_NEWNET) }, 0);
}

/// `off` has every segment made and summed by itself. `on` is a veth pair as it comes: nothing is summed, and up to 64 KiB
/// pass as one packet.
fn join(sides: &[File; 2], mtu: usize, is_on: bool) {
    // We are in the second one.
    run(&format!("ip link add v1 type veth peer name v0 netns /proc/{}/fd/{}", std::process::id(), sides[0].as_raw_fd()));
    for (i, side) in sides.iter().enumerate() {
        enter(side);
        if !is_on {
            run(&format!("ethtool -K v{i} tso off gso off gro off tx off rx off sg off"));
        }
        // These namespaces' own. Our side and smoltcp's have no timestamps and SACK in this comparison either.
        for (name, value) in [("tcp_timestamps", "0"), ("tcp_sack", "0")] {
            std::fs::write(format!("/proc/sys/net/ipv4/{name}"), value).unwrap();
        }
        run(&format!("ip link set v{i} mtu {mtu}"));
        run(&format!("ip addr add 10.0.0.{}/24 dev v{i}", i + 1));
        run(&format!("ip link set v{i} up"));
    }
}

struct Linux {
    streams: [Vec<TcpStream>; 2],
    sockets: [Vec<UdpSocket>; 2],
    /// Reads give what is there, and else they wait for the whole message.
    is_bulk: bool,
    /// What opening each connection took.
    opened: f64,
}

impl Linux {
    fn new(sides: &[File; 2], case: Case) -> Linux {
        let mut it = Linux { streams: [vec![], vec![]], sockets: [vec![], vec![]], is_bulk: case.kind == "bulk", opened: 0.0 };
        if !matches!(case.kind, "udp" | "rate" | "mix-udp") {
            enter(&sides[1]);
            let listener = TcpListener::bind("10.0.0.2:80").unwrap();
            enter(&sides[0]);
            // The first one also asks for the hardware address.
            let _first = (TcpStream::connect("10.0.0.2:80").unwrap(), listener.accept().unwrap());
            let start = Clock::now();
            for _ in 0..case.count {
                it.streams[0].push(TcpStream::connect("10.0.0.2:80").unwrap());
                it.streams[1].push(listener.accept().unwrap().0);
            }
            it.opened = start.elapsed().as_nanos() as f64 / case.count as f64;
            for stream in it.streams.iter().flatten() {
                stream.set_nodelay(true).unwrap();
                stream.set_nonblocking(true).unwrap();
            }
        }
        if matches!(case.kind, "udp" | "rate" | "mix-udp" | "mix-both") {
            for side in [0, 1] {
                enter(&sides[side]);
                for i in 0..case.count {
                    let socket = UdpSocket::bind(format!("10.0.0.{}:{}", side + 1, 1000 + i)).unwrap();
                    // A connected socket needs no route for each datagram.
                    socket.connect(format!("10.0.0.{}:{}", 2 - side, 1000 + i)).unwrap();
                    socket.set_nonblocking(true).unwrap();
                    it.sockets[side].push(socket);
                }
            }
            for side in [0, 1] {
                it.send(side, 0, b"who has it?");
                it.take(1 - side, 0, &mut [0; 99]);
            }
        }
        it
    }
}

impl Hosts for Linux {
    fn poll(&mut self, _: usize) {}
    #[inline(always)]
    fn write(&mut self, side: usize, i: usize, text: &[u8]) {
        match (&self.streams[side][i]).write(text) {
            Ok(count) => assert!(self.is_bulk || count == text.len()),
            Err(error) => assert!(self.is_bulk && error.kind() == ErrorKind::WouldBlock, "{error}"),
        }
    }
    #[inline(always)]
    fn read(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize {
        let mut got = 0;
        while got < out.len() {
            match (&self.streams[side][i]).read(&mut out[got..]) {
                Ok(0) => panic!("the connection is over"),
                Ok(count) => got += count,
                Err(error) => assert!(error.kind() == ErrorKind::WouldBlock, "{error}"),
            }
            if self.is_bulk {
                break;
            }
        }
        got
    }
    #[inline(always)]
    fn send(&mut self, side: usize, i: usize, text: &[u8]) {
        assert_eq!(self.sockets[side][i].send(text).unwrap(), text.len());
    }
    #[inline(always)]
    fn take(&mut self, side: usize, i: usize, out: &mut [u8]) -> usize {
        loop {
            match self.sockets[side][i].recv(out) {
                Ok(count) => return count,
                Err(error) => assert!(error.kind() == ErrorKind::WouldBlock, "{error}"),
            }
        }
    }
}

/// `linux on|off CASE`. It prints `-` if it may not open so many sockets.
pub fn answer(is_on: bool, case: Case) {
    assert!(!case.v6, "only IPv4");
    if case.kind == "call" {
        return println!("{}", (call() * 1e3) as u64);
    }
    let wanted = 4 * case.count as u64 + 50;
    let mut limits = [0; 2];
    unsafe { getrlimit(RLIMIT_NOFILE, &mut limits) };
    if limits[0] < wanted && unsafe { setrlimit(RLIMIT_NOFILE, &[wanted, wanted.max(limits[1])]) } != 0 {
        eprintln!("{} sockets need a higher limit of open files", case.count);
        return println!("-");
    }
    let sides = sides();
    join(&sides, case.mtu, is_on);
    let linux = Linux::new(&sides, case);
    let result = match case.kind {
        "open" => linux.opened,
        kind if kind.starts_with("mix") => mix::run(linux, case, true),
        _ => case.run(linux),
    };
    println!("{}", (result * 1e3) as u64);
    // Whether the devices did what the column says: packets of the MTU with checksums, or long ones without, and nothing lost.
    if std::env::var("COUNTERS").is_ok() {
        for side in &sides {
            enter(side);
            for line in ["nstat -asz", "ip -s link show type veth", "ethtool -k v0", "ethtool -k v1"] {
                let words: Vec<&str> = line.split(' ').collect();
                let output = Command::new(words[0]).args(&words[1..]).output().unwrap();
                eprintln!("{}", String::from_utf8_lossy(&output.stdout));
            }
        }
    }
}

/// The ns of a system call that does nothing.
fn call() -> f64 {
    let run = || {
        let start = Clock::now();
        (0..100_000).for_each(|_| _ = black_box(unsafe { getppid() }));
        start.elapsed().as_nanos() as f64 / 1e5
    };
    (0..12).map(|_| run()).fold(f64::MAX, f64::min)
}
