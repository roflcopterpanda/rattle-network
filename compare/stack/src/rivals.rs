// SPDX-License-Identifier: MIT

//! More rivals than smoltcp: fastcp, its fork, and Linux (`linux.rs`). All run in processes of their own, in turns.
//! `tools/compare.sh rivals` runs it.

use super::{Case, ROUNDS, mix, sum_up, tcp};
use std::process::Command;

/// A bulk flow should raise its share of a pass, says fastcp's documentation. The default is 4 segments.
#[cfg(feature = "fastcp")]
pub fn tune(socket: &mut tcp::Socket) {
    socket.set_dispatch_burst_limit(64);
    #[cfg(feature = "fastcp-borrows")]
    borrows::callbacks(socket);
}
#[cfg(not(feature = "fastcp"))]
pub fn tune(_: &mut tcp::Socket) {}

#[cfg(feature = "fastcp-borrows")]
pub use borrows::{borrow, take};

/// fastcp's way for a driver with bursts, such as DPDK's: a socket keeps a pointer to the segment's text, and the packet is free
/// when the application has taken it.
#[cfg(feature = "fastcp-borrows")]
mod borrows {
    use crate::{Port, Wire, tcp};
    use smoltcp::iface::{Interface, SocketSet};
    use smoltcp::socket::tcp::OpaqueFrameHandle;
    use smoltcp::time::Instant;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    const BURST: usize = 32;
    static IS_KEPT: [[AtomicBool; 256]; 2] = [const { [const { AtomicBool::new(false) }; 256] }; 2];

    fn flag(handle: OpaqueFrameHandle) -> &'static AtomicBool {
        let bytes = handle.as_bytes();
        &IS_KEPT[bytes[0] as usize][bytes[1] as usize]
    }

    fn free(wire: &mut Wire, side: usize) {
        while wire.borrowed > 0 && !IS_KEPT[side][wire.first].load(Relaxed) {
            wire.first = (wire.first + 1) % wire.packets.len();
            wire.count -= 1;
            wire.borrowed -= 1;
        }
    }

    /// What `Interface::poll` does, but for the received segments.
    #[inline(always)]
    pub fn borrow(iface: &mut Interface, sockets: &mut SocketSet<'static>, now: Instant, side: usize, from: &mut Wire, to: &mut Wire, mtu: usize) {
        free(to, 1 - side);
        iface.poll_maintenance(now);
        // The device is only for sending here, so it has nothing to receive.
        let mut nothing = Wire { packets: vec![], lens: vec![], first: 0, count: 0, borrowed: 0 };
        while from.borrowed < from.count {
            let count = (from.count - from.borrowed).min(BURST);
            let mut burst = [(&[][..], OpaqueFrameHandle::from_bytes([0; 16])); BURST];
            for (k, it) in burst[..count].iter_mut().enumerate() {
                let at = (from.first + from.borrowed + k) % from.packets.len();
                let mut name = [0; 16];
                (name[0], name[1]) = (side as u8, at as u8);
                *it = (&from.packets[at][..from.lens[at]], OpaqueFrameHandle::from_bytes(name));
            }
            iface.poll_ingress_batch_zero_copy(now, &mut Port { from: &mut nothing, to, mtu }, sockets, &burst[..count]);
            from.borrowed += count;
        }
        free(from, side);
        while iface.poll_egress(now, &mut Port { from: &mut nothing, to, mtu }, sockets) != smoltcp::iface::PollResult::None {}
    }

    /// The application copies the text out of the packets, segment by segment.
    #[inline(always)]
    pub fn take(socket: &mut tcp::Socket, out: &mut [u8]) -> usize {
        let mut at = 0;
        socket.recv_zero_copy(|text| match out.get_mut(at..at + text.len()) {
            Some(room) => {
                room.copy_from_slice(text);
                at += text.len();
                text.len()
            }
            None => 0,
        })
        .unwrap()
    }

    pub fn callbacks(socket: &mut tcp::Socket) {
        socket.set_zero_copy_retain_fn(|handle| flag(handle).store(true, Relaxed));
        socket.set_zero_copy_release_fn(|handle| flag(handle).store(false, Relaxed));
    }
}
/// What this program has no numbers for: a message of mixed traffic may come in two segments, or two in one, and
/// `recv_zero_copy` gives whole segments only. Datagrams are never borrowed.
fn is_left_out(kind: &str) -> bool {
    cfg!(feature = "fastcp-borrows") && kind != "bulk" && kind != "tcp"
}

pub fn answer(case: Case) {
    if is_left_out(case.kind) { println!("-") } else { println!("{}", (case.smoltcp() * 1e3) as u64) }
}

/// A column of the table: a program that takes a case, as `one` does.
struct Rival {
    name: String,
    /// The kinds of cases that it has, or none for all.
    kinds: Vec<String>,
    command: Vec<String>,
}

impl Rival {
    fn read(line: &str) -> Option<Rival> {
        let words = |text: &str| text.split_whitespace().map(String::from).collect();
        let (name, command) = line.split_once('=')?;
        let (name, kinds) = name.split_once(':').unwrap_or((name, ""));
        Some(Rival { name: name.into(), kinds: words(kinds), command: words(command) })
    }

    /// Nothing if it can't do the case.
    fn run(&self, case: Case) -> Option<f64> {
        if !self.kinds.is_empty() && !self.kinds.iter().any(|it| it == case.kind) {
            return None;
        }
        case.print(Command::new(&self.command[0]).args(&self.command[1..])).trim().parse::<f64>().ok().map(|n| n / 1e3)
    }
}

/// `RATTLE_RIVALS` has a column in each line, as `NAME=PROGRAM ARGUMENT...`, or `NAME:KIND...=PROGRAM ARGUMENT...` if the program has
/// only some kinds. An argument picks the rows whose names have it. With `RATTLE_RAW` every single number goes to that file too.
pub fn table(part: &str) {
    let all: Vec<Rival> = std::env::var("RATTLE_RIVALS")
        .expect("RATTLE_RIVALS")
        .lines()
        .filter_map(Rival::read)
        .collect();
    let rounds = std::env::var("ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(ROUNDS);
    print!("{:44}", format!("IPv4, best and median of {rounds} rounds"));
    all.iter().for_each(|it| print!(" {:>17}", it.name));
    println!();
    let mut raw = std::env::var("RATTLE_RAW").ok().map(|path| std::fs::File::options().append(true).create(true).open(path).unwrap());
    for (name, case) in rows() {
        if !name.contains(part) {
            continue;
        }
        let mut got = vec![vec![]; all.len()];
        for round in 0..rounds {
            for k in 0..all.len() {
                // Another one begins in each round.
                let k = (k + round) % all.len();
                let Some(n) = all[k].run(case) else { continue };
                got[k].push(n);
                if let Some(file) = &mut raw {
                    use std::io::Write;
                    writeln!(file, "{name}\t{}\t{round}\t{n}", all[k].name).unwrap();
                }
            }
        }
        print!("{name:44}");
        for all in got {
            print!(" {:>17}", if all.len() < rounds { "-".into() } else { sum_up(all, case.is_rate()) });
        }
        println!();
    }
}

fn sockets(count: usize) -> String {
    if count == 1 { "1 socket".into() } else { format!("{count} sockets") }
}

fn rows() -> Vec<(String, Case)> {
    let mut all = vec![];
    for (mtu, buffer) in [(1500, 65536), (1500, 1 << 20), (9000, 1 << 20), (65535, 1 << 20)] {
        let case = Case { kind: "bulk", v6: false, mtu, buffer, len: 0, count: 1 };
        all.push((format!("TCP, MTU {mtu}, {} KiB, Gbit/s", buffer >> 10), case));
    }
    // fastcp's table has places for 64 connections, so these are its best case and the next.
    for count in [1, 64, 256] {
        let tcp = Case { kind: "tcp", v6: false, mtu: 1500, buffer: if count == 1 { 65536 } else { 16384 }, len: 64, count };
        all.push((format!("TCP round trip, 64 bytes, {}, ns", sockets(count)), tcp));
    }
    for count in [64, 256] {
        let tcp = Case { kind: "bulk", v6: false, mtu: 1500, buffer: 16384, len: 64, count };
        all.push((format!("TCP, MTU 1500, 16 KiB, {}, Gbit/s", sockets(count)), tcp));
    }
    for count in [1, 256] {
        let udp = Case { kind: "udp", v6: false, mtu: 1500, buffer: 1 << 18, len: 18, count };
        all.push((format!("UDP round trip, 18 bytes, {}, ns", sockets(count)), udp));
        all.push((format!("UDP one way, 18 bytes, {}, million/s", sockets(count)), Case { kind: "rate", ..udp }));
    }
    for count in [64, 1000] {
        let case = Case { kind: "open", v6: false, mtu: 1500, buffer: 4096, len: 64, count };
        all.push((format!("opening each of {count} connections, ns"), case));
    }
    for (kind, name, counts) in [("mix", "TCP", &[1, 64, 256, 1000, 10_000][..]), ("mix-udp", "UDP", &[1, 256]), ("mix-both", "TCP and UDP", &[1, 256])] {
        for &count in counts {
            let case = Case { kind, v6: false, mtu: 1500, buffer: mix::buffer(count), len: mix::SEED, count };
            all.push((format!("{name}, mixed, {}, ns a message", sockets(count)), case));
        }
    }
    all
}
