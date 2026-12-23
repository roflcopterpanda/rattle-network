// SPDX-License-Identifier: MIT

//! Compares the wire crate, as Rattle compiles it, with smoltcp: `../tools/compare.sh [test|bench|loss|backoff]`,
//! where loss is the goodput over a network that loses segments, in simulated time.
//!
//! RATTLE_SO is the shared object with Rattle's code. With SMOLTCP set to a checkout of smoltcp, the tests also
//! take the packets of its fuzzer's corpus.

mod buffers;
mod endpoint;
mod smoltcp_checksum;
mod state;
mod tcp;
mod timer;
mod transport;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr};
use std::ffi::{CString, c_char, c_int, c_void};
use std::{hint::black_box, mem::transmute, time::Instant};

/// In order: header_len, traffic_class, total_len, identification, dont_fragment, more_fragments,
/// fragment_offset, ttl, protocol, source and destination.
type Fields = [u32; 11];
type Sum = unsafe extern "C" fn(*const u8, usize) -> u16;
type CopySum = unsafe extern "C" fn(*mut u8, *const u8, usize) -> u16;
type Join = unsafe extern "C" fn(u16, usize, u16) -> u16;
type Parse = unsafe extern "C" fn(*const u8, usize, *mut Fields) -> bool;
type Emit = unsafe extern "C" fn(*const Fields, *mut [u8; 20]);

/// Both sides are called through such pointers, so that neither is inlined.
#[derive(Clone, Copy)]
struct Stack {
    sum: Sum,
    parse: Parse,
    emit: Emit,
}

impl Stack {
    fn sum(&self, bytes: &[u8]) -> u16 {
        unsafe { (self.sum)(bytes.as_ptr(), bytes.len()) }
    }
    fn parse(&self, packet: &[u8]) -> Option<Fields> {
        let mut fields = [0; 11];
        unsafe { (self.parse)(packet.as_ptr(), packet.len(), &mut fields) }.then_some(fields)
    }
    fn emit(&self, fields: &Fields) -> [u8; 20] {
        let mut header = [0; 20];
        unsafe { (self.emit)(fields, &mut header) };
        header
    }
}

unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}

/// Where Rattle's shared object has a function.
fn rattle_function(name: &str) -> *mut c_void {
    let path = CString::new(std::env::var("RATTLE_SO").expect("RATTLE_SO")).unwrap();
    let library = unsafe { dlopen(path.as_ptr(), 2) };
    assert!(!library.is_null(), "cannot load {path:?}");
    let name = CString::new(name).unwrap();
    let found = unsafe { dlsym(library, name.as_ptr()) };
    assert!(!found.is_null(), "no {name:?}");
    found
}

/// Rattle's stack, and a function that does nothing.
fn rattle() -> (Stack, Sum) {
    let find = rattle_function;
    unsafe {
        let stack = Stack {
            sum: transmute::<*mut c_void, Sum>(find("rattle_sum")),
            parse: transmute::<*mut c_void, Parse>(find("rattle_parse")),
            emit: transmute::<*mut c_void, Emit>(find("rattle_emit")),
        };
        (stack, transmute::<*mut c_void, Sum>(find("rattle_nothing")))
    }
}

unsafe extern "C" fn smoltcp_sum(start: *const u8, len: usize) -> u16 {
    smoltcp_checksum::data(unsafe { std::slice::from_raw_parts(start, len) })
}

unsafe extern "C" fn smoltcp_parse(start: *const u8, len: usize, fields: *mut Fields) -> bool {
    let packet = unsafe { std::slice::from_raw_parts(start, len) };
    let Ok(p) = Ipv4Packet::new_checked(packet) else { return false };
    // `new_checked` leaves these to `Ipv4Repr::parse`, which keeps fewer fields.
    if p.version() != 4 || p.header_len() < 20 || !p.verify_checksum() {
        return false;
    }
    unsafe {
        *fields = [
            p.header_len() as u32,
            (p.dscp() * 4 + p.ecn()) as u32,
            p.total_len() as u32,
            p.ident() as u32,
            p.dont_frag() as u32,
            p.more_frags() as u32,
            p.frag_offset() as u32 / 8,
            p.hop_limit() as u32,
            u8::from(p.next_header()) as u32,
            p.src_addr().to_bits(),
            p.dst_addr().to_bits(),
        ];
    }
    true
}

/// By `Ipv4Repr`, which has no fields for the identification, fragments, options or traffic class.
unsafe extern "C" fn smoltcp_emit(fields: *const Fields, header: *mut [u8; 20]) {
    let (f, header) = unsafe { (&*fields, &mut *header) };
    let repr = Ipv4Repr {
        src_addr: Ipv4Address::from_bits(f[9]),
        dst_addr: Ipv4Address::from_bits(f[10]),
        next_header: IpProtocol::from(f[8] as u8),
        payload_len: f[2] as usize - 20,
        hop_limit: f[7] as u8,
    };
    repr.emit(&mut Ipv4Packet::new_unchecked(&mut header[..]), &ChecksumCapabilities::default());
}

const SMOLTCP: Stack = Stack { sum: smoltcp_sum, parse: smoltcp_parse, emit: smoltcp_emit };

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

/// RFC 1071 as it is written, with each carry folded in at once.
fn by_definition(bytes: &[u8]) -> u16 {
    bytes.chunks(2).fold(0u32, |sum, c| {
        let sum = sum + (c[0] as u32) * 256 + *c.get(1).unwrap_or(&0) as u32;
        sum % 65536 + sum / 65536
    }) as u16
}

fn same_sums(ours: &Stack, bytes: &[u8]) {
    let expected = by_definition(bytes);
    assert_eq!(ours.sum(bytes), expected, "sum of {bytes:x?}");
}

/// Copies in two parts, as a ring gives a segment's text.
fn copies_and_sums(copy: CopySum, join: Join, bytes: &[u8], split: usize) {
    let (first, second) = bytes.split_at(split);
    let mut out = vec![0xee; bytes.len() + 2];
    let sums = [(1, first), (1 + split, second)].map(|(at, part)| {
        let sum = unsafe { copy(out[at..].as_mut_ptr(), part.as_ptr(), part.len()) };
        assert_eq!(sum, by_definition(part), "sum of {part:x?}");
        sum
    });
    assert_eq!(out[1..=bytes.len()], *bytes);
    assert_eq!((out[0], out[bytes.len() + 1]), (0xee, 0xee));
    assert_eq!(unsafe { join(sums[0], split, sums[1]) }, by_definition(bytes), "{split} of {bytes:x?}");
}

/// Both read the packet the same or both refuse it. Gives whether they read it.
fn same_header(ours: &Stack, packet: &[u8]) -> bool {
    let read = ours.parse(packet);
    assert_eq!(read, SMOLTCP.parse(packet), "{packet:x?}");
    let Some(mut fields) = read else { return false };

    // Without its options, the header comes back from what `emit` writes.
    fields[0] = 20;
    let mut written = ours.emit(&fields).to_vec();
    written.resize(fields[2] as usize, 0);
    assert_eq!(ours.parse(&written), Some(fields));
    true
}

fn test() {
    let (ours, _) = rattle();
    let (copy, join) = unsafe {
        (transmute::<*mut c_void, CopySum>(rattle_function("rattle_copy")), transmute::<*mut c_void, Join>(rattle_function("rattle_join")))
    };
    let mut random = Random(0x1234_5678_9abc);
    let mut bytes = vec![0; 66_000];
    for round in 0..60 {
        for byte in &mut bytes {
            *byte = match round % 3 { 0 => random.next() as u8, 1 => 255, _ => random.next() as u8 & 1 };
        }
        for len in 0..600 {
            let start = random.below(64);
            same_sums(&ours, &bytes[start..start + len]);
            copies_and_sums(copy, join, &bytes[start..start + len], random.below(len + 1));
        }
        copies_and_sums(copy, join, &bytes, random.below(bytes.len() + 1));
        same_sums(&ours, &bytes[..60_000 + random.below(6000)]);
    }

    let (mut read, mut refused) = (0, 0);
    for round in 0..1_000_000 {
        let header_len = 20 + 4 * random.below(11);
        let total_len = header_len + random.below(30);
        let mut packet: Vec<u8> = (0..total_len + random.below(5)).map(|_| random.next() as u8).collect();
        packet[0] = 0x40 + header_len as u8 / 4;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[10..12].fill(0);
        let sum = !by_definition(&packet[..header_len]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        // Cut some packets short before choosing a byte to change.
        if round % 7 == 0 {
            packet.truncate(random.below(packet.len()));
        }
        if round % 2 == 0 && !packet.is_empty() {
            let at = random.below(packet.len());
            packet[at] ^= 1 + random.below(255) as u8;
        }
        if same_header(&ours, &packet) { read += 1 } else { refused += 1 }
    }
    println!("random packets: both read {read} and refused {refused}");

    if let Some(smoltcp) = std::env::var_os("SMOLTCP") {
        let (mut files, mut read) = (0, 0);
        for file in std::fs::read_dir(std::path::Path::new(&smoltcp).join("fuzz/corpus/packet_parser")).unwrap() {
            let frame = std::fs::read(file.unwrap().path()).unwrap();
            files += 1;
            for start in 0..frame.len() {
                same_sums(&ours, &frame[start..]);
                read += same_header(&ours, &frame[start..]) as u32;
            }
        }
        println!("smoltcp's corpus: {files} files, {read} IPv4 headers");
    }
}

/// The best of several runs, in nanoseconds a call. Other work on the machine only makes a run slower.
fn time(calls: usize, mut call: impl FnMut()) -> f64 {
    let runs = (0..25).map(|_| {
        let start = Instant::now();
        (0..calls).for_each(|_| call());
        start.elapsed().as_nanos() as f64 / calls as f64
    });
    runs.fold(f64::MAX, f64::min)
}

fn bench() {
    let (ours, nothing) = rattle();
    let nothing = Stack { sum: nothing, ..ours };
    let mut random = Random(99);
    println!("{:24} {:>8} {:>8}   ns a call", "", "ours", "smoltcp");
    let empty = time(200_000, || { black_box(black_box(&nothing).sum(black_box(&[]))); });
    println!("{:24} {empty:8.1}   in each of ours, for entering Rattle from C", "an empty call");
    for len in [20, 64, 256, 576, 1460, 9000, 65535] {
        let bytes: Vec<u8> = (0..len).map(|_| random.next() as u8).collect();
        let took = |stack: &Stack| time(10_000_000 / (len + 50), || {
            black_box(black_box(stack).sum(black_box(&bytes)));
        });
        println!("{:24} {:8.1} {:8.1}", format!("checksum, {len} bytes"), took(&ours), took(&SMOLTCP));
    }

    // The header of smoltcp's own `bench_emit_ipv4`.
    let fields = [20, 0, 120, 0, 1, 0, 0, 64, 6, 0xc0a8_0101, 0xc0a8_0102];
    let mut packet = ours.emit(&fields).to_vec();
    assert_eq!(packet, SMOLTCP.emit(&fields));
    packet.resize(120, 0xa5);
    let took = |stack: &Stack| time(200_000, || { black_box(black_box(stack).parse(black_box(&packet))); });
    println!("{:24} {:8.1} {:8.1}", "IPv4 parse", took(&ours), took(&SMOLTCP));
    let took = |stack: &Stack| time(200_000, || { black_box(black_box(stack).emit(black_box(&fields))); });
    println!("{:24} {:8.1} {:8.1}", "IPv4 emit", took(&ours), took(&SMOLTCP));
}

fn main() {
    let what = std::env::args().nth(1);
    if what.as_deref() == Some("attacks") {
        return endpoint::attacks::show(std::env::args().nth(2).as_deref());
    }
    if what.as_deref() == Some("backoff") {
        return endpoint::backoff::table();
    }
    if what.as_deref() == Some("loss") {
        return endpoint::loss();
    }
    if what.as_deref() != Some("bench") {
        test();
        transport::test();
        tcp::test();
        buffers::test();
        endpoint::test();
        state::test();
        timer::test();
    }
    if what.as_deref() != Some("test") {
        bench();
        transport::bench();
        tcp::bench();
        state::bench();
        timer::bench();
    }
}
