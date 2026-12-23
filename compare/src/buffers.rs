// SPDX-License-Identifier: MIT

//! TCP's buffers against smoltcp's `RingBuffer` and `Assembler`, put together as its TCP socket does.
//!
//! The scenarios and their numbers are from the tests in smoltcp's `src/storage/{assembler,ring_buffer}.rs` (0BSD).

use crate::{Random, by_definition, rattle_function};
use smoltcp::storage::{Assembler, RingBuffer};
use std::ffi::c_void;
use std::mem::transmute_copy;

/// `next`, `len`, the window, and `at` and `len` of each run.
type State = [u32; 35];

/// Enough for either of our structs.
type Memory = [u64; 32];

fn find<F: Copy>(name: &str) -> F {
    let found = rattle_function(name);
    assert_eq!(size_of::<F>(), size_of::<*mut c_void>());
    unsafe { transmute_copy(&found) }
}

#[derive(Clone, Copy)]
struct Functions {
    receive_new: unsafe extern "C" fn(*mut Memory, u32),
    store: unsafe extern "C" fn(*mut Memory, *mut u8, usize, u32, *const u8, usize) -> u32,
    read: unsafe extern "C" fn(*mut Memory, *const u8, usize, *mut u8, usize) -> usize,
    receive_state: unsafe extern "C" fn(*const Memory, usize, *mut State),
    readable: unsafe extern "C" fn(*const Memory, *const u8, usize, *mut u8) -> usize,
    send_new: unsafe extern "C" fn(*mut Memory, u32),
    write: unsafe extern "C" fn(*mut Memory, *mut u8, usize, *const u8, usize) -> usize,
    segment: unsafe extern "C" fn(*const Memory, *const u8, usize, u32, *mut u8, usize, bool) -> u16,
    advance: unsafe extern "C" fn(*mut Memory, u32),
    acknowledge: unsafe extern "C" fn(*mut Memory, usize, u32) -> u32,
    send_state: unsafe extern "C" fn(*const Memory, *mut [u32; 3]),
}

impl Functions {
    fn load() -> Functions {
        Functions {
            receive_new: find("rattle_receive_new"),
            store: find("rattle_receive_store"),
            read: find("rattle_receive_read"),
            receive_state: find("rattle_receive_state"),
            readable: find("rattle_receive_readable"),
            send_new: find("rattle_send_new"),
            write: find("rattle_send_write"),
            segment: find("rattle_send_segment"),
            advance: find("rattle_send_advance"),
            acknowledge: find("rattle_send_acknowledge"),
            send_state: find("rattle_send_state"),
        }
    }
}

struct Receive {
    f: Functions,
    state: Memory,
    ring: Vec<u8>,
}

impl Receive {
    fn new(f: Functions, size: usize, next: u32) -> Receive {
        let mut state = [0; 32];
        unsafe { (f.receive_new)(&mut state, next) };
        Receive { f, state, ring: vec![b'.'; size] }
    }
    fn store(&mut self, seq: u32, text: &[u8]) -> usize {
        assert!(text.len() <= 65535);
        unsafe {
            (self.f.store)(&mut self.state, self.ring.as_mut_ptr(), self.ring.len(), seq, text.as_ptr(), text.len()) as usize
        }
    }
    fn read(&mut self, out: &mut [u8]) -> usize {
        unsafe { (self.f.read)(&mut self.state, self.ring.as_ptr(), self.ring.len(), out.as_mut_ptr(), out.len()) }
    }
    fn state(&self) -> State {
        let mut state = [0; 35];
        unsafe { (self.f.receive_state)(&self.state, self.ring.len(), &mut state) };
        state
    }
    fn readable(&self) -> Vec<u8> {
        let mut out = vec![0; self.state()[1] as usize];
        unsafe { (self.f.readable)(&self.state, self.ring.as_ptr(), self.ring.len(), out.as_mut_ptr()) };
        out
    }
    /// The start and end of each run in use, in order.
    fn runs(&self) -> Vec<(usize, usize)> {
        let state = self.state();
        let runs = state[3..].chunks(2).map(|run| (run[0] as usize, (run[0] + run[1]) as usize));
        let mut runs: Vec<_> = runs.filter(|(start, end)| start < end).collect();
        runs.sort();
        runs
    }
}

struct Send {
    f: Functions,
    state: Memory,
    ring: Vec<u8>,
}

impl Send {
    fn new(f: Functions, size: usize, first: u32) -> Send {
        let mut state = [0; 32];
        unsafe { (f.send_new)(&mut state, first) };
        Send { f, state, ring: vec![b'.'; size] }
    }
    fn write(&mut self, text: &[u8]) -> usize {
        unsafe { (self.f.write)(&mut self.state, self.ring.as_mut_ptr(), self.ring.len(), text.as_ptr(), text.len()) }
    }
    fn segment(&self, offset: usize, len: usize, copies: bool) -> Vec<u8> {
        assert!(offset + len <= self.state()[1] as usize);
        let mut out = vec![0; len];
        let (ring, size) = (self.ring.as_ptr(), self.ring.len());
        let sum = unsafe { (self.f.segment)(&self.state, ring, size, offset as u32, out.as_mut_ptr(), len, copies) };
        assert_eq!(sum, by_definition(&out));
        out
    }
    fn advance(&mut self, count: usize) {
        unsafe { (self.f.advance)(&mut self.state, count as u32) }
    }
    fn acknowledge(&mut self, ack: u32) -> usize {
        unsafe { (self.f.acknowledge)(&mut self.state, self.ring.len(), ack) as usize }
    }
    fn state(&self) -> [u32; 3] {
        let mut state = [0; 3];
        unsafe { (self.f.send_state)(&self.state, &mut state) };
        state
    }
}

/// The byte at a position of the stream.
fn byte(position: u64) -> u8 {
    (position.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

fn stream(start: u64, len: usize) -> Vec<u8> {
    (start..start + len as u64).map(byte).collect()
}

/// Segments by offset and length, then how much is in order, and each run's start and end.
type Scenario = (&'static [(u32, usize)], usize, &'static [(usize, usize)]);

const SCENARIOS: [Scenario; 25] = [
    // test_new, test_empty_*
    (&[], 0, &[]),
    (&[(0, 16)], 16, &[]),
    (&[(0, 4)], 4, &[]),
    (&[(12, 4)], 0, &[(12, 16)]),
    (&[(4, 8)], 0, &[(4, 12)]),
    // test_partial_*
    (&[(4, 8), (0, 4)], 12, &[]),
    (&[(4, 8), (12, 4)], 0, &[(4, 16)]),
    (&[(4, 8), (0, 8)], 12, &[]),
    (&[(4, 8), (2, 6)], 0, &[(2, 12)]),
    (&[(4, 8), (8, 8)], 0, &[(4, 16)]),
    (&[(4, 8), (10, 4)], 0, &[(4, 14)]),
    (&[(4, 8), (0, 16)], 16, &[]),
    (&[(4, 8), (2, 12)], 0, &[(2, 14)]),
    // test_boundary_case_remove_front
    (&[(10, 3), (20, 3), (30, 3), (40, 3), (0, 2)], 2, &[(8, 11), (18, 21), (28, 31), (38, 41)]),
    // test_shrink_next_hole, test_join_*
    (&[(100, 10), (50, 10), (40, 30)], 0, &[(40, 70), (100, 110)]),
    (&[(10, 10), (50, 10), (15, 40)], 0, &[(10, 60)]),
    (&[(50, 10), (10, 10), (15, 40)], 0, &[(10, 60)]),
    (&[(50, 10), (10, 10), (15, 60)], 0, &[(10, 75)]),
    // test_iter_*_split
    (&[(2, 6), (12, 1)], 0, &[(2, 8), (12, 13)]),
    (&[(2, 6), (10, 1), (13, 2)], 0, &[(2, 8), (10, 11), (13, 15)]),
    // test_issue_694
    (&[(2, 1), (0, 1)], 1, &[(1, 2)]),
    // test_add_then_remove_front*
    (&[(50, 10), (10, 10)], 0, &[(10, 20), (50, 60)]),
    (&[(50, 10), (0, 10)], 10, &[(40, 50)]),
    (&[(50, 10), (0, 50)], 60, &[]),
    // Ours: two runs come into reach, the second only by the first, and in the other order of their slots.
    (&[(30, 10), (20, 10), (60, 5), (0, 20)], 40, &[(20, 25)]),
];

fn scenarios(f: Functions) {
    for (segments, len, runs) in SCENARIOS {
        for next in [1000, u32::MAX - 20] {
            let mut receive = Receive::new(f, 128, next);
            for (offset, len) in segments {
                receive.store(next.wrapping_add(*offset), &stream(*offset as u64, *len));
            }
            assert_eq!(receive.state()[..3], [next.wrapping_add(len as u32), len as u32, 128 - len as u32], "{segments:?}");
            assert_eq!(receive.runs(), runs, "{segments:?}");
            assert_eq!(receive.readable(), stream(0, len));
        }
    }

    // test_rejected_add_keeps_state, with 16 runs
    let mut receive = Receive::new(f, 128, 7);
    let runs: Vec<_> = (1..17).map(|k| (6 * k, 6 * k + 3)).collect();
    runs.iter().for_each(|&(from, _)| { receive.store(7 + from as u32, &stream(from as u64, 3)); });
    assert_eq!(receive.runs(), runs);
    receive.store(8, &stream(1, 3));
    assert_eq!(receive.runs(), runs);

    // test_buffer_enqueue_slice and test_buffer_dequeue_slice, for both buffers
    let mut receive = Receive::new(f, 12, 7);
    let mut send = Send::new(f, 12, 7);
    assert_eq!((receive.store(7, b"abcdefgh"), send.write(b"abcdefgh")), (8, 8));
    assert_eq!((&receive.ring[..], &send.ring[..]), (&b"abcdefgh...."[..], &b"abcdefgh...."[..]));
    let mut out = [0; 4];
    assert_eq!(receive.read(&mut out), 4);
    send.advance(8);
    assert_eq!((&out, send.acknowledge(11)), (b"abcd", 4));
    assert_eq!((receive.store(15, b"ijklabcdZ"), send.write(b"ijklabcdZ")), (8, 8));
    assert_eq!((&receive.ring[..], &send.ring[..]), (&b"abcdefghijkl"[..], &b"abcdefghijkl"[..]));
    assert_eq!((receive.store(23, b"Z"), send.write(b"Z")), (0, 0));
    assert_eq!((receive.readable(), send.segment(0, 12, false)), (b"efghijklabcd".to_vec(), b"efghijklabcd".to_vec()));
    // test_buffer_read_allocated and test_buffer_get_allocated
    assert_eq!(send.segment(6, 5, true), b"klabc");
    assert_eq!(send.segment(4, 4, true), b"ijkl");
    assert_eq!(send.segment(12, 0, true), b"");
    // What wasn't sent can't be acknowledged, and nothing is acknowledged twice.
    assert_eq!((send.acknowledge(16), send.acknowledge(11), send.acknowledge(15), send.state()), (0, 0, 4, [15, 8, 0]));
    // test_buffer_write_wholly
    let mut out = [0; 12];
    assert_eq!((receive.read(&mut out), &out), (12, b"efghijklabcd"));
    assert_eq!(receive.store(23, b"0123456789ab"), 12);
    assert_eq!(receive.readable(), b"0123456789ab");
}

/// Random segments of one stream, some out of order, old or beyond the window. smoltcp gets each as its socket trims it.
fn random_receive(f: Functions, random: &mut Random) -> (usize, usize) {
    let size = 1 + random.below(300);
    let first = if random.below(2) == 0 { u32::MAX - random.below(3000) as u32 } else { random.next() as u32 };
    let mut ours = Receive::new(f, size, first);
    let mut ring = RingBuffer::new(vec![0; size]);
    let mut assembler = Assembler::new();
    let (mut read, mut refused, mut early) = (0, 0, 0);
    for _ in 0..400 {
        let window = size - ring.len();
        let expected = read + ring.len() as u64;
        assert_eq!(ours.state()[..3], [first.wrapping_add(expected as u32), ring.len() as u32, window as u32]);
        if random.below(4) == 0 {
            let mut out = vec![0xee; random.below(size + 10)];
            let count = ours.read(&mut out);
            assert_eq!(count, ring.dequeue_slice(&mut vec![0; out.len()]));
            assert_eq!(out[..count], stream(read, count));
            assert!(out[count..].iter().all(|b| *b == 0xee));
            read += count as u64;
            continue;
        }
        let start = match random.below(3) {
            0 => expected,
            1 => expected + random.below(size + 5) as u64,
            _ => expected.saturating_sub(random.below(40) as u64),
        };
        let limit = if random.below(3) == 0 { size + 11 } else { 12 };
        let len = random.below(limit);
        let more = ours.store(first.wrapping_add(start as u32), &stream(start, len));
        let from = start.max(expected);
        let to = (start + len as u64).min(expected + window as u64);
        let mut theirs = 0;
        if from < to {
            let (offset, len) = ((from - expected) as usize, (to - from) as usize);
            early += (offset > 0) as usize;
            match assembler.add_then_remove_front(offset, len) {
                Err(_) => refused += 1,
                Ok(contiguous) => {
                    assert_eq!(ring.write_unallocated(offset, &stream(from, len)), len);
                    ring.enqueue_unallocated(contiguous);
                    theirs = contiguous;
                }
            }
        }
        assert_eq!(more, theirs);
        assert_eq!(ours.runs(), assembler.iter_data().collect::<Vec<_>>());
        assert_eq!(ours.readable(), stream(read, ring.len()));
    }
    (early, refused)
}

fn random_send(f: Functions, random: &mut Random) {
    let size = 1 + random.below(300);
    let first = if random.below(2) == 0 { u32::MAX - random.below(3000) as u32 } else { random.next() as u32 };
    let mut ours = Send::new(f, size, first);
    let mut ring = RingBuffer::new(vec![0; size]);
    let (mut una, mut sent) = (0, 0);
    for _ in 0..400 {
        let len = ring.len();
        assert_eq!(ours.state(), [first.wrapping_add(una as u32), len as u32, sent as u32]);
        match random.below(4) {
            0 => {
                let text = stream(una + len as u64, random.below(size + 10));
                assert_eq!(ours.write(&text), ring.enqueue_slice(&text));
            }
            1 => {
                let offset = random.below(len + 1);
                let count = random.below(len - offset + 1);
                let mut theirs = vec![0; count];
                assert_eq!(ring.read_allocated(offset, &mut theirs), count);
                for copies in [false, true] {
                    assert_eq!(ours.segment(offset, count, copies), theirs);
                }
                assert_eq!(theirs, stream(una + offset as u64, count));
            }
            2 => {
                let count = random.below(len - sent + 1);
                ours.advance(count);
                sent += count;
            }
            _ => {
                let count = random.below(sent + 20) as i64 - 10;
                let freed = ours.acknowledge(first.wrapping_add((una as i64 + count) as u32));
                let expected = if count > 0 && count <= sent as i64 { count as usize } else { 0 };
                assert_eq!(freed, expected);
                ring.dequeue_allocated(freed);
                (una, sent) = (una + freed as u64, sent - freed);
            }
        }
    }
}

pub fn test() {
    let f = Functions::load();
    scenarios(f);
    let mut random = Random(0x5eed_1e55);
    let (mut early, mut refused) = (0, 0);
    for _ in 0..20_000 {
        let (some, more) = random_receive(f, &mut random);
        (early, refused) = (early + some, refused + more);
        random_send(f, &mut random);
    }
    println!("buffers: {} scenarios, 8000000 random steps each, {early} segments early, {refused} without a slot", SCENARIOS.len());
}
