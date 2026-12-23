// SPDX-License-Identifier: MIT

//! SYN cookies: what a client that answers in time gets, and what anybody else does.

use super::*;

const KEY: [u64; 2] = [0x0706050403020100, 0x0f0e0d0c0b0a0908];
/// A cookie is good for one of these at least, and for two at most.
const UNIT: u64 = 1 << 26;
/// A time in the middle of an even unit.
const NOW: u64 = 40 * UNIT + UNIT / 2;
const PORTS: (u16, u16) = (49500, 80);
/// The other way round than `PAIR`: the client is first.
const FROM: Pair = [PAIR[1], PAIR[0]];

#[derive(Clone, Copy)]
struct Cookies {
    calls: Calls,
    #[allow(clippy::type_complexity)]
    invite: unsafe extern "C" fn(
        *const Settings, u64, usize, *const [u64; 2], bool, *const Pair, *const u8, usize, *mut u8, usize,
    ) -> usize,
    #[allow(clippy::type_complexity)]
    redeem: unsafe extern "C" fn(
        *mut Host, *const Settings, u64, usize, *const [u64; 2], bool, *const Pair, *const u8, usize,
    ) -> bool,
    settings: Settings,
    is_v6: bool,
}

/// Where and when an ACK comes.
#[derive(Clone, Copy)]
struct Place {
    now: u64,
    key: [u64; 2],
    from: Pair,
    ports: (u16, u16),
}

const HERE: Place = Place { now: NOW, key: KEY, from: FROM, ports: PORTS };

impl Cookies {
    fn load(times: bool, is_v6: bool) -> Cookies {
        let mut settings = PLAIN;
        (settings[5], settings[6]) = if is_v6 { (1440, 1220) } else { (1460, 536) };
        (settings[7], settings[10]) = (times as u64, 1);
        unsafe {
            Cookies {
                calls: Calls::load(), invite: transmute(rattle_function("rattle_end_invite")),
                redeem: transmute(rattle_function("rattle_end_redeem")), settings, is_v6,
            }
        }
    }
    fn invite(&self, place: Place, syn: &Seg) -> Option<Seg> {
        let bytes = write_seg(syn, self.is_v6, &place.from, place.ports);
        let mut packet = vec![0; 100];
        let len = unsafe {
            (self.invite)(
                &self.settings, place.now, 1 << 20, &place.key, self.is_v6, &place.from, bytes.as_ptr(), bytes.len(),
                packet.as_mut_ptr(), 100,
            )
        };
        assert!(len <= bytes.len().max(20) + 12, "{len} bytes for {}", bytes.len());
        let back = [place.from[1], place.from[0]];
        (len != 0).then(|| read_seg(&packet[..len], self.is_v6, &back))
    }
    fn redeem(&self, place: Place, ack: &Seg) -> Option<End> {
        let bytes = write_seg(ack, self.is_v6, &place.from, place.ports);
        let mut end = End::listen(self.calls, self.settings, 1 << 20, 1 << 16, self.is_v6, [place.from[1], place.from[0]], 0);
        end.is_open = unsafe {
            (self.redeem)(
                &mut end.host, &self.settings, place.now, 1 << 20, &place.key, self.is_v6, &place.from, bytes.as_ptr(), bytes.len(),
            )
        };
        end.is_open.then_some(())?;
        assert!(end.arrives(place.now, &bytes));
        Some(end)
    }
}

/// What a client answers to `reply` 200 ms later by its own clock, with text.
fn answer(syn: &Seg, reply: &Seg, text: &[u8]) -> Seg {
    let times = reply.times.map(|(ours, _)| (syn.times.unwrap().0.wrapping_add(200), ours));
    Seg { times, ..seg("PA", syn.seq.wrapping_add(1), reply.seq.wrapping_add(1), 500, text) }
}

fn opens(cookies: &Cookies, syn: &Seg, mss: usize) {
    let reply = cookies.invite(HERE, syn).unwrap();
    let kept = cookies.settings[7] != 0 && syn.times.is_some();
    assert_eq!((reply.flags.as_str(), reply.ack, reply.window), ("SA", syn.seq.wrapping_add(1), 65535));
    assert_eq!((reply.permitted, reply.scale.is_some()), (kept && syn.permitted, kept && syn.scale.is_some()));
    assert_eq!(reply.times.map(|t| t.1), if kept { syn.times.map(|t| t.0) } else { None });
    let ack = answer(syn, &reply, b"hello");
    for (later, is_good) in [(0, true), (200 * MS, true), (UNIT - 1, true), (2 * UNIT, false), (3 * UNIT, false), (100 * UNIT, false)] {
        let place = Place { now: NOW + later, ..HERE };
        let Some(mut end) = cookies.redeem(place, &ack) else {
            assert!(!is_good, "refused after {later} us");
            continue;
        };
        assert!(is_good, "taken after {later} us");
        assert_eq!((end.state(), end.notices), (Established, [1, 0, 0, 0]));
        assert_eq!(end.read(9), b"hello");
        // The window is as the client said, by its scale if that was kept.
        let window = 500usize << if kept { syn.scale.unwrap_or(0).min(14) } else { 0 };
        assert_eq!(end.look()[5], window as u64);
        // Our clock goes on from the SYN-ACK, and segments are no longer than the client takes.
        end.write(&[7; 30_000]);
        let first = read_seg(&end.next(place.now).unwrap(), cookies.is_v6, &end.pair);
        assert_eq!((first.seq, first.ack), (reply.seq.wrapping_add(1), ack.seq.wrapping_add(5)));
        let mss = mss - 12 * kept as usize;
        assert_eq!(first.text.len(), mss.min(window), "{syn:?}");
        assert_eq!(first.times.is_some(), kept);
        if let (Some(before), Some(after)) = (reply.times, first.times) {
            let passed = (later / 1024) as u32;
            assert!((passed..=passed + 32).contains(&after.0.wrapping_sub(before.0)), "{before:?} {after:?} after {passed}");
            assert_eq!(after.1, ack.times.unwrap().0);
        }
    }
}

fn test_options() {
    for (times, is_v6) in [(false, false), (true, false), (false, true), (true, true)] {
        let cookies = Cookies::load(times, is_v6);
        let sizes: &[(Option<u16>, usize)] = if is_v6 {
            &[(None, 1220), (Some(8940), 1440), (Some(1440), 1440), (Some(1439), 1360), (Some(1300), 1220), (Some(1000), 48)]
        } else {
            &[(None, 536), (Some(8960), 1460), (Some(1460), 1460), (Some(1440), 1360), (Some(1300), 536), (Some(100), 48), (Some(0), 536)]
        };
        for &(mss, kept) in sizes {
            for scale in [None, Some(0), Some(7), Some(14), Some(200)] {
                for (permitted, times) in [(false, None), (true, None), (false, Some((9, 0))), (true, Some((u32::MAX - 5, 0)))] {
                    opens(&cookies, &Seg { mss, scale, permitted, times, ..seg("S", REMOTE, 0, 1000, b"") }, kept);
                }
            }
        }
    }
}

/// Nothing but the ACK of the very cookie, from the very client, makes a connection.
fn test_strangers() {
    let cookies = Cookies::load(true, false);
    let syn = Seg { mss: Some(1460), scale: Some(7), permitted: true, times: Some((5, 0)), ..seg("S", REMOTE, 0, 1000, b"") };
    let ack = answer(&syn, &cookies.invite(HERE, &syn).unwrap(), b"");
    let refused = |place, ack: &Seg| assert!(cookies.redeem(place, ack).is_none(), "taken: {ack:?}");
    assert!(cookies.redeem(HERE, &ack).is_some());
    for bit in 0..32 {
        refused(HERE, &Seg { ack: ack.ack ^ 1 << bit, ..ack.clone() });
        refused(HERE, &Seg { seq: ack.seq ^ 1 << bit, ..ack.clone() });
    }
    // The options are hashed too.
    let (value, echo) = ack.times.unwrap();
    for bits in 1..32 {
        refused(HERE, &Seg { times: Some((value, echo ^ bits)), ..ack.clone() });
    }
    refused(HERE, &Seg { times: None, ..ack.clone() });
    for flags in ["SA", "RA", "S", "R", "P", ""] {
        refused(HERE, &Seg { flags: flags.into(), ..ack.clone() });
    }
    for ports in [(49501, 80), (49500, 81), (80, 49500)] {
        refused(Place { ports, ..HERE }, &ack);
    }
    for (end, byte) in (0..2).flat_map(|end| (0..4).map(move |byte| (end, byte))) {
        let mut from = FROM;
        from[end][byte] ^= 1;
        refused(Place { from, ..HERE }, &ack);
    }
    refused(Place { key: [KEY[0] ^ 1, KEY[1]], ..HERE }, &ack);
    refused(Place { key: [KEY[0], KEY[1] ^ 1 << 63], ..HERE }, &ack);
    // From before it was made.
    refused(Place { now: NOW - UNIT, ..HERE }, &ack);
    // Guesses: one of 2^29 is right.
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..300_000 {
        let n = random.next();
        refused(HERE, &Seg { ack: n as u32, seq: (n >> 32) as u32, ..ack.clone() });
    }
    // Other segments get what a listener replies.
    let reply = cookies.invite(HERE, &ack).unwrap();
    assert_eq!((reply.flags.as_str(), reply.seq), ("R", ack.ack));
    assert_eq!(cookies.invite(HERE, &seg("R", REMOTE, 0, 0, b"")), None);
    assert_eq!(cookies.invite(HERE, &seg("P", REMOTE, 0, 0, b"text")), None);
}

/// The last of the vectors that SipHash's authors publish for whole words: 56 bytes.
fn test_siphash() {
    let siphash: unsafe extern "C" fn(*const [u64; 2], *const [u64; 7]) -> u64 = unsafe { transmute(rattle_function("rattle_siphash")) };
    let words: [u64; 7] = std::array::from_fn(|i| u64::from_le_bytes(std::array::from_fn(|k| (8 * i + k) as u8)));
    assert_eq!(unsafe { siphash(&KEY, &words) }.to_le_bytes(), [0xbd, 0x83, 0x8d, 0x3a, 0xaf, 0xbf, 0x8d, 0xb7]);
}

pub fn test() {
    test_siphash();
    test_options();
    test_strangers();
}
