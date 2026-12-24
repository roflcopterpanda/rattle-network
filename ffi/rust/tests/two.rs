// SPDX-License-Identifier: MIT

//! Two stacks that talk to each other in one program.

use rattle_network::{Connection, End, Error, Event, Settings, Stack, State};
use std::io::Read;
use std::net::IpAddr;

struct Net {
    all: [Stack; 2],
    now: u64,
    buffer: Vec<u8>,
}

fn stack(last: u8, is_ethernet: bool) -> Stack {
    let mut s = Settings::usual();
    let mut keys = [0; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut keys).unwrap();
    for (key, bytes) in s.keys.iter_mut().zip(keys.chunks(8)) {
        *key = u64::from_ne_bytes(bytes.try_into().unwrap());
    }
    s.is_ethernet = is_ethernet as u32;
    s.mac = [2, 0, 0, 0, 0, last];
    s.connections = 8;
    let mut it = Stack::new(&s).unwrap();
    it.add_address(IpAddr::from([10, 0, 0, last]), 24).unwrap();
    it.add_address(IpAddr::from([0xfe80, 0, 0, 0, 0, 0, 0, last as u16]), 64).unwrap();
    it.add_address(IpAddr::from([0xfd01, 0, 0, 0, 0, 0, 0, last as u16]), 64).unwrap();
    it
}

impl Net {
    fn new(is_ethernet: bool) -> Net {
        let all = [stack(1, is_ethernet), stack(2, is_ethernet)];
        Net { now: 1, buffer: vec![0; all[0].buffer_bytes()], all }
    }

    /// Passes packets both ways until none is left, and gives the second one's events.
    fn turn(&mut self) -> Vec<Event> {
        let mut events = vec![];
        loop {
            let mut is_quiet = true;
            for from in 0..2 {
                while let Some(packet) = self.all[from].transmit(self.now, &mut self.buffer).unwrap() {
                    let packet = packet.to_vec();
                    let event = self.all[1 - from].receive(self.now, &packet).unwrap();
                    if from == 0 {
                        events.push(event);
                    }
                    is_quiet = false;
                }
            }
            if is_quiet {
                self.now += 1000;
                return events;
            }
        }
    }
}

fn talk(is_ethernet: bool, to: IpAddr) {
    let mut net = Net::new(is_ethernet);
    net.turn();
    net.now += 2_000_000;
    net.all[1].listen(0, None, 80).unwrap();
    let ours = net.all[0].connect(net.now, (to, 80).into(), 0).unwrap();
    assert!(net.turn().contains(&Event::Accept));
    let theirs = net.all[1].accept().unwrap();
    assert_eq!(net.all[1].accept(), None);
    let info = net.all[1].info(theirs).unwrap();
    assert_eq!((info.state, info.end, info.local), (State::Established, None, (to, 80).into()));
    // 1 MB there and back at once.
    let text: Vec<u8> = (0..1_000_000u32).map(|i| (i * 31 + (i >> 8)) as u8).collect();
    let (mut sent, mut back, mut held) = (0, vec![], vec![]);
    let mut piece = [0; 5000];
    for _ in 0..200_000 {
        sent += net.all[0].write(ours, &text[sent..]).unwrap();
        net.turn();
        let n = net.all[1].read(theirs, &mut piece).unwrap();
        held.extend_from_slice(&piece[..n]);
        let n = net.all[1].write(theirs, &held).unwrap();
        held.drain(..n);
        let n = net.all[0].read(ours, &mut piece).unwrap();
        back.extend_from_slice(&piece[..n]);
        if back.len() == text.len() {
            break;
        }
    }
    assert!(back == text, "{} of {} came back", back.len(), text.len());
    net.all[0].close(ours).unwrap();
    assert!(net.turn().iter().any(|it| *it == Event::Tcp(theirs)));
    assert_eq!(net.all[1].read(theirs, &mut piece), Err(Error::End));
    net.all[1].close(theirs).unwrap();
    net.turn();
    assert_eq!(net.all[1].ended(), Some((Some(theirs), End::Done)));
    net.all[1].release(net.now, theirs, 0).unwrap();
    assert_eq!(net.all[1].read(theirs, &mut piece), Err(Error::Stale));
    net.all[0].release(net.now, ours, 0).unwrap();
    assert_eq!(net.all[0].info(ours).unwrap_err(), Error::Stale);
}

#[test]
fn tcp() {
    for is_ethernet in [false, true] {
        talk(is_ethernet, [10, 0, 0, 2].into());
        talk(is_ethernet, [0xfd01, 0, 0, 0, 0, 0, 0, 2].into());
    }
}

#[test]
fn udp() {
    let mut net = Net::new(true);
    for inner in [IpAddr::from([0; 4]), IpAddr::from([127, 0, 0, 1]), IpAddr::from([0; 16]), "::1".parse().unwrap()] {
        assert_eq!(net.all[1].bind(0, Some(inner), 53), Err(Error::Address));
        assert_eq!(net.all[1].listen(1, Some(inner), 53), Err(Error::Address));
    }
    assert_eq!(net.all[1].bind(0, None, 53), Ok(53));
    let port = net.all[0].bind(0, None, 0).unwrap();
    for len in [0, 1, 1472, 1473, 9000, 65507] {
        let text = vec![7; len];
        net.all[0].send_to(0, "10.0.0.2:53".parse().unwrap(), &text).unwrap();
        assert!(net.turn().contains(&Event::Udp(0)));
        let it = net.all[1].receive_from(0).unwrap().unwrap();
        assert!(it.text == text && it.from == format!("10.0.0.1:{port}").parse().unwrap());
        assert!(net.all[1].receive_from(0).unwrap().is_none());
    }
    assert_eq!(net.all[0].send_to(0, "10.0.0.2:53".parse().unwrap(), &[0; 65508]), Err(Error::TooLong));
}

#[test]
fn group() {
    let mut net = Net::new(true);
    let group: IpAddr = [239, 1, 1, 1].into();
    net.all[1].bind_group(0, 99).unwrap();
    net.all[0].bind_group(0, 99).unwrap();
    net.all[1].join(net.now, 0, group, None).unwrap();
    net.turn();
    net.all[0].send_group(net.now, 0, (group, 99).into(), b"all").unwrap();
    assert!(net.turn().contains(&Event::Group));
    assert_eq!(net.all[1].receive_group(0).unwrap().unwrap().text, b"all");
    net.all[1].leave(net.now, 0, group, None).unwrap();
    assert_eq!(net.all[1].leave(net.now, 0, group, None), Err(Error::NotMember));
}

#[test]
fn moves_to_a_thread() {
    let mut it = stack(1, false);
    let lost: Connection = it.connect(1, "10.0.0.2:80".parse().unwrap(), 0).unwrap();
    std::thread::spawn(move || {
        assert_eq!(it.info(lost).unwrap().state, State::SynSent);
        it.abort(lost).unwrap();
        let mut buffer = vec![0; it.buffer_bytes()];
        while it.transmit(2, &mut buffer).unwrap().is_some() {}
        assert_eq!(it.ended(), Some((Some(lost), End::Aborted)));
    })
    .join()
    .unwrap();
    assert_eq!(Stack::new(&Settings::usual()).err(), Some(Error::Keys));
}

#[test]
fn debug_hides_keys() {
    let mut s = Settings::usual();
    s.keys = [0x1122334455667788, 0x99aabbccddeeff01, 0x2233445566778899, 0xaabbccddeeff0112];
    for text in [format!("{s:?}"), format!("{s:#?}"), format!("{s:x?}"), format!("{s:#X?}")] {
        for key in s.keys {
            assert!(!text.contains(&key.to_string()), "{text}");
            assert!(!text.to_lowercase().contains(&format!("{key:x}")), "{text}");
        }
        assert!(text.contains("hidden") && text.contains("memory_limit"), "{text}");
    }
}
