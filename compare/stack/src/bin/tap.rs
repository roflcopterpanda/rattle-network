// SPDX-License-Identifier: MIT

//! smoltcp's side of `tools/interop.sh bulk`: the servers of `examples/host` that it times, on the same TAP device, with
//! the same buffers. `tap DEVICE ADDRESS`. For `tools/xdp/timing.py` it also echoes datagrams at port 7, and prints those that
//! come to port 5000 of the group 239.1.2.3. With `busy` as a third argument it never sleeps, and with the feature `fastcp`
//! it runs that fork of smoltcp (`tools/rivals/path.py`).

#[cfg(feature = "fastcp")]
extern crate fastcp as smoltcp;

use smoltcp::iface::{Config, Interface, PollIngressSingleResult, PollResult, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;

const BUFFER: usize = 1 << 20;
const FRAME: usize = 1514;

unsafe extern "C" {
    fn ioctl(descriptor: i32, request: u64, ...) -> i32;
    fn poll(entries: *mut Entry, count: u64, millis: i32) -> i32;
}

#[repr(C)]
struct Entry {
    descriptor: i32,
    wanted: i16,
    got: i16,
}

/// The TAP device, with one buffer for each direction. `smoltcp::phy::TunTapInterface` allocates one for each frame, which isn't
/// for a comparison of stacks.
struct Tap {
    file: File,
    from: [u8; FRAME],
    to: [u8; FRAME],
}

impl Tap {
    fn open(name: &str) -> Tap {
        let file = File::options().read(true).write(true).open("/dev/net/tun").unwrap();
        let mut request = [0u8; 40];
        request[..name.len()].copy_from_slice(name.as_bytes());
        // IFF_TAP and IFF_NO_PI
        request[16..18].copy_from_slice(&0x1002u16.to_ne_bytes());
        let mut yes = 1i32;
        // TUNSETIFF and FIONBIO
        assert!(unsafe { ioctl(file.as_raw_fd(), 0x4004_54ca, request.as_mut_ptr()) } >= 0, "{}", std::io::Error::last_os_error());
        assert!(unsafe { ioctl(file.as_raw_fd(), 0x5421, &mut yes as *mut i32) } >= 0);
        Tap { file, from: [0; FRAME], to: [0; FRAME] }
    }

    fn wait(&self, delay: Duration) {
        let mut entry = Entry { descriptor: self.file.as_raw_fd(), wanted: 1, got: 0 };
        unsafe { poll(&mut entry, 1, delay.total_micros().div_ceil(1000) as i32) };
    }
}

struct Rx<'a>(&'a [u8]);
struct Tx<'a>(&'a File, &'a mut [u8; FRAME]);

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, len: usize, write: F) -> R {
        let result = write(&mut self.1[..len]);
        // A frame that the device doesn't take is lost, as on any link.
        if let Err(error) = self.0.write(&self.1[..len]) {
            assert!(error.kind() == ErrorKind::WouldBlock || error.raw_os_error() == Some(5), "{error}");
        }
        result
    }
}

impl Device for Tap {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        let len = (&self.file).read(&mut self.from).ok()?;
        Some((Rx(&self.from[..len]), Tx(&self.file, &mut self.to)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&self.file, &mut self.to))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = FRAME;
        caps
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut device = Tap::open(&args[1]);
    let is_busy = args.get(3).is_some_and(|it| it == "busy");
    let mac = HardwareAddress::Ethernet(EthernetAddress([2, 0, 0, 0, 0, 9]));
    let mut iface = Interface::new(Config::new(mac), &mut device, Instant::now());
    iface.update_ip_addrs(|all| all.push(IpCidr::new(args[2].parse::<IpAddress>().unwrap(), 24)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let ports = [7, 9, 80];
    let handles = ports.map(|_| {
        let [rx, tx] = [0, 0].map(|_| tcp::SocketBuffer::new(vec![0; BUFFER]));
        #[allow(unused_mut)]
        let mut socket = tcp::Socket::new(rx, tx);
        #[cfg(feature = "fastcp")]
        socket.set_dispatch_burst_limit(64);
        sockets.add(socket)
    });
    let datagrams = [7, 5000].map(|port| {
        let [rx, tx] = [0, 0].map(|_| udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 256], vec![0; 1 << 18]));
        let mut socket = udp::Socket::new(rx, tx);
        socket.bind(port).unwrap();
        sockets.add(socket)
    });
    iface.join_multicast_group("239.1.2.3".parse::<IpAddress>().unwrap()).unwrap();
    let mut buffer = vec![0; 65536];
    let body: Vec<u8> = (0..251u8).cycle().take(251 * 261).collect();
    let (mut pending, mut left, mut made) = (vec![], None::<usize>, 0);
    let mut head = vec![];
    loop {
        // What `poll` does, but with the application between what comes and what goes. So its answer goes out at once.
        iface.poll_maintenance(Instant::now());
        while iface.poll_ingress_single(Instant::now(), &mut device, &mut sockets) != PollIngressSingleResult::None {}
        let echo = sockets.get_mut::<udp::Socket>(datagrams[0]);
        while echo.can_recv() && echo.can_send() {
            let (n, from) = echo.recv_slice(&mut buffer).unwrap();
            echo.send_slice(&buffer[..n], from.endpoint).unwrap();
        }
        let group = sockets.get_mut::<udp::Socket>(datagrams[1]);
        let mut out = String::new();
        while let Ok((bytes, from)) = group.recv() {
            out += &format!("1 {} 239.1.2.3 {} {}\n", from.endpoint.addr, bytes.len(), String::from_utf8_lossy(bytes));
        }
        if !out.is_empty() {
            std::io::stdout().write_all(out.as_bytes()).unwrap();
        }
        for (port, handle) in ports.into_iter().zip(handles) {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if !socket.is_open() {
                socket.listen(port).unwrap();
                if port == 80 {
                    (left, made) = (None, 0);
                    head.clear();
                } else if port == 7 {
                    pending.clear();
                }
            }
            match port {
                7 => loop {
                    let sent = if pending.is_empty() { 0 } else { socket.send_slice(&pending).unwrap_or(0) };
                    pending.drain(..sent);
                    if !pending.is_empty() || !socket.can_recv() {
                        break;
                    }
                    let n = socket.recv_slice(&mut buffer).unwrap();
                    pending.extend_from_slice(&buffer[..n]);
                },
                9 => while socket.can_recv() && socket.recv_slice(&mut buffer).unwrap() > 0 {},
                _ => {
                    if left.is_none() && socket.can_recv() {
                        let n = socket.recv_slice(&mut buffer).unwrap();
                        head.extend_from_slice(&buffer[..n]);
                        if head.ends_with(b"\r\n\r\n") {
                            let text = String::from_utf8_lossy(&head).into_owned();
                            let count = text.split(' ').nth(1).unwrap()[1..].parse::<usize>().unwrap();
                            left = Some(count);
                            socket.send_slice(format!("HTTP/1.0 200 OK\r\nContent-Length: {count}\r\n\r\n").as_bytes()).unwrap();
                        }
                    }
                    while let Some(count) = left.filter(|count| *count > 0 && socket.can_send()) {
                        let at = made % 251;
                        let sent = socket.send_slice(&body[at..(at + count.min(65000))]).unwrap();
                        (left, made) = (Some(count - sent), made + sent);
                    }
                    if left == Some(0) {
                        socket.close();
                    }
                }
            }
            if port != 80 && !socket.may_recv() && socket.may_send() && pending.is_empty() {
                socket.close();
            }
        }
        while iface.poll_egress(Instant::now(), &mut device, &mut sockets) != PollResult::None {}
        if is_busy {
            continue;
        }
        let delay = iface.poll_delay(Instant::now(), &sockets).unwrap_or(Duration::from_secs(1));
        if delay != Duration::ZERO {
            device.wait(delay);
        }
    }
}
