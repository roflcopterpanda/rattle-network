// SPDX-License-Identifier: MIT

//! smoltcp's side of `tools/interop.sh bulk`: the servers of `examples/host` that it times, on the same TAP device, with
//! the same buffers. `tap DEVICE ADDRESS`. For `tools/xdp/timing.py` it also echoes datagrams at port 7, and prints those that
//! come to port 5000 of the group 239.1.2.3.

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Medium, TunTapInterface, wait};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};
use std::io::Write;
use std::os::fd::AsRawFd;

const BUFFER: usize = 1 << 20;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut device = TunTapInterface::new(&args[1], Medium::Ethernet).unwrap();
    let mac = HardwareAddress::Ethernet(EthernetAddress([2, 0, 0, 0, 0, 9]));
    let mut iface = Interface::new(Config::new(mac), &mut device, Instant::now());
    iface.update_ip_addrs(|all| all.push(IpCidr::new(args[2].parse::<IpAddress>().unwrap(), 24)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let ports = [7, 9, 80];
    let handles = ports.map(|_| {
        let [rx, tx] = [0, 0].map(|_| tcp::SocketBuffer::new(vec![0; BUFFER]));
        sockets.add(tcp::Socket::new(rx, tx))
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
        iface.poll(Instant::now(), &mut device, &mut sockets);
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
        let delay = iface.poll_delay(Instant::now(), &sockets).unwrap_or(Duration::from_secs(1));
        wait(device.as_raw_fd(), Some(delay)).unwrap();
    }
}
