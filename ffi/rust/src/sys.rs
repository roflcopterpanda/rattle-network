// SPDX-License-Identifier: MIT

//! `rattle_network.h` in Rust.

use std::marker::{PhantomData, PhantomPinned};

#[repr(C)]
pub struct Stack {
    _private: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Address {
    pub version: u8,
    pub bytes: [u8; 16],
}

/// See `rn_settings` for what each is.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Settings {
    pub version: u32,
    pub is_ethernet: u32,
    pub mtu: u32,
    pub connections: u32,
    pub stream_bytes: u32,
    pub listeners: u32,
    pub sockets: u32,
    pub datagrams: u32,
    pub datagram_bytes: u32,
    pub groups: u32,
    pub members: u32,
    pub group_sockets: u32,
    pub group_datagrams: u32,
    pub group_bytes: u32,
    pub neighbors: u32,
    pub waiting: u32,
    pub messages: u32,
    pub message_bytes: u32,
    pub parts: u32,
    pub part_bytes: u32,
    pub long_datagrams: u32,
    pub long_bytes: u32,
    pub min_timeout: u32,
    pub ack_delay: u32,
    pub time_wait: u32,
    pub tail_probe: u32,
    pub user_timeout: u64,
    pub keep_alive: u64,
    pub timestamps: u32,
    pub sack: u32,
    pub congestion: u32,
    pub cubic: u32,
    pub nagle: u32,
    pub old_modes: u32,
    pub memory_limit: u64,
    pub mac: [u8; 6],
    pub unused: [u8; 2],
    pub keys: [u64; 4],
}

/// The keys are secret, so a log must not have them.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("version", &self.version)
            .field("is_ethernet", &self.is_ethernet)
            .field("mtu", &self.mtu)
            .field("connections", &self.connections)
            .field("stream_bytes", &self.stream_bytes)
            .field("listeners", &self.listeners)
            .field("sockets", &self.sockets)
            .field("datagrams", &self.datagrams)
            .field("datagram_bytes", &self.datagram_bytes)
            .field("groups", &self.groups)
            .field("members", &self.members)
            .field("group_sockets", &self.group_sockets)
            .field("group_datagrams", &self.group_datagrams)
            .field("group_bytes", &self.group_bytes)
            .field("neighbors", &self.neighbors)
            .field("waiting", &self.waiting)
            .field("messages", &self.messages)
            .field("message_bytes", &self.message_bytes)
            .field("parts", &self.parts)
            .field("part_bytes", &self.part_bytes)
            .field("long_datagrams", &self.long_datagrams)
            .field("long_bytes", &self.long_bytes)
            .field("min_timeout", &self.min_timeout)
            .field("ack_delay", &self.ack_delay)
            .field("time_wait", &self.time_wait)
            .field("tail_probe", &self.tail_probe)
            .field("user_timeout", &self.user_timeout)
            .field("keep_alive", &self.keep_alive)
            .field("timestamps", &self.timestamps)
            .field("sack", &self.sack)
            .field("congestion", &self.congestion)
            .field("cubic", &self.cubic)
            .field("nagle", &self.nagle)
            .field("old_modes", &self.old_modes)
            .field("memory_limit", &self.memory_limit)
            .field("mac", &self.mac)
            .field("unused", &self.unused)
            .field("keys", &format_args!("hidden"))
            .finish()
    }
}

#[repr(C)]
pub struct Made {
    pub status: i32,
    pub stack: *mut Stack,
}

#[repr(C)]
pub struct Id {
    pub status: i32,
    pub id: u64,
}

#[repr(C)]
pub struct Event {
    pub status: i32,
    pub kind: u32,
    pub id: u64,
}

#[repr(C)]
pub struct Ended {
    pub status: i32,
    pub reason: u32,
    pub id: u64,
}

#[repr(C)]
pub struct Info {
    pub status: i32,
    pub state: u32,
    pub reason: u32,
    pub port: u16,
    pub remote_port: u16,
    pub readable: u64,
    pub room: u64,
    pub local: Address,
    pub remote: Address,
}

#[repr(C)]
pub struct Datagram {
    pub status: i32,
    pub port: u16,
    pub from_port: u16,
    pub time: u64,
    pub text: *const u8,
    pub len: usize,
    pub from: Address,
    pub to: Address,
}

extern "C" {
    pub fn rn_version() -> u32;
    pub fn rn_settings_default(settings: *mut Settings) -> i32;
    pub fn rn_new(settings: *const Settings) -> Made;
    pub fn rn_free(stack: *mut Stack) -> i32;
    pub fn rn_add_address(stack: *mut Stack, own: *const Address, prefix: u8) -> i32;
    pub fn rn_add_route(stack: *mut Stack, net: *const Address, prefix: u8, gateway: *const Address) -> i32;
    pub fn rn_receive(stack: *mut Stack, now: u64, packet: *const u8, len: usize) -> Event;
    pub fn rn_buffer_bytes(stack: *const Stack) -> i64;
    pub fn rn_transmit(stack: *mut Stack, now: u64, buffer: *mut u8, len: usize) -> i64;
    pub fn rn_deadline(stack: *const Stack) -> u64;
    pub fn rn_tcp_connect(stack: *mut Stack, now: u64, to: *const Address, port: u16, remote_port: u16) -> Id;
    pub fn rn_tcp_listen(stack: *mut Stack, listener: u32, local: *const Address, port: u16) -> i32;
    pub fn rn_tcp_unlisten(stack: *mut Stack, listener: u32) -> i32;
    pub fn rn_tcp_accept(stack: *mut Stack) -> Id;
    pub fn rn_tcp_write(stack: *mut Stack, id: u64, text: *const u8, len: usize) -> i64;
    pub fn rn_tcp_read(stack: *mut Stack, id: u64, buffer: *mut u8, len: usize) -> i64;
    pub fn rn_tcp_close(stack: *mut Stack, id: u64) -> i32;
    pub fn rn_tcp_abort(stack: *mut Stack, id: u64) -> i32;
    pub fn rn_tcp_release(stack: *mut Stack, now: u64, id: u64, patience: u64) -> i32;
    pub fn rn_tcp_info(stack: *const Stack, id: u64) -> Info;
    pub fn rn_tcp_ended(stack: *mut Stack) -> Ended;
    pub fn rn_udp_bind(stack: *mut Stack, socket: u32, local: *const Address, port: u16) -> i32;
    pub fn rn_udp_unbind(stack: *mut Stack, socket: u32) -> i32;
    pub fn rn_udp_set_hop_limit(stack: *mut Stack, socket: u32, hops: u8) -> i32;
    pub fn rn_udp_send(stack: *mut Stack, socket: u32, to: *const Address, port: u16, text: *const u8, len: usize) -> i32;
    pub fn rn_udp_receive(stack: *mut Stack, socket: u32) -> Datagram;
    pub fn rn_group_bind(stack: *mut Stack, socket: u32, port: u16) -> i32;
    pub fn rn_group_unbind(stack: *mut Stack, now: u64, socket: u32) -> i32;
    pub fn rn_group_tune(stack: *mut Stack, socket: u32, hops: u8, loops: u32) -> i32;
    pub fn rn_group_join(stack: *mut Stack, now: u64, socket: u32, group: *const Address, source: *const Address) -> i32;
    pub fn rn_group_leave(stack: *mut Stack, now: u64, socket: u32, group: *const Address, source: *const Address) -> i32;
    pub fn rn_group_send(stack: *mut Stack, now: u64, socket: u32, group: *const Address, port: u16, text: *const u8, len: usize) -> i32;
    pub fn rn_group_receive(stack: *mut Stack, socket: u32) -> Datagram;
}
