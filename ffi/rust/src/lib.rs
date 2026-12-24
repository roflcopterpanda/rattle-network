// SPDX-License-Identifier: MIT

//! TCP, UDP and multicast without I/O: hand in the packets that came, and take out those to send. `rattle_network.h` says more
//! of each call. All `unsafe` is here and in `sys`, and no safe call breaks what the header asks for: a `Stack` owns its
//! pointer, calls that change it take `&mut`, and slices are good for their length.

pub mod sys;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::ptr::{null, NonNull};

pub use sys::Settings;

/// A code of the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    Null = -1,
    Freed = -2,
    Version = -3,
    Setting = -4,
    Keys = -5,
    Memory = -6,
    Time = -7,
    Index = -8,
    Stale = -9,
    Buffer = -10,
    Address = -11,
    Prefix = -12,
    Port = -13,
    InUse = -14,
    NotBound = -15,
    Unreachable = -16,
    TooLong = -17,
    Full = -18,
    Nothing = -19,
    Closed = -20,
    End = -21,
    NotMember = -22,
    NeedsSource = -23,
    /// A later library's.
    Unknown = i32::MIN,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "rattle-network: {self:?}")
    }
}

impl std::error::Error for Error {}

fn error(code: i64) -> Error {
    use Error::*;
    let all = [
        Null, Freed, Version, Setting, Keys, Memory, Time, Index, Stale, Buffer, Address, Prefix, Port, InUse, NotBound, Unreachable, TooLong,
        Full, Nothing, Closed, End, NotMember, NeedsSource,
    ];
    all.into_iter().find(|it| *it as i64 == code).unwrap_or(Unknown)
}

fn done(status: i32) -> Result<(), Error> {
    if status < 0 { Err(error(status as i64)) } else { Ok(()) }
}

fn count(it: i64) -> Result<usize, Error> {
    if it < 0 { Err(error(it)) } else { Ok(it as usize) }
}

/// `Nothing` is no error here.
fn maybe<T>(status: i32, it: impl FnOnce() -> T) -> Result<Option<T>, Error> {
    match done(status) {
        Ok(()) => Ok(Some(it())),
        Err(Error::Nothing) => Ok(None),
        Err(why) => Err(why),
    }
}

impl From<IpAddr> for sys::Address {
    fn from(it: IpAddr) -> Self {
        let mut bytes = [0; 16];
        match it {
            IpAddr::V4(a) => bytes[..4].copy_from_slice(&a.octets()),
            IpAddr::V6(a) => bytes = a.octets(),
        }
        sys::Address { version: if it.is_ipv4() { 4 } else { 6 }, bytes }
    }
}

impl From<sys::Address> for IpAddr {
    fn from(it: sys::Address) -> Self {
        let [a, b, c, d, ..] = it.bytes;
        if it.version == 4 { [a, b, c, d].into() } else { it.bytes.into() }
    }
}

/// Settings for a few hundred connections. Add `keys` from the system's generator.
impl sys::Settings {
    pub fn usual() -> Settings {
        let mut it = Settings::default();
        // It writes no more than the struct has.
        unsafe { sys::rn_settings_default(&mut it) };
        it
    }
}

/// A connection. It is good until `release`, and after that every call says `Stale`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Connection(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Nothing,
    /// Something changed for this connection.
    Tcp(Connection),
    /// `accept` may have one.
    Accept,
    /// This UDP socket has a datagram.
    Udp(u32),
    /// This one had no room for it.
    Dropped(u32),
    Group,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Done,
    Reset,
    TimedOut,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub state: State,
    /// Why it is over, if it is.
    pub end: Option<End>,
    /// How many bytes can be read now, and how many can be written, which is 0 after `close`.
    pub readable: usize,
    pub room: usize,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// Its bytes are the stack's, so it goes before the next call.
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    pub text: &'a [u8],
    pub from: SocketAddr,
    pub to: SocketAddr,
    /// When it came, for a group.
    pub time: u64,
}

fn end(code: u32) -> Option<End> {
    [End::Done, End::Reset, End::TimedOut, End::Aborted].get((code as usize).wrapping_sub(1)).copied()
}

fn state(code: u32) -> State {
    use State::*;
    let all = [SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait];
    all.get((code as usize).wrapping_sub(1)).copied().unwrap_or(Closed)
}

/// It needs what `sys::Datagram` got from a call with the stack that is borrowed for `'a`.
unsafe fn datagram<'a>(it: sys::Datagram) -> Result<Option<Datagram<'a>>, Error> {
    maybe(it.status, || Datagram {
        // With a length of 0 the pointer can be anything.
        text: if it.len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(it.text, it.len) } },
        from: SocketAddr::new(it.from.into(), it.from_port),
        to: SocketAddr::new(it.to.into(), it.port),
        time: it.time,
    })
}

/// Times are in microseconds, of a clock that doesn't jump.
pub struct Stack(NonNull<sys::Stack>);

// The library keeps nothing per thread, and two threads can't use one stack at once without a lock.
unsafe impl Send for Stack {}

impl Drop for Stack {
    fn drop(&mut self) {
        unsafe { sys::rn_free(self.0.as_ptr()) };
    }
}

impl Stack {
    pub fn new(settings: &Settings) -> Result<Stack, Error> {
        let it = unsafe { sys::rn_new(settings) };
        done(it.status)?;
        NonNull::new(it.stack).map(Stack).ok_or(Error::Unknown)
    }

    fn get(&mut self) -> *mut sys::Stack {
        self.0.as_ptr()
    }

    pub fn add_address(&mut self, own: IpAddr, prefix: u8) -> Result<(), Error> {
        done(unsafe { sys::rn_add_address(self.get(), &own.into(), prefix) })
    }

    pub fn add_route(&mut self, net: IpAddr, prefix: u8, gateway: IpAddr) -> Result<(), Error> {
        done(unsafe { sys::rn_add_route(self.get(), &net.into(), prefix, &gateway.into()) })
    }

    /// A frame or an IP packet has come.
    pub fn receive(&mut self, now: u64, packet: &[u8]) -> Result<Event, Error> {
        let it = unsafe { sys::rn_receive(self.get(), now, packet.as_ptr(), packet.len()) };
        done(it.status)?;
        Ok(match it.kind {
            1 => Event::Tcp(Connection(it.id)),
            2 => Event::Accept,
            3 => Event::Udp(it.id as u32),
            4 => Event::Dropped(it.id as u32),
            5 => Event::Group,
            _ => Event::Nothing,
        })
    }

    /// How long the buffer for `transmit` must be.
    pub fn buffer_bytes(&self) -> usize {
        unsafe { sys::rn_buffer_bytes(self.0.as_ptr()) as usize }
    }

    /// The next frame or packet to send, in `buffer`.
    pub fn transmit<'a>(&mut self, now: u64, buffer: &'a mut [u8]) -> Result<Option<&'a [u8]>, Error> {
        let len = count(unsafe { sys::rn_transmit(self.get(), now, buffer.as_mut_ptr(), buffer.len()) })?;
        Ok(if len == 0 { None } else { Some(&buffer[..len]) })
    }

    /// When to call `transmit` again if nothing else happens.
    pub fn deadline(&self) -> Option<u64> {
        let at = unsafe { sys::rn_deadline(self.0.as_ptr()) };
        if at == u64::MAX { None } else { Some(at) }
    }

    /// Opens a connection from `port`, or from any free one if that is 0.
    pub fn connect(&mut self, now: u64, to: SocketAddr, port: u16) -> Result<Connection, Error> {
        let it = unsafe { sys::rn_tcp_connect(self.get(), now, &to.ip().into(), port, to.port()) };
        done(it.status)?;
        Ok(Connection(it.id))
    }

    /// `None` is for all our addresses. 0.0.0.0 and :: aren't, and give `Error::Address`, as do 127.0.0.1, ::1 and
    /// ::ffff:a.b.c.d. At another address that isn't ours nothing comes until it is added.
    pub fn listen(&mut self, listener: u32, local: Option<IpAddr>, port: u16) -> Result<(), Error> {
        let local = local.map(sys::Address::from);
        done(unsafe { sys::rn_tcp_listen(self.get(), listener, local.as_ref().map_or(null(), |it| it), port) })
    }

    pub fn unlisten(&mut self, listener: u32) -> Result<(), Error> {
        done(unsafe { sys::rn_tcp_unlisten(self.get(), listener) })
    }

    pub fn accept(&mut self) -> Option<Connection> {
        let it = unsafe { sys::rn_tcp_accept(self.get()) };
        (it.status == 0).then_some(Connection(it.id))
    }

    /// Takes as much as there is room for. `Error::Closed` after `close`, and once the connection is over.
    pub fn write(&mut self, it: Connection, text: &[u8]) -> Result<usize, Error> {
        count(unsafe { sys::rn_tcp_write(self.get(), it.0, text.as_ptr(), text.len()) })
    }

    /// 0 is for nothing yet. `Error::End` says that the peer has closed and all is read, also once the connection is over.
    /// `Error::Closed` says that it is over and the peer hadn't closed, so there may have been more.
    pub fn read(&mut self, it: Connection, buffer: &mut [u8]) -> Result<usize, Error> {
        count(unsafe { sys::rn_tcp_read(self.get(), it.0, buffer.as_mut_ptr(), buffer.len()) })
    }

    /// Nothing more will be written.
    pub fn close(&mut self, it: Connection) -> Result<(), Error> {
        done(unsafe { sys::rn_tcp_close(self.get(), it.0) })
    }

    pub fn abort(&mut self, it: Connection) -> Result<(), Error> {
        done(unsafe { sys::rn_tcp_abort(self.get(), it.0) })
    }

    /// Done with it. What is written still goes out, for `patience` at most.
    pub fn release(&mut self, now: u64, it: Connection, patience: u64) -> Result<(), Error> {
        done(unsafe { sys::rn_tcp_release(self.get(), now, it.0, patience) })
    }

    pub fn info(&self, it: Connection) -> Result<Info, Error> {
        let it = unsafe { sys::rn_tcp_info(self.0.as_ptr(), it.0) };
        done(it.status)?;
        Ok(Info {
            state: state(it.state),
            end: end(it.reason),
            readable: it.readable as usize,
            room: it.room as usize,
            local: SocketAddr::new(it.local.into(), it.port),
            remote: SocketAddr::new(it.remote.into(), it.remote_port),
        })
    }

    /// The next connection that is over, each once. It still waits for `accept` if it is `None`.
    pub fn ended(&mut self) -> Option<(Option<Connection>, End)> {
        let it = unsafe { sys::rn_tcp_ended(self.get()) };
        done(it.status).ok()?;
        Some(((it.id != 0).then_some(Connection(it.id)), end(it.reason)?))
    }

    /// `None` is for all our addresses. 0.0.0.0 and :: aren't, and give `Error::Address`, as do 127.0.0.1, ::1 and
    /// ::ffff:a.b.c.d. For another address that is neither ours nor a broadcast address, nothing comes and nothing can be sent until it is added. Gives the port, which is a free one if `port` is 0.
    pub fn bind(&mut self, socket: u32, local: Option<IpAddr>, port: u16) -> Result<u16, Error> {
        let local = local.map(sys::Address::from);
        let it = unsafe { sys::rn_udp_bind(self.get(), socket, local.as_ref().map_or(null(), |it| it), port) };
        done(it)?;
        Ok(it as u16)
    }

    pub fn unbind(&mut self, socket: u32) -> Result<(), Error> {
        done(unsafe { sys::rn_udp_unbind(self.get(), socket) })
    }

    pub fn set_hop_limit(&mut self, socket: u32, hops: u8) -> Result<(), Error> {
        done(unsafe { sys::rn_udp_set_hop_limit(self.get(), socket, hops) })
    }

    pub fn send_to(&mut self, socket: u32, to: SocketAddr, text: &[u8]) -> Result<(), Error> {
        done(unsafe { sys::rn_udp_send(self.get(), socket, &to.ip().into(), to.port(), text.as_ptr(), text.len()) })
    }

    pub fn receive_from(&mut self, socket: u32) -> Result<Option<Datagram<'_>>, Error> {
        unsafe { datagram(sys::rn_udp_receive(self.get(), socket)) }
    }

    pub fn bind_group(&mut self, socket: u32, port: u16) -> Result<(), Error> {
        done(unsafe { sys::rn_group_bind(self.get(), socket, port) })
    }

    pub fn unbind_group(&mut self, now: u64, socket: u32) -> Result<(), Error> {
        done(unsafe { sys::rn_group_unbind(self.get(), now, socket) })
    }

    pub fn tune_group(&mut self, socket: u32, hops: u8, loops: bool) -> Result<(), Error> {
        done(unsafe { sys::rn_group_tune(self.get(), socket, hops, loops as u32) })
    }

    pub fn join(&mut self, now: u64, socket: u32, group: IpAddr, source: Option<IpAddr>) -> Result<(), Error> {
        let source = source.map(sys::Address::from);
        done(unsafe { sys::rn_group_join(self.get(), now, socket, &group.into(), source.as_ref().map_or(null(), |it| it)) })
    }

    pub fn leave(&mut self, now: u64, socket: u32, group: IpAddr, source: Option<IpAddr>) -> Result<(), Error> {
        let source = source.map(sys::Address::from);
        done(unsafe { sys::rn_group_leave(self.get(), now, socket, &group.into(), source.as_ref().map_or(null(), |it| it)) })
    }

    pub fn send_group(&mut self, now: u64, socket: u32, group: SocketAddr, text: &[u8]) -> Result<(), Error> {
        done(unsafe { sys::rn_group_send(self.get(), now, socket, &group.ip().into(), group.port(), text.as_ptr(), text.len()) })
    }

    pub fn receive_group(&mut self, socket: u32) -> Result<Option<Datagram<'_>>, Error> {
        unsafe { datagram(sys::rn_group_receive(self.get(), socket)) }
    }
}
