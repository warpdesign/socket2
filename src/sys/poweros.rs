// Copyright 2015 The Rust Project Developers.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! PowerOS: bsdsocket.library's sockets, through `std::os::poweros::net`.
//!
//! A socket is a descriptor of one task's table, std's net task, and every
//! call on it is made there (`on_net_task`), with that task's library
//! base. The net task never waits: every socket is non-blocking in the
//! library (`FIONBIO`), and a socket in blocking mode waits by making its
//! call again when the socket is ready (`when_ready`), for as long as its
//! timeout allows. So the blocking mode and the timeouts are kept here,
//! beside the descriptor, not in the library.
//!
//! The stack has no `Dup2Socket` (`try_clone`), no Unix domain sockets, no
//! `sendmsg`/`recvmsg`, and of TCP's options only `TCP_NODELAY`; an option
//! it does not know answers `ENOPROTOOPT`.

use std::cmp::min;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io::{self, IoSlice};
use std::marker::PhantomData;
use std::mem::{self, size_of, MaybeUninit};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown};
use std::os::poweros::net::{
    on_net_task, raw, when_ready, AsRawSocket, FromRawSocket, Interest, IntoRawSocket,
    RawSocket as StdRawSocket,
};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use std::{ptr, slice};

use crate::{MsgHdr, RecvFlags, SockAddr, SockAddrStorage, TcpKeepalive};

#[allow(non_camel_case_types)]
pub(crate) type c_int = std::ffi::c_int;

// Used in `Domain`.
pub(crate) const AF_INET: c_int = 2;
pub(crate) const AF_INET6: c_int = 28;
/// There are no Unix domain sockets: `socket` refuses the family.
pub(crate) const AF_UNIX: c_int = 1;
pub(crate) const AF_UNSPEC: c_int = 0;
// Used in `Type`.
pub(crate) const SOCK_STREAM: c_int = 1;
pub(crate) const SOCK_DGRAM: c_int = 2;
pub(crate) const SOCK_RAW: c_int = 3;
pub(crate) const SOCK_SEQPACKET: c_int = 5;
// Used in `Protocol`.
pub(crate) const IPPROTO_ICMP: c_int = 1;
pub(crate) const IPPROTO_ICMPV6: c_int = 58;
pub(crate) const IPPROTO_TCP: c_int = 6;
pub(crate) const IPPROTO_UDP: c_int = 17;
// Used in `Socket`.
pub(crate) const SOL_SOCKET: c_int = 0xFFFF;
pub(crate) const IPPROTO_IP: c_int = 0;
pub(crate) const IPPROTO_IPV6: c_int = 41;
pub(crate) const SO_REUSEADDR: c_int = 0x0004;
pub(crate) const SO_KEEPALIVE: c_int = 0x0008;
pub(crate) const SO_BROADCAST: c_int = 0x0020;
pub(crate) const SO_LINGER: c_int = 0x0080;
pub(crate) const SO_OOBINLINE: c_int = 0x0100;
pub(crate) const SO_SNDBUF: c_int = 0x1001;
pub(crate) const SO_RCVBUF: c_int = 0x1002;
pub(crate) const SO_SNDTIMEO: c_int = 0x1005;
pub(crate) const SO_RCVTIMEO: c_int = 0x1006;
pub(crate) const SO_ERROR: c_int = 0x1007;
pub(crate) const SO_TYPE: c_int = 0x1008;
pub(crate) const TCP_NODELAY: c_int = 0x01;
pub(crate) const IP_HDRINCL: c_int = 2;
pub(crate) const IP_TOS: c_int = 3;
pub(crate) const IP_TTL: c_int = 4;
pub(crate) const IP_RECVTOS: c_int = 68;
pub(crate) const IP_MULTICAST_IF: c_int = 9;
pub(crate) const IP_MULTICAST_TTL: c_int = 10;
pub(crate) const IP_MULTICAST_LOOP: c_int = 11;
pub(crate) const IP_ADD_MEMBERSHIP: c_int = 12;
pub(crate) const IP_DROP_MEMBERSHIP: c_int = 13;
pub(crate) const IP_ADD_SOURCE_MEMBERSHIP: c_int = 70;
pub(crate) const IP_DROP_SOURCE_MEMBERSHIP: c_int = 71;
pub(crate) const IPV6_UNICAST_HOPS: c_int = 4;
pub(crate) const IPV6_MULTICAST_IF: c_int = 9;
pub(crate) const IPV6_MULTICAST_HOPS: c_int = 10;
pub(crate) const IPV6_MULTICAST_LOOP: c_int = 11;
pub(crate) const IPV6_ADD_MEMBERSHIP: c_int = 12;
pub(crate) const IPV6_DROP_MEMBERSHIP: c_int = 13;
pub(crate) const IPV6_V6ONLY: c_int = 27;
pub(crate) const IPV6_RECVHOPLIMIT: c_int = 37;
pub(crate) const IPV6_RECVTCLASS: c_int = 57;
pub(crate) const MSG_OOB: c_int = 0x1;
pub(crate) const MSG_PEEK: c_int = 0x2;
pub(crate) const MSG_TRUNC: c_int = 0x10;

const FIONBIO: u32 = 0x8004_667E;
const SHUT_RD: c_int = 0;
const SHUT_WR: c_int = 1;
const SHUT_RDWR: c_int = 2;
const EWOULDBLOCK: i32 = 35;
const EINPROGRESS_: i32 = 36;
const ENOTCONN: i32 = 57;

/// A connect that does not wait answers this, as on Unix.
pub(crate) const EINPROGRESS: i32 = EINPROGRESS_;

// Used in `SockAddr`: BSD's, their length first.
#[allow(non_camel_case_types)]
pub(crate) type sa_family_t = u8;
#[allow(non_camel_case_types)]
pub(crate) type socklen_t = u32;

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(crate) struct in_addr {
    pub(crate) s_addr: u32,
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(crate) struct in6_addr {
    pub(crate) s6_addr: [u8; 16],
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct sockaddr_in {
    pub(crate) sin_len: u8,
    pub(crate) sin_family: sa_family_t,
    pub(crate) sin_port: u16,
    pub(crate) sin_addr: in_addr,
    pub(crate) sin_zero: [u8; 8],
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct sockaddr_in6 {
    pub(crate) sin6_len: u8,
    pub(crate) sin6_family: sa_family_t,
    pub(crate) sin6_port: u16,
    pub(crate) sin6_flowinfo: u32,
    pub(crate) sin6_addr: in6_addr,
    pub(crate) sin6_scope_id: u32,
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct sockaddr_storage {
    pub(crate) ss_len: u8,
    pub(crate) ss_family: sa_family_t,
    __ss_pad1: [u8; 6],
    __ss_align: i64,
    __ss_pad2: [u8; 112],
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(crate) struct linger {
    pub(crate) l_onoff: c_int,
    pub(crate) l_linger: c_int,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub(crate) struct IpMreq {
    pub(crate) imr_multiaddr: in_addr,
    pub(crate) imr_interface: in_addr,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub(crate) struct IpMreqSource {
    pub(crate) imr_multiaddr: in_addr,
    pub(crate) imr_sourceaddr: in_addr,
    pub(crate) imr_interface: in_addr,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub(crate) struct Ipv6Mreq {
    pub(crate) ipv6mr_multiaddr: in6_addr,
    pub(crate) ipv6mr_interface: u32,
}

/// The type of a getsockopt of a boolean option.
pub(crate) type Bool = c_int;

/// The most a call sends or receives at once.
const MAX_BUF_LEN: usize = i32::MAX as usize;

impl_debug!(
    crate::Domain,
    self::AF_INET,
    self::AF_INET6,
    self::AF_UNIX,
    self::AF_UNSPEC,
);

impl_debug!(
    crate::Type,
    self::SOCK_STREAM,
    self::SOCK_DGRAM,
    self::SOCK_RAW,
    self::SOCK_SEQPACKET,
);

impl_debug!(
    crate::Protocol,
    self::IPPROTO_ICMP,
    self::IPPROTO_ICMPV6,
    self::IPPROTO_TCP,
    self::IPPROTO_UDP,
);

impl std::fmt::Debug for RecvFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecvFlags")
            .field("is_truncated", &self.is_truncated())
            .finish()
    }
}

/// A buffer of a vectored call.
#[repr(transparent)]
pub struct MaybeUninitSlice<'a> {
    vec: IoVec,
    _lifetime: PhantomData<&'a mut [MaybeUninit<u8>]>,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct IoVec {
    base: *mut c_void,
    len: usize,
}

unsafe impl<'a> Send for MaybeUninitSlice<'a> {}

unsafe impl<'a> Sync for MaybeUninitSlice<'a> {}

impl<'a> MaybeUninitSlice<'a> {
    pub(crate) fn new(buf: &'a mut [MaybeUninit<u8>]) -> MaybeUninitSlice<'a> {
        MaybeUninitSlice {
            vec: IoVec {
                base: buf.as_mut_ptr().cast(),
                len: buf.len(),
            },
            _lifetime: PhantomData,
        }
    }

    pub(crate) fn as_slice(&self) -> &[MaybeUninit<u8>] {
        unsafe { slice::from_raw_parts(self.vec.base.cast(), self.vec.len) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [MaybeUninit<u8>] {
        unsafe { slice::from_raw_parts_mut(self.vec.base.cast(), self.vec.len) }
    }
}

// Used in `MsgHdr`: BSD's layout, though there is no call that takes it.
#[allow(non_camel_case_types)]
#[repr(C)]
pub(crate) struct msghdr {
    msg_name: *mut c_void,
    msg_namelen: socklen_t,
    msg_iov: *mut IoVec,
    msg_iovlen: c_int,
    msg_control: *mut c_void,
    msg_controllen: socklen_t,
    msg_flags: c_int,
}

pub(crate) fn set_msghdr_name(msg: &mut msghdr, ptr: *mut SockAddrStorage, len: socklen_t) {
    msg.msg_name = ptr.cast();
    msg.msg_namelen = len;
}

pub(crate) fn set_msghdr_iov(msg: &mut msghdr, ptr: *mut IoVec, len: usize) {
    msg.msg_iov = ptr;
    msg.msg_iovlen = min(len, c_int::MAX as usize) as c_int;
}

pub(crate) fn set_msghdr_control(msg: &mut msghdr, ptr: *mut u8, len: usize) {
    msg.msg_control = ptr.cast();
    msg.msg_controllen = len as socklen_t;
}

pub(crate) fn set_msghdr_flags(msg: &mut msghdr, flags: c_int) {
    msg.msg_flags = flags;
}

pub(crate) fn msghdr_flags(msg: &msghdr) -> RecvFlags {
    RecvFlags(msg.msg_flags)
}

pub(crate) fn msghdr_control_len(msg: &msghdr) -> usize {
    msg.msg_controllen as _
}

// --- the socket, and what is kept beside it ------------------------------

pub(crate) type RawSocket = StdRawSocket;

/// A socket this crate owns: closed on the net task when it is dropped.
#[derive(Debug)]
pub(crate) struct Socket(RawSocket);

impl Drop for Socket {
    fn drop(&mut self) {
        forget(self.0);
        let fd = self.0;
        // Once the program is ending, the library has closed it.
        let _ = on_net_task(move |base| unsafe { raw::close(base, fd) });
    }
}

pub(crate) unsafe fn socket_from_raw(socket: RawSocket) -> Socket {
    Socket(socket)
}

pub(crate) fn socket_as_raw(socket: &Socket) -> RawSocket {
    socket.0
}

pub(crate) fn socket_into_raw(socket: Socket) -> RawSocket {
    let fd = socket.0;
    forget(fd);
    mem::forget(socket);
    fd
}

/// A socket's blocking mode and timeouts.
#[derive(Clone, Copy)]
struct Mode {
    nonblocking: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

const BLOCKING: Mode = Mode {
    nonblocking: false,
    read_timeout: None,
    write_timeout: None,
};

/// The modes of the sockets not in blocking mode with no timeouts: a
/// socket not here is in that one.
static MODES: Mutex<BTreeMap<RawSocket, Mode>> = Mutex::new(BTreeMap::new());

fn mode(fd: RawSocket) -> Mode {
    let modes = MODES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    modes.get(&fd).copied().unwrap_or(BLOCKING)
}

fn change(fd: RawSocket, f: impl FnOnce(&mut Mode)) {
    let mut modes = MODES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut mode = modes.get(&fd).copied().unwrap_or(BLOCKING);
    f(&mut mode);
    if mode.nonblocking || mode.read_timeout.is_some() || mode.write_timeout.is_some() {
        modes.insert(fd, mode);
    } else {
        modes.remove(&fd);
    }
}

/// The socket closed or handed on: its descriptor may be another's next.
fn forget(fd: RawSocket) {
    MODES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&fd);
}

// --- calls -----------------------------------------------------------------

/// A pointer handed to the net task, which the caller's stack holds while
/// it waits for the call.
#[derive(Clone, Copy)]
struct Ptr<T>(T);

unsafe impl<T> Send for Ptr<T> {}

impl<T: Copy> Ptr<T> {
    fn get(self) -> T {
        self.0
    }
}

/// A call's answer, or the base's error number.
fn check(base: *mut c_void, answer: i32) -> Result<i32, i32> {
    if answer < 0 {
        Err(unsafe { raw::errno(base) })
    } else {
        Ok(answer)
    }
}

/// `call` on the net task: an error number as an `io::Error`.
fn net<T: Send>(call: impl FnOnce(*mut c_void) -> Result<T, i32> + Send) -> io::Result<T> {
    on_net_task(call)?.map_err(io::Error::from_raw_os_error)
}

/// `call` on the net task, which may answer EWOULDBLOCK: at once in
/// non-blocking mode, else again whenever the socket is ready, within
/// the timeout for `interest`.
fn waiting<T: Send>(
    fd: RawSocket,
    interest: Interest,
    mut call: impl FnMut(*mut c_void) -> Result<T, i32> + Send,
) -> io::Result<T> {
    let mode = mode(fd);
    if mode.nonblocking {
        return net(call);
    }
    let timeout = match interest {
        Interest::Readable => mode.read_timeout,
        Interest::Writable => mode.write_timeout,
    };
    when_ready(fd, interest, timeout, move |base| call(base))
}

/// The address a call wrote: `length` bytes of `bytes`.
fn address_of(bytes: &[u8; 128], length: socklen_t) -> SockAddr {
    let mut storage = SockAddrStorage::zeroed();
    let length = min(length as usize, bytes.len());
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&mut storage as *mut SockAddrStorage).cast::<u8>(),
            length,
        );
        SockAddr::new(storage, length as socklen_t)
    }
}

/// An address's bytes, for a call on the net task.
fn bytes_of(address: &SockAddr) -> ([u8; 128], u32) {
    let mut bytes = [0u8; 128];
    let length = min(address.len() as usize, bytes.len());
    unsafe { ptr::copy_nonoverlapping(address.as_ptr().cast::<u8>(), bytes.as_mut_ptr(), length) };
    (bytes, length as u32)
}

/// A socket made non-blocking in the library, as every socket is; closed
/// if it cannot be.
fn make_nonblocking(base: *mut c_void, fd: i32) -> Result<i32, i32> {
    let mut on = 1i32;
    if let Err(code) = check(base, unsafe {
        raw::ioctl(base, fd, FIONBIO, (&mut on as *mut i32).cast())
    }) {
        unsafe { raw::close(base, fd) };
        return Err(code);
    }
    Ok(fd)
}

pub(crate) fn socket(family: c_int, ty: c_int, protocol: c_int) -> io::Result<RawSocket> {
    net(move |base| {
        let fd = check(base, unsafe { raw::socket(base, family, ty, protocol) })?;
        make_nonblocking(base, fd)
    })
}

pub(crate) fn bind(socket: RawSocket, addr: &SockAddr) -> io::Result<()> {
    let (bytes, length) = bytes_of(addr);
    net(move |base| {
        check(base, unsafe { raw::bind(base, socket, bytes.as_ptr().cast(), length) }).map(drop)
    })
}

pub(crate) fn connect(socket: RawSocket, addr: &SockAddr) -> io::Result<()> {
    let (bytes, length) = bytes_of(addr);
    let started = net(move |base| {
        check(base, unsafe {
            raw::connect(base, socket, bytes.as_ptr().cast(), length)
        })
        .map(drop)
    });
    match started {
        Err(ref e) if e.raw_os_error() == Some(EINPROGRESS) && !mode(socket).nonblocking => {
            connected(socket, mode(socket).write_timeout)
        }
        done => done,
    }
}

/// Until `socket`'s connect is made, or has failed, or `timeout` has
/// passed (WouldBlock then).
fn connected(socket: RawSocket, timeout: Option<Duration>) -> io::Result<()> {
    when_ready(socket, Interest::Writable, timeout, move |base| unsafe {
        let mut error = 0i32;
        let mut length = size_of::<i32>() as u32;
        let asked = raw::getsockopt(
            base,
            socket,
            SOL_SOCKET,
            SO_ERROR,
            (&mut error as *mut i32).cast(),
            &mut length,
        );
        check(base, asked)?;
        if error != 0 {
            return Err(error);
        }
        let mut peer = [0u8; 128];
        let mut length = peer.len() as u32;
        match check(
            base,
            raw::getpeername(base, socket, peer.as_mut_ptr().cast(), &mut length),
        ) {
            Ok(_) => Ok(()),
            // Not yet: made again once the socket is writable.
            Err(ENOTCONN) => Err(EWOULDBLOCK),
            Err(error) => Err(error),
        }
    })
}

pub(crate) fn poll_connect(socket: &crate::Socket, timeout: Duration) -> io::Result<()> {
    match connected(socket.as_raw(), Some(timeout)) {
        Err(ref e) if e.raw_os_error() == Some(EWOULDBLOCK) => {
            Err(io::ErrorKind::TimedOut.into())
        }
        done => done,
    }
}

pub(crate) fn listen(socket: RawSocket, backlog: c_int) -> io::Result<()> {
    net(move |base| check(base, unsafe { raw::listen(base, socket, backlog) }).map(drop))
}

pub(crate) fn accept(socket: RawSocket) -> io::Result<(RawSocket, SockAddr)> {
    let (fd, bytes, length) = waiting(socket, Interest::Readable, move |base| {
        let mut bytes = [0u8; 128];
        let mut length = bytes.len() as u32;
        let fd = check(base, unsafe {
            raw::accept(base, socket, bytes.as_mut_ptr().cast(), &mut length)
        })?;
        Ok((make_nonblocking(base, fd)?, bytes, length))
    })?;
    Ok((fd, address_of(&bytes, length)))
}

pub(crate) fn getsockname(socket: RawSocket) -> io::Result<SockAddr> {
    let (bytes, length) = net(move |base| {
        let mut bytes = [0u8; 128];
        let mut length = bytes.len() as u32;
        check(base, unsafe {
            raw::getsockname(base, socket, bytes.as_mut_ptr().cast(), &mut length)
        })?;
        Ok((bytes, length))
    })?;
    Ok(address_of(&bytes, length))
}

pub(crate) fn getpeername(socket: RawSocket) -> io::Result<SockAddr> {
    let (bytes, length) = net(move |base| {
        let mut bytes = [0u8; 128];
        let mut length = bytes.len() as u32;
        check(base, unsafe {
            raw::getpeername(base, socket, bytes.as_mut_ptr().cast(), &mut length)
        })?;
        Ok((bytes, length))
    })?;
    Ok(address_of(&bytes, length))
}

pub(crate) fn try_clone(_socket: RawSocket) -> io::Result<RawSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bsdsocket.library cannot duplicate a socket",
    ))
}

pub(crate) fn set_nonblocking(socket: RawSocket, nonblocking: bool) -> io::Result<()> {
    change(socket, |mode| mode.nonblocking = nonblocking);
    Ok(())
}

pub(crate) fn nonblocking(socket: RawSocket) -> io::Result<bool> {
    Ok(mode(socket).nonblocking)
}

pub(crate) fn shutdown(socket: RawSocket, how: Shutdown) -> io::Result<()> {
    let how = match how {
        Shutdown::Write => SHUT_WR,
        Shutdown::Read => SHUT_RD,
        Shutdown::Both => SHUT_RDWR,
    };
    net(move |base| check(base, unsafe { raw::shutdown(base, socket, how) }).map(drop))
}

/// Up to `length` bytes into `buffer`, and the sender's address.
fn receive(
    socket: RawSocket,
    buffer: *mut u8,
    length: usize,
    flags: c_int,
) -> io::Result<(usize, [u8; 128], socklen_t)> {
    let buffer = Ptr(buffer);
    let length = min(length, MAX_BUF_LEN) as u32;
    waiting(socket, Interest::Readable, move |base| {
        let mut from = [0u8; 128];
        let mut from_length = from.len() as u32;
        let got = check(base, unsafe {
            raw::recvfrom(
                base,
                socket,
                buffer.get(),
                length,
                flags as u32,
                from.as_mut_ptr().cast(),
                &mut from_length,
            )
        })?;
        Ok((got as usize, from, from_length))
    })
}

/// `length` bytes of `data`, to `to` or to the connected peer.
fn transmit(
    socket: RawSocket,
    data: *const u8,
    length: usize,
    to: Option<&SockAddr>,
    flags: c_int,
) -> io::Result<usize> {
    let data = Ptr(data);
    let length = min(length, MAX_BUF_LEN) as u32;
    let to = to.map(bytes_of);
    waiting(socket, Interest::Writable, move |base| {
        let (to, to_length) = match &to {
            Some((bytes, length)) => (bytes.as_ptr().cast::<c_void>(), *length),
            None => (ptr::null(), 0),
        };
        let sent = check(base, unsafe {
            raw::sendto(base, socket, data.get(), length, flags as u32, to, to_length)
        })?;
        Ok(sent as usize)
    })
}

pub(crate) fn recv(
    socket: RawSocket,
    buf: &mut [MaybeUninit<u8>],
    flags: c_int,
) -> io::Result<usize> {
    receive(socket, buf.as_mut_ptr().cast(), buf.len(), flags).map(|(got, _, _)| got)
}

/// The first buffer that has room: a stream's read may fill less than it
/// is given, and a datagram that does not fit is cut (`is_truncated`).
fn first_room<'b>(bufs: &'b mut [crate::MaybeUninitSlice<'_>]) -> (*mut u8, usize) {
    bufs.iter_mut()
        .map(|buf| &mut **buf)
        .find(|buf| !buf.is_empty())
        .map_or((ptr::null_mut(), 0), |buf| (buf.as_mut_ptr().cast(), buf.len()))
}

pub(crate) fn recv_vectored(
    socket: RawSocket,
    bufs: &mut [crate::MaybeUninitSlice<'_>],
    flags: c_int,
) -> io::Result<(usize, RecvFlags)> {
    let (buffer, length) = first_room(bufs);
    receive(socket, buffer, length, flags).map(|(got, _, _)| (got, RecvFlags(0)))
}

pub(crate) fn recv_from(
    socket: RawSocket,
    buf: &mut [MaybeUninit<u8>],
    flags: c_int,
) -> io::Result<(usize, SockAddr)> {
    let (got, from, length) = receive(socket, buf.as_mut_ptr().cast(), buf.len(), flags)?;
    Ok((got, address_of(&from, length)))
}

pub(crate) fn peek_sender(socket: RawSocket) -> io::Result<SockAddr> {
    let mut byte = [MaybeUninit::<u8>::uninit(); 1];
    let (_, from, length) = receive(socket, byte.as_mut_ptr().cast(), 1, MSG_PEEK)?;
    Ok(address_of(&from, length))
}

pub(crate) fn recv_from_vectored(
    socket: RawSocket,
    bufs: &mut [crate::MaybeUninitSlice<'_>],
    flags: c_int,
) -> io::Result<(usize, RecvFlags, SockAddr)> {
    let (buffer, length) = first_room(bufs);
    let (got, from, from_length) = receive(socket, buffer, length, flags)?;
    Ok((got, RecvFlags(0), address_of(&from, from_length)))
}

pub(crate) fn send(socket: RawSocket, buf: &[u8], flags: c_int) -> io::Result<usize> {
    transmit(socket, buf.as_ptr(), buf.len(), None, flags)
}

pub(crate) fn send_vectored(
    socket: RawSocket,
    bufs: &[IoSlice<'_>],
    flags: c_int,
) -> io::Result<usize> {
    let buf = bufs.iter().find(|buf| !buf.is_empty()).map_or(&[][..], |buf| &**buf);
    transmit(socket, buf.as_ptr(), buf.len(), None, flags)
}

pub(crate) fn send_to(
    socket: RawSocket,
    buf: &[u8],
    addr: &SockAddr,
    flags: c_int,
) -> io::Result<usize> {
    transmit(socket, buf.as_ptr(), buf.len(), Some(addr), flags)
}

pub(crate) fn send_to_vectored(
    socket: RawSocket,
    bufs: &[IoSlice<'_>],
    addr: &SockAddr,
    flags: c_int,
) -> io::Result<usize> {
    let buf = bufs.iter().find(|buf| !buf.is_empty()).map_or(&[][..], |buf| &**buf);
    transmit(socket, buf.as_ptr(), buf.len(), Some(addr), flags)
}

pub(crate) fn sendmsg(
    _socket: RawSocket,
    _msg: &MsgHdr<'_, '_, '_>,
    _flags: c_int,
) -> io::Result<usize> {
    Err(no_msg())
}

fn no_msg() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "bsdsocket.library has no sendmsg or recvmsg",
    )
}

/// A timeout, which is kept here: the library's own (SO_RCVTIMEO) would
/// make the net task wait.
pub(crate) fn timeout_opt(fd: RawSocket, _level: c_int, name: c_int) -> io::Result<Option<Duration>> {
    let mode = mode(fd);
    Ok(if name == SO_RCVTIMEO {
        mode.read_timeout
    } else {
        mode.write_timeout
    })
}

pub(crate) fn set_timeout_opt(
    fd: RawSocket,
    _level: c_int,
    name: c_int,
    duration: Option<Duration>,
) -> io::Result<()> {
    if duration == Some(Duration::ZERO) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot set a 0 duration timeout",
        ));
    }
    change(fd, |mode| {
        if name == SO_RCVTIMEO {
            mode.read_timeout = duration;
        } else {
            mode.write_timeout = duration;
        }
    });
    Ok(())
}

/// Keepalive on: the stack's probes, at its own times - it has no option
/// for the time, the interval or the count, so those are refused.
pub(crate) fn set_tcp_keepalive(socket: RawSocket, keepalive: &TcpKeepalive) -> io::Result<()> {
    unsafe { setsockopt(socket, SOL_SOCKET, SO_KEEPALIVE, 1 as c_int)? };
    if keepalive.time.is_some() || keepalive.interval.is_some() || keepalive.retries.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "keepalive is on, at the stack's own times: it has no option for them",
        ));
    }
    Ok(())
}

/// Caller must ensure `T` is the correct type for `level` and `optname`.
pub(crate) unsafe fn getsockopt<T>(socket: RawSocket, level: c_int, optname: c_int) -> io::Result<T> {
    let mut value: MaybeUninit<T> = MaybeUninit::uninit();
    let at = Ptr(value.as_mut_ptr().cast::<c_void>());
    let size = size_of::<T>() as u32;
    net(move |base| {
        let mut length = size;
        check(base, unsafe {
            raw::getsockopt(base, socket, level, optname, at.get(), &mut length)
        })
        .map(drop)
    })?;
    Ok(unsafe { value.assume_init() })
}

/// Caller must ensure `T` is the correct type for `level` and `optname`.
pub(crate) unsafe fn setsockopt<T>(
    socket: RawSocket,
    level: c_int,
    optname: c_int,
    optval: T,
) -> io::Result<()> {
    let at = Ptr((&optval as *const T).cast::<c_void>());
    let size = size_of::<T>() as u32;
    net(move |base| {
        check(base, unsafe {
            raw::setsockopt(base, socket, level, optname, at.get(), size)
        })
        .map(drop)
    })
}

pub(crate) const fn to_in_addr(addr: &Ipv4Addr) -> in_addr {
    // The address in network order whatever the machine's: its bytes as
    // they are.
    in_addr {
        s_addr: u32::from_ne_bytes(addr.octets()),
    }
}

pub(crate) fn from_in_addr(in_addr: in_addr) -> Ipv4Addr {
    Ipv4Addr::from(in_addr.s_addr.to_ne_bytes())
}

pub(crate) const fn to_in6_addr(addr: &Ipv6Addr) -> in6_addr {
    in6_addr {
        s6_addr: addr.octets(),
    }
}

pub(crate) fn from_in6_addr(addr: in6_addr) -> Ipv6Addr {
    Ipv6Addr::from(addr.s6_addr)
}

pub(crate) fn to_mreqn(
    multiaddr: &Ipv4Addr,
    interface: &crate::socket::InterfaceIndexOrAddress,
) -> IpMreq {
    IpMreq {
        imr_multiaddr: to_in_addr(multiaddr),
        imr_interface: match interface {
            crate::socket::InterfaceIndexOrAddress::Index(index) => to_in_addr(&(*index).into()),
            crate::socket::InterfaceIndexOrAddress::Address(address) => to_in_addr(address),
        },
    }
}

pub(crate) fn unix_sockaddr(_path: &Path) -> io::Result<SockAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bsdsocket.library has no Unix domain sockets",
    ))
}

impl AsRawSocket for crate::Socket {
    fn as_raw_socket(&self) -> StdRawSocket {
        self.as_raw()
    }
}

impl IntoRawSocket for crate::Socket {
    fn into_raw_socket(self) -> StdRawSocket {
        self.into_raw()
    }
}

impl FromRawSocket for crate::Socket {
    unsafe fn from_raw_socket(socket: StdRawSocket) -> crate::Socket {
        crate::Socket::from_raw(socket)
    }
}
