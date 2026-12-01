//! Transfer listening sockets over a private Unix socket pair during binary replacement.
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketType, recvmsg, sendmsg, sockopt,
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    net::TcpListener,
    os::{fd::AsFd, unix::net::UnixDatagram},
};

const LISTENER: u8 = b'L';
const END: u8 = b'E';
const READY: u8 = b'R';

/// Send a duplicate of one listening socket. The sender retains ownership.
///
/// # Errors
/// Returns an error if the descriptor cannot be transferred.
pub fn send_listener(
    channel: &UnixDatagram,
    socket: &impl AsFd,
    backlog: Option<i32>,
) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let descriptors = [socket.as_fd()];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other("insufficient descriptor message buffer"));
    }
    let mut record = [LISTENER; 5];
    record[1..].copy_from_slice(&backlog.unwrap_or(0).to_be_bytes());
    sendmsg(
        channel,
        &[IoSlice::new(&record)],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// End the socket list.
///
/// # Errors
/// Returns an error if the successor cannot receive the marker.
pub fn finish_listeners(channel: &UnixDatagram) -> io::Result<()> {
    channel.send(&[END]).map(|_| ())
}

/// Receive one TCP listening socket, or the end of the listener list.
/// Call before starting the runtime or spawning any threads.
///
/// # Errors
/// Rejects missing or extra descriptors, invalid records, and non-TCP sockets.
pub fn receive_listener(channel: &UnixDatagram) -> io::Result<Option<(TcpListener, Option<i32>)>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut record = [0; 5];
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    let msg = recvmsg(
        channel,
        &mut [IoSliceMut::new(&mut record)],
        &mut control,
        flags,
    )?;
    if msg
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(io::Error::other("truncated upgrade message"));
    }

    let mut received = None;
    for message in control.drain() {
        let RecvAncillaryMessage::ScmRights(descriptors) = message else {
            return Err(io::Error::other("unexpected upgrade control message"));
        };
        for fd in descriptors {
            if received.replace(fd).is_some() {
                return Err(io::Error::other("expected exactly one listener"));
            }
        }
    }
    match (record[0], msg.bytes, received) {
        (END, 1, None) => Ok(None),
        (LISTENER, 5, Some(fd)) => {
            #[cfg(not(target_os = "linux"))]
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
            if sockopt::socket_type(&fd)? != SocketType::STREAM {
                return Err(io::Error::other("expected TCP listener"));
            }
            #[cfg(target_os = "linux")]
            if !sockopt::socket_acceptconn(&fd)? {
                return Err(io::Error::other("expected a listening socket"));
            }
            let listener = TcpListener::from(fd);
            // local_addr checks for an IPv4/IPv6 endpoint on both supported platforms.
            listener.local_addr()?;
            let [_, a, b, c, d] = record;
            let backlog = i32::from_be_bytes([a, b, c, d]);
            Ok(Some((listener, (backlog != 0).then_some(backlog))))
        }
        _ => Err(io::Error::other("invalid upgrade listener record")),
    }
}

/// Confirm the successor has published its PID and prepared its listeners.
///
/// # Errors
/// Returns an error if the parent cannot receive the acknowledgement.
pub fn acknowledge_ready(channel: &UnixDatagram) -> io::Result<()> {
    channel.send(&[READY]).map(|_| ())
}

/// Wait for a successor's readiness acknowledgement using the channel's timeout.
///
/// # Errors
/// Rejects a timeout or invalid acknowledgement.
pub fn wait_ready(channel: &UnixDatagram) -> io::Result<()> {
    let mut message = [0; 2];
    if channel.recv(&mut message)? != 1 || message[0] != READY {
        return Err(io::Error::other(
            "invalid upgrade readiness acknowledgement",
        ));
    }
    Ok(())
}
