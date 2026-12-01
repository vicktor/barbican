#![forbid(unsafe_code)]
//! Pass two live listening sockets to a freshly executed test process.
use barbican_control::sockets::{
    acknowledge_ready, finish_listeners, receive_listener, send_listener, wait_ready,
};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixDatagram,
    },
    process::{Command, Stdio},
    time::Duration,
};

const CHILD: &str = "BARBICAN_TEST_SOCKET_CHILD";

#[test]
fn transfers_two_bound_sockets_across_exec() -> io::Result<()> {
    if std::env::var_os(CHILD).is_some() {
        let control = UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
        let first = receive_listener(&control)?.unwrap();
        assert!(first.activated);
        assert_eq!(first.backlog, Some(127));
        let first = first.socket;
        let second = receive_listener(&control)?.unwrap();
        assert!(!second.activated);
        assert!(second.backlog.is_none());
        let second = second.socket;
        assert!(receive_listener(&control)?.is_none());
        for fd in [&first, &second] {
            assert!(rustix::io::fcntl_getfd(fd)?.contains(rustix::io::FdFlags::CLOEXEC));
        }
        acknowledge_ready(&control)?;
        first.accept()?.0.write_all(b"first")?;
        second.accept()?.0.write_all(b"second")?;
        return Ok(());
    }

    let (parent, client) = UnixDatagram::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(5)))?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    let first = TcpListener::bind("127.0.0.1:0")?;
    let second = TcpListener::bind("127.0.0.1:0")?;
    let addresses = [first.local_addr()?, second.local_addr()?];
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "transfers_two_bound_sockets_across_exec"])
        .env(CHILD, "1")
        .stdin(Stdio::from(OwnedFd::from(client)))
        .spawn()?;
    let result = (|| {
        for (socket, backlog) in [(&first, Some(127)), (&second, None)] {
            send_listener(&parent, socket, backlog, backlog.is_some())?;
        }
        finish_listeners(&parent)?;
        wait_ready(&parent)?;
        // The retiring process keeps its listeners until its successor is ready.
        drop((first, second));
        for (addr, expected) in addresses.into_iter().zip(["first", "second"]) {
            let mut connection = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
            connection.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut body = String::new();
            connection.read_to_string(&mut body)?;
            if body != expected {
                return Err(io::Error::other("successor accepted on the wrong socket"));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    assert!(status.success());
    Ok(())
}

#[test]
fn rejects_incomplete_records_and_invalid_readiness() -> io::Result<()> {
    let (sender, receiver) = UnixDatagram::pair()?;
    sender.send(b"L")?;
    assert!(receive_listener(&receiver).is_err());
    sender.send(b"EE")?;
    assert!(receive_listener(&receiver).is_err());
    send_listener(&sender, &sender, None, false)?;
    assert!(receive_listener(&receiver).is_err());
    sender.send(b"Ready")?;
    assert!(wait_ready(&receiver).is_err());
    Ok(())
}
