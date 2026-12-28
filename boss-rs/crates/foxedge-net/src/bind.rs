//! Exclusive loopback listener. On Windows `SO_EXCLUSIVEADDRUSE` is set BEFORE bind so another local process cannot share the port
//! (plain SO_REUSEADDR on Windows lets a second process steal it). On Unix `SO_REUSEADDR` stays off.
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};

pub fn bind_exclusive_loopback(port: u16) -> std::io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(windows)]
    socket.set_exclusive_address(true)?;
    #[cfg(not(windows))]
    socket.set_reuse_address(false)?;
    socket.bind(&SockAddr::from(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        port,
    ))))?;
    socket.listen(128)?;
    Ok(TcpListener::from(socket))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn second_bind_to_the_same_port_fails() {
        let first = bind_exclusive_loopback(0).unwrap();
        let port = first.local_addr().unwrap().port();
        assert!(first.local_addr().unwrap().ip().is_loopback());
        assert!(
            bind_exclusive_loopback(port).is_err(),
            "a second owner must not be able to share the port"
        );
    }
}
