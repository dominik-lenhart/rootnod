//! Who is calling: on the Unix socket the kernel's `SO_PEERCRED`; on loopback TCP the owner of the client's socket,
//! asked from the kernel with `sock_diag` (`NETLINK_SOCK_DIAG`, `SOCK_DIAG_BY_FAMILY`, an exact lookup of the
//! connection's four-tuple). A connection that is not loopback, or whose client socket the kernel no longer knows, is
//! refused. Like `SO_PEERCRED`, the uid is the one that created the client socket.

use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, setsockopt, socket, sockopt,
};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const IPPROTO_TCP: u8 = 6;
/// `TCP_ESTABLISHED`: the only state a client socket may be in (not `TIME_WAIT`, whose uid the kernel reports as 0).
const TCP_ESTABLISHED: u8 = 1;
const NLMSG_HDR: usize = 16;
/// `inet_diag_msg`: family, state, timer, retrans (4), the socket id (48), expires, rqueue, wqueue (12), then uid.
const UID_OFFSET: usize = 4 + 48 + 12;

/// The 48-byte `inet_diag_sockid` of the socket at `src` connected to `dst`.
fn sockid(src: SocketAddr, dst: SocketAddr) -> [u8; 48] {
    let mut id = [0u8; 48];
    id[0..2].copy_from_slice(&src.port().to_be_bytes());
    id[2..4].copy_from_slice(&dst.port().to_be_bytes());
    let put = |buf: &mut [u8], ip: IpAddr| match ip {
        IpAddr::V4(v) => buf[..4].copy_from_slice(&v.octets()),
        IpAddr::V6(v) => buf[..16].copy_from_slice(&v.octets()),
    };
    put(&mut id[4..20], src.ip());
    put(&mut id[20..36], dst.ip());
    // idiag_if 0, idiag_cookie INET_DIAG_NOCOOKIE.
    id[40..48].copy_from_slice(&[0xff; 8]);
    id
}

/// The request for the socket at `src` connected to `dst` (`nlmsghdr` + `inet_diag_req_v2`).
pub fn request(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(NLMSG_HDR + 56);
    m.extend_from_slice(&72u32.to_ne_bytes());
    m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    let family = if src.is_ipv4() { nix::libc::AF_INET } else { nix::libc::AF_INET6 };
    m.push(u8::try_from(family).unwrap_or(0));
    m.push(IPPROTO_TCP);
    m.extend_from_slice(&[0, 0]);
    // idiag_states: established sockets only.
    m.extend_from_slice(&(1u32 << TCP_ESTABLISHED).to_ne_bytes());
    m.extend_from_slice(&sockid(src, dst));
    m
}

/// The uid in the kernel's answer to [`request`], if it describes the established socket at `src` connected to `dst`
/// and is not 0. Root never needs the proxy, and the kernel reports uid 0 for sockets no process owns any more (a
/// `TIME_WAIT` socket, a closed connection), so 0 is refused rather than taken as root.
pub fn parse(reply: &[u8], src: SocketAddr, dst: SocketAddr) -> Result<u32, String> {
    let u32_at = |b: &[u8], i: usize| b.get(i..i + 4).and_then(|s| s.try_into().ok()).map(u32::from_ne_bytes);
    let len = u32_at(reply, 0).ok_or("short sock_diag reply")? as usize;
    let kind = reply.get(4..6).map(|t| u16::from_ne_bytes([t[0], t[1]])).ok_or("short sock_diag reply")?;
    let msg = reply.get(NLMSG_HDR..len.min(reply.len())).ok_or("short sock_diag reply")?;
    match kind {
        NLMSG_ERROR => {
            let errno = u32_at(msg, 0).map_or(0, |e| -(e as i32));
            Err(format!("the kernel does not know the client socket (errno {errno})"))
        }
        SOCK_DIAG_BY_FAMILY => {
            let want = sockid(src, dst);
            // Ports and addresses must be the client's (the cookie and interface are the kernel's).
            if msg.get(4..40) != Some(&want[..36]) {
                return Err("sock_diag answered for another socket".into());
            }
            if msg.get(1) != Some(&TCP_ESTABLISHED) {
                return Err("the client socket is not connected".into());
            }
            match u32_at(msg, UID_OFFSET).ok_or("short sock_diag reply")? {
                0 => Err("uid 0 is never served (root, or a socket no process owns)".into()),
                uid => Ok(uid),
            }
        }
        _ => Err("unexpected sock_diag reply".into()),
    }
}

/// The uid that owns the client end of a loopback TCP connection: `peer` is the client's address, `local` ours.
pub fn tcp_peer_uid(peer: SocketAddr, local: SocketAddr) -> Result<u32, String> {
    if !peer.ip().is_loopback() || !local.ip().is_loopback() {
        return Err("only loopback connections are served".into());
    }
    let fd = socket(AddressFamily::Netlink, SockType::Datagram, SockFlag::SOCK_CLOEXEC, SockProtocol::NetlinkSockDiag)
        .map_err(|e| format!("sock_diag: {e}"))?;
    setsockopt(&fd, sockopt::ReceiveTimeout, &nix::sys::time::TimeVal::new(2, 0))
        .map_err(|e| format!("sock_diag: {e}"))?;
    let seq = std::process::id();
    sendto(fd.as_raw_fd(), &request(peer, local, seq), &NetlinkAddr::new(0, 0), MsgFlags::empty())
        .map_err(|e| format!("sock_diag: {e}"))?;
    let mut buf = [0u8; 8192];
    let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::empty()).map_err(|e| format!("sock_diag: {e}"))?;
    parse(&buf[..n], peer, local)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_uid_of_a_loopback_client_is_its_creators() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, peer) = l.accept().unwrap();
        let me = nix::unistd::getuid().as_raw();
        assert_eq!(tcp_peer_uid(peer, s.local_addr().unwrap()).unwrap(), me);
        // The server's own end is not the client's: swapping the ends answers for the listener side, which is ours
        // too, but a port nobody uses is unknown to the kernel.
        let gone = SocketAddr::from(([127, 0, 0, 1], 1));
        assert!(tcp_peer_uid(gone, s.local_addr().unwrap()).is_err());
        drop(c);
        assert!(tcp_peer_uid("10.0.0.1:5".parse().unwrap(), s.local_addr().unwrap()).is_err());
    }

    #[test]
    fn a_reply_for_another_socket_is_refused() {
        let (a, b): (SocketAddr, SocketAddr) = ("127.0.0.1:4000".parse().unwrap(), "127.0.0.1:8436".parse().unwrap());
        let mut reply = vec![0u8; NLMSG_HDR + 72];
        let len = u32::try_from(reply.len()).unwrap();
        reply[0..4].copy_from_slice(&len.to_ne_bytes());
        reply[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        reply[NLMSG_HDR + 1] = TCP_ESTABLISHED;
        reply[NLMSG_HDR + 4..NLMSG_HDR + 52].copy_from_slice(&sockid(a, b));
        reply[NLMSG_HDR + UID_OFFSET..NLMSG_HDR + UID_OFFSET + 4].copy_from_slice(&1234u32.to_ne_bytes());
        assert_eq!(parse(&reply, a, b).unwrap(), 1234);
        assert!(parse(&reply, "127.0.0.1:4001".parse().unwrap(), b).is_err());
        assert!(parse(&reply[..20], a, b).is_err());
    }

    #[test]
    fn uid_0_and_sockets_that_are_not_established_are_refused() {
        let (a, b): (SocketAddr, SocketAddr) = ("127.0.0.1:4000".parse().unwrap(), "127.0.0.1:8436".parse().unwrap());
        let reply = |state: u8, uid: u32| {
            let mut r = vec![0u8; NLMSG_HDR + 72];
            let len = u32::try_from(r.len()).unwrap();
            r[0..4].copy_from_slice(&len.to_ne_bytes());
            r[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
            r[NLMSG_HDR + 1] = state;
            r[NLMSG_HDR + 4..NLMSG_HDR + 52].copy_from_slice(&sockid(a, b));
            r[NLMSG_HDR + UID_OFFSET..NLMSG_HDR + UID_OFFSET + 4].copy_from_slice(&uid.to_ne_bytes());
            r
        };
        assert_eq!(parse(&reply(TCP_ESTABLISHED, 1000), a, b).unwrap(), 1000);
        assert!(parse(&reply(TCP_ESTABLISHED, 0), a, b).unwrap_err().contains("uid 0"));
        // TIME_WAIT (6), CLOSE_WAIT (8), LISTEN (10).
        for state in [6, 8, 10] {
            assert!(parse(&reply(state, 1000), a, b).unwrap_err().contains("not connected"), "{state}");
        }
        // The request asks for established sockets only.
        let req = request(a, b, 1);
        assert_eq!(req[NLMSG_HDR + 4..NLMSG_HDR + 8], (1u32 << TCP_ESTABLISHED).to_ne_bytes());
    }
}
