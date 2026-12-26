//! iroh's packets go out of the network card itself, past proxies (Surge, Clash and the like) that
//! take over the routes: these send each packet on by where it goes, so the other computer would see
//! another address than the one iroh found out, and the way through the routers would never open.

use netwatch::{BindOptions, IpFamily};
use socket2::SockRef;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Once;

/// Every UDP socket iroh opens from now on (each time anew: the card may have changed).
pub fn use_it() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        netwatch::set_default_bind_options(BindOptions::new().configure_socket(|s, family| match index() {
            Some(card) => bind(&SockRef::from(&s), family, card),
            None => Ok(()),
        }));
    });
}

/// IPv4 sockets of one's own there, up to `n` of them.
pub fn sockets(n: usize) -> Vec<tokio::net::UdpSocket> {
    let card = index();
    let one = |_| {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        s.set_nonblocking(true)?;
        if let Some(card) = card {
            bind(&SockRef::from(&s), IpFamily::V4, card)?;
        }
        tokio::net::UdpSocket::from_std(s)
    };
    more_files();
    (0..n).map_while(|i| one(i).ok()).collect()
}

/// That IPv4 socket, too.
pub fn keep_to(s: &SockRef<'_>) -> io::Result<()> {
    index().map_or(Ok(()), |card| bind(s, IpFamily::V4, card))
}

/// A Mac app may only have 256 open, sockets included, unless it asks for more.
fn more_files() {
    #[cfg(unix)]
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < 1024 {
            l.rlim_cur = l.rlim_max.min(1024);
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// (`NETWORK` says which.)
#[cfg(target_os = "android")]
fn index() -> Option<u32> {
    Some(0)
}

/// The card that leads to the internet. None: only something virtual does (a VPN), so as the system
/// decides.
#[cfg(not(target_os = "android"))]
fn index() -> Option<u32> {
    let real = |i: &netdev::Interface| i.is_up() && i.is_physical() && i.gateway.is_some() && !i.ipv4.is_empty();
    if let Some(i) = netdev::get_default_interface().ok().filter(real) {
        return Some(i.index);
    }
    netdev::get_interfaces().into_iter().find(real).map(|i| i.index)
}

#[cfg(target_vendor = "apple")]
fn bind(s: &SockRef<'_>, family: IpFamily, card: u32) -> io::Result<()> {
    let card = std::num::NonZeroU32::new(card);
    match family {
        IpFamily::V4 => s.bind_device_by_index_v4(card),
        IpFamily::V6 => s.bind_device_by_index_v6(card),
    }
}

#[cfg(windows)]
fn bind(s: &SockRef<'_>, family: IpFamily, card: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET};
    // (Only the IPv4 one is in network byte order.)
    let (level, name, card) = match family {
        IpFamily::V4 => (IPPROTO_IP.0, IP_UNICAST_IF, card.to_be()),
        IpFamily::V6 => (IPPROTO_IPV6.0, IPV6_UNICAST_IF, card),
    };
    let raw = SOCKET(s.as_raw_socket() as usize);
    match unsafe { setsockopt(raw, level, name, Some(&card.to_ne_bytes())) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Android's own number for the network to use (`Network.getNetworkHandle`), told by the app; 0: as
/// the system decides.
#[cfg(target_os = "android")]
pub static NETWORK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(target_os = "android")]
fn bind(s: &SockRef<'_>, _: IpFamily, _: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    #[link(name = "android")]
    unsafe extern "C" {
        fn android_setsocknetwork(network: u64, fd: std::ffi::c_int) -> std::ffi::c_int;
    }
    let network = NETWORK.load(std::sync::atomic::Ordering::Relaxed);
    if network != 0 {
        // (Refused by a VPN that lets nothing past it: then through it.)
        unsafe { android_setsocknetwork(network, s.as_raw_fd()) };
    }
    Ok(())
}

#[cfg(not(any(target_vendor = "apple", windows, target_os = "android")))]
fn bind(_: &SockRef<'_>, _: IpFamily, _: u32) -> io::Result<()> {
    Ok(())
}
