//! 外网直连, the host's side: viewers from other networks come in through a door (crates/p2p), each of
//! their connections as one from this computer, to be treated as from the open internet.

use crate::server::{Server, Through};
use crate::{log, udp::Udp};
use anyhow::{Context, Result};
use std::any::Any;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use uulan_core::known::DoorAt;

const KEY_FILE: &str = "p2p-key";

#[derive(Default)]
pub(crate) struct Doorway(Mutex<Option<(uulan_p2p::Door, String)>>);

impl Doorway {
    /// Where viewers find the door, while it is open.
    pub fn at(&self) -> DoorAt {
        let (id, relay) = self.0.lock().unwrap().as_ref().map(|(d, _)| d.address()).unwrap_or_default();
        DoorAt { id, relay }
    }
}

struct Inside {
    server: Weak<Server>,
    udp: Weak<Udp>,
    port: u16,
}

impl uulan_p2p::Inside for Inside {
    fn ports(&self) -> (u16, u16) {
        (self.port, self.udp.upgrade().map_or(0, |u| u.port))
    }

    fn enters(&self, local: SocketAddr, viewer: SocketAddr) -> Box<dyn Any + Send> {
        Box::new(self.server.upgrade().map(|s| s.tunnel_through(local, viewer, Through::Door)))
    }

    fn log(&self, line: &str) {
        log(line);
    }
}

impl Server {
    /// 允许从外网直连: opens the door or closes it (None). `at`: the server where viewers find this
    /// computer ("": iroh's). `dir`: where the door's key is kept, by which they know it.
    pub fn set_p2p(self: &Arc<Self>, at: Option<&str>, dir: &Path) -> Result<()> {
        let mut g = self.doorway.0.lock().unwrap();
        if g.as_ref().map(|(_, now)| now.as_str()) == at {
            return Ok(());
        }
        if g.take().is_some() {
            log("p2p: off");
        }
        if let Some(at) = at {
            let inside = Inside { server: Arc::downgrade(self), udp: Arc::downgrade(&self.udp), port: self.port() };
            let door = uulan_p2p::Door::open(key(dir)?, at, Arc::new(inside)).context("没能打开外网直连")?;
            *g = Some((door, at.to_string()));
            log(format!("p2p: on, found at {}", if at.is_empty() { "iroh's servers" } else { at }));
        }
        Ok(())
    }
}

fn key(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join(KEY_FILE);
    if let Some(k) = std::fs::read(&path).ok().and_then(|b| b.try_into().ok()) {
        return Ok(k);
    }
    let k = uulan_core::secure::random::<32>();
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::remove_file(&path);
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    // This user's only. (Someone who has it could stand in this computer's place, but gets no
    // session without the password.)
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    std::io::Write::write_all(&mut open.open(&path)?, &k)?;
    Ok(k)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_key_stays_the_same() {
        let dir = std::env::temp_dir().join(format!("uulan-p2p-key-{}", std::process::id()));
        let k = super::key(&dir).unwrap();
        assert_eq!(super::key(&dir).unwrap(), k);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join(super::KEY_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Damaged: made anew.
        std::fs::write(dir.join(super::KEY_FILE), b"short").unwrap();
        assert_ne!(super::key(&dir).unwrap(), k);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
