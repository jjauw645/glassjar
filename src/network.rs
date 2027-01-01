//! Correlate sampled socket inodes with selected processes. Never read payloads.
use crate::watch::Member;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

fn address(field: &str) -> Option<SocketAddr> {
    let (hex, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if port == 0 || !hex.is_ascii() { return None; }
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match hex.len() {
        8 => IpAddr::from(word(hex)?),
        32 => {
            let mut bytes = [0; 16];
            for (index, chunk) in bytes.chunks_mut(4).enumerate() {
                chunk.copy_from_slice(&word(&hex[index * 8..index * 8 + 8])?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn row(line: &str) -> Option<(u64, &str)> {
    let mut fields = line.split_ascii_whitespace();
    let remote = fields.nth(2)?;
    if fields.next()? != "01" { return None; }
    let inode = fields.nth(5)?.parse().ok()?;
    Some((inode, remote))
}

fn descriptors(member: &Member) -> io::Result<Vec<(u64, PathBuf)>> {
    let pid = member.process.pid;
    if fs::read_link(format!("/proc/{pid}/ns/net"))? != fs::read_link("/proc/self/ns/net")? {
        return Err(io::Error::other("different network namespace"));
    }
    let mut found = Vec::new();
    for fd in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let path = fd?.path();
        let target = match fs::read_link(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        if let Some(inode) = target.to_str().and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse().ok()) {
            found.push((inode, path));
        }
    }
    Ok(found)
}

#[derive(Default)]
pub struct Sampler {
    peers: BTreeSet<(Member, u64, String)>,
    gaps: BTreeSet<(Member, String)>,
}

impl Sampler {
    pub fn sample(&mut self, dir: &Path, members: &BTreeSet<Member>) -> io::Result<()> {
        let mut owners = BTreeMap::<u64, Vec<(&Member, PathBuf)>>::new();
        let mut gaps = BTreeSet::new();
        let mut peers = BTreeSet::new();
        for member in members {
            match descriptors(member) {
                Ok(sockets) => {
                    for (inode, path) in sockets {
                        owners.entry(inode).or_default().push((member, path));
                    }
                }
                Err(error) if member.process.live() => {
                    gaps.insert((member.clone(), format!("socket access: {error}")));
                }
                Err(_) => (),
            }
        }
        if !owners.is_empty() {
            for table in ["tcp", "tcp6", "udp", "udp6"] {
                let mut read = || -> io::Result<()> {
                    let file = File::open(format!("/proc/self/net/{table}"))?;
                    for line in BufReader::new(file).lines().skip(1) {
                        let line = line?;
                        let Some((inode, field)) = row(&line) else { continue };
                        let Some(matches) = owners.get(&inode) else { continue };
                        let Some(peer) = address(field) else { continue };
                        let socket = PathBuf::from(format!("socket:[{inode}]"));
                        for (member, path) in matches {
                            if fs::read_link(path).is_ok_and(|link| link == socket)
                                && member.process.live() {
                                peers.insert(((*member).clone(), inode, format!("{table} {peer}")));
                            }
                        }
                    }
                    Ok(())
                };
                if let Err(error) = read() {
                    for (member, _) in owners.values().flatten() {
                        gaps.insert(((*member).clone(), format!("{table} unavailable: {error}")));
                    }
                }
            }
        }
        for (member, _, detail) in peers.difference(&self.peers) {
            member.record(dir, "PEER", detail)?;
        }
        for (member, detail) in gaps.difference(&self.gaps) {
            member.record(dir, "GAP", detail)?;
        }
        self.peers = peers;
        self.gaps = gaps;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_sockets_only() {
        assert_eq!(row("0: local 0100007F:01BB 01 0 0 0 1000 0 987 1"), Some((987, "0100007F:01BB")));
        assert!(row("0: local 00000000:0000 0A 0 0 0 1000 0 987 1").is_none());
        assert!(row("0: incomplete").is_none());
        assert!(address("00000000:0000").is_none());
        assert!(address("malformed").is_none());
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn loopback_addresses() {
        assert_eq!(address("0100007F:01BB").unwrap().to_string(), "127.0.0.1:443");
        assert_eq!(address("00000000000000000000000001000000:0050").unwrap().to_string(), "[::1]:80");
    }
}
