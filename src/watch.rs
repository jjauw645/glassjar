//! Foreground user-level watcher. Observe launches without wrapping or signaling them.
use crate::{changes, stamp, store};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Process {
    pub pid: u32,
    start: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Member {
    pub agent: PathBuf,
    pub root: Process,
    pub process: Process,
}

fn identity(pid: u32) -> io::Result<(Process, u32)> {
    // The command name can contain spaces, closing parentheses or non-UTF8 bytes.
    let data = fs::read(format!("/proc/{pid}/stat"))?;
    let tail = data.rsplit(|&b| b == b')').next().unwrap_or_default();
    let mut fields = std::str::from_utf8(tail).unwrap_or("").split_whitespace();
    if matches!(fields.next(), Some("Z" | "X")) {
        return Err(io::ErrorKind::NotFound.into());
    }
    let invalid = || io::Error::other("invalid process metadata");
    let parent = fields.next().and_then(|s| s.parse().ok()).ok_or_else(invalid)?;
    let start = fields.nth(17).and_then(|s| s.parse().ok()).ok_or_else(invalid)?;
    Ok((Process { pid, start }, parent))
}

impl Process {
    pub fn live(self) -> bool {
        identity(self.pid).is_ok_and(|(now, _)| now == self)
    }
}

type Tree = BTreeMap<u32, (Process, u32)>;
type Group = BTreeSet<Member>;

fn descendants(tree: &Tree, members: &mut Group) {
    let mut children = BTreeMap::<u32, Vec<Process>>::new();
    for &(child, parent) in tree.values() {
        children.entry(parent).or_default().push(child);
    }
    let mut pending: Vec<_> = members.iter().cloned().collect();
    while let Some(parent) = pending.pop() {
        for &process in children.get(&parent.process.pid).into_iter().flatten() {
            if process.start < parent.process.start { continue; }
            let member = Member { process, ..parent.clone() };
            if members.insert(member.clone()) { pending.push(member); }
        }
    }
}

fn processes(paths: &store::Selection, previous: &Group) -> io::Result<Group> {
    let mut targets = BTreeMap::<PathBuf, Vec<&PathBuf>>::new();
    for path in paths {
        if let Ok(target) = fs::canonicalize(path) {
            targets.entry(target).or_default().push(path);
        }
    }
    let uid = fs::metadata("/proc/self")?.uid();
    let mut tree = Tree::new();
    let mut members = Group::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) else { continue };
        if pid == std::process::id() || !entry.metadata().is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let Ok((process, parent)) = identity(pid) else { continue };
        tree.insert(pid, (process, parent));
        let Ok(exe) = fs::read_link(entry.path().join("exe")) else { continue };
        if let Some(agents) = targets.get(&exe) {
            for &agent in agents {
                members.insert(Member { agent: agent.clone(), root: process, process });
            }
        }
    }
    // Keep observed descendants through reparenting, but never through PID reuse.
    for member in previous {
        if paths.contains(&member.agent)
            && tree.get(&member.process.pid).is_some_and(|(p, _)| *p == member.process) {
            members.insert(member.clone());
        }
    }
    descendants(&tree, &mut members);
    members.retain(|m| m.process.live());
    Ok(members)
}

impl Member {
    pub fn record(&self, dir: &Path, kind: &str, extra: &str) -> io::Result<()> {
        let role = if self.root == self.process { "agent" } else { "child" };
        let detail = format!("session={}:{} {role} pid={} {extra}",
                             self.root.pid, self.root.start, self.process.pid);
        store::event(dir, &self.agent, kind, detail.trim_end())
    }
}

fn file_checks(dir: PathBuf) -> io::Result<()> {
    let mut last = BTreeMap::new();
    let mut failures = BTreeMap::new();
    let mut cleanup = Instant::now();
    loop {
        if Instant::now() >= cleanup {
            crate::retention::maintain(&dir)?;
            cleanup = Instant::now() + Duration::from_secs(3600);
        }
        let paths = store::selected(&dir)?;
        last.retain(|path, _| paths.contains(path));
        failures.retain(|path, _| paths.contains(path));
        for path in paths {
            let current = fs::metadata(&path).ok().as_ref().map(stamp);
            if last.get(&path).is_some_and(|(old, time): &(_, Instant)| {
                *old == current && time.elapsed() < Duration::from_secs(900)
            }) { continue; }
            match changes::compare(&path, true) {
                Ok(()) => {
                    if failures.remove(&path).is_some() {
                        store::event(&dir, &path, "RESUMED", "File inspection complete")?;
                    }
                    last.insert(path, (current, Instant::now()));
                }
                Err(error) => {
                    let detail = error.to_string();
                    if failures.get(&path) != Some(&detail) {
                        store::event(&dir, &path, "GAP", &detail)?;
                        failures.insert(path.clone(), detail);
                    }
                    last.remove(&path);
                }
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

pub fn run() -> io::Result<()> {
    let dir = store::dir()?;
    let guard = File::options().write(true).create(true).truncate(false).mode(0o600)
        .custom_flags(0o400000 | 0o4000).open(dir.join("watch.lock"))?;
    guard.try_lock().map_err(|_| io::Error::other("cannot lock watcher, check if already running"))?;
    if store::selected(&dir)?.is_empty() {
        return Err(io::Error::other("select an executable with agents add /absolute/path first"));
    }
    println!("Watching selected executables and descendants. Ctrl+C stops this watcher.");
    println!("Sampling can miss brief activity and inaccessible processes.");
    let state = dir.clone();
    let checks = thread::spawn(move || file_checks(state));
    let mut previous = Group::new();
    let mut sockets = crate::network::Sampler::default();
    loop {
        if checks.is_finished() {
            return checks.join().map_err(|_| io::Error::other("file watcher failed"))?;
        }
        let paths = store::selected(&dir)?;
        if paths.is_empty() {
            println!("No paths selected. Monitoring stopped.");
            return Ok(());
        }
        let current = processes(&paths, &previous)?;
        for member in current.difference(&previous) {
            member.record(&dir, "SEEN", "")?;
        }
        for member in previous.difference(&current) {
            if paths.contains(&member.agent) {
                member.record(&dir, "GONE", "no longer observed")?;
            }
        }
        sockets.sample(&dir, &current)?;
        previous = current;
        thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_follows_grandchildren_and_excludes_older_unrelated_processes() {
        let root = Process { pid: 4, start: 20 };
        let mut group = Group::from([Member { agent: "/test".into(), root, process: root }]);
        let mut tree = Tree::new();
        for (pid, parent, start) in [(5, 4, 21), (6, 5, 22), (7, 4, 12), (8, 1, 23)] {
            tree.insert(pid, (Process { pid, start }, parent));
        }
        descendants(&tree, &mut group);
        assert_eq!(group.iter().map(|m| m.process.pid).collect::<Vec<_>>(), [4, 5, 6]);
    }
}
