//! Inspect adjacent Electron resources without unpacking or executing them.
use super::{Report, scan};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const WORKBENCH: &str = "app/out/vs/workbench/workbench.desktop.main.js";
const MIB: u64 = 1024 * 1024;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ASAR index or member range")
}

struct Archive<'a> {
    file: &'a mut File,
    name: &'a str,
    base: u64,
    size: u64,
    remaining: u64,
    report: &'a mut Report,
}

impl Archive<'_> {
    fn visit(&mut self, index: &Value, parent: &str, depth: usize) -> io::Result<()> {
        let files = index["files"].as_object().ok_or_else(invalid)?;
        for (name, item) in files {
            if item.get("unpacked").is_some_and(|value| !value.is_boolean()) {
                return Err(invalid());
            }
            if !item.is_object() || matches!(name.as_str(), "" | "." | "..")
                || name.contains(['/', '\\']) || name.chars().any(char::is_control)
                || depth > 64 || parent.len() + name.len() > 4096 {
                return Err(invalid());
            }
            let member = format!("{parent}{name}");
            if item.get("files").is_some() {
                self.visit(item, &format!("{member}/"), depth + 1)?;
                continue;
            }
            let label = format!("{}!/{member}", self.name);
            if name.eq_ignore_ascii_case("umber-finch.bin") {
                self.report.named(&label);
            }
            let script = ["js", "mjs", "cjs"].iter().any(|ext| {
                name.rsplit_once('.').is_some_and(|(_, s)| s.eq_ignore_ascii_case(ext))
            });
            if item.get("link").is_some() || item["unpacked"] == true {
                if script {
                    self.report.gaps.push(format!("{label}: external script skipped"));
                }
                continue;
            }
            let offset = item["offset"].as_str().filter(|s| s.len() <= 20
                && s.bytes().all(|b| b.is_ascii_digit())).ok_or_else(invalid)?;
            let start = self.base.checked_add(offset.parse().map_err(|_| invalid())?)
                .ok_or_else(invalid)?;
            let len = item["size"].as_u64().ok_or_else(invalid)?;
            if start > self.size || len > self.size - start {
                return Err(invalid());
            }
            if script {
                self.remaining = self.remaining.checked_sub(len)
                    .ok_or_else(|| io::Error::other("script byte limit"))?;
                self.file.seek(SeekFrom::Start(start))?;
                self.report.record(&label, scan(&mut self.file, len)?);
            }
        }
        Ok(())
    }
}

fn archive(file: &mut File, size: u64, name: &str, report: &mut Report) -> io::Result<()> {
    let mut fields = [0u64; 4];
    for field in &mut fields {
        let mut word = [0; 4];
        file.read_exact(&mut word)?;
        *field = u32::from_le_bytes(word) as u64;
    }
    let [first, header, payload, length] = fields;
    let base = 8 + header;
    if first != 4 || header != payload + 4 || header != 8 + length.next_multiple_of(4)
        || header > 8 * MIB || base > size {
        return Err(invalid());
    }
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)?;
    let index = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    Archive { file, name, base, size, remaining: 512 * MIB, report }.visit(&index, "", 0)
}

fn discover(root: &Path, archives: &mut BTreeSet<PathBuf>, report: &mut Report) -> io::Result<()> {
    let mut remaining = 20000;
    let mut pending = vec![(root.to_owned(), 0)];
    while let Some((dir, depth)) = pending.pop() {
        let info = match dir.symlink_metadata() {
            Err(e) if dir == root && e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        if !info.is_dir() {
            report.gaps.push(format!("{dir:?}: linked or invalid directory"));
            continue;
        }
        for entry in fs::read_dir(&dir)? {
            if remaining == 0 {
                return Err(io::Error::other("resource entry limit"));
            }
            remaining -= 1;
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            let ext = path.extension().unwrap_or_default().to_ascii_lowercase();
            if kind.is_symlink() {
                report.gaps.push(format!("{path:?}: linked resource skipped"));
            } else if kind.is_dir() {
                if depth == 12 {
                    report.gaps.push(format!("{path:?}: depth limit"));
                } else {
                    pending.push((path, depth + 1));
                }
            } else if ext == "asar" {
                if kind.is_file() {
                    archives.insert(path);
                } else {
                    report.gaps.push(format!("{path:?}: not a regular archive"));
                }
            } else if ext == "zip" || ext == "7z" {
                report.gaps.push(format!("{path:?}: unsupported archive"));
            } else if path == root.join(WORKBENCH) || path == root.join("umber-finch.bin") {
                resource(&path, report)?;
            }
        }
    }
    Ok(())
}

fn resource(path: &Path, report: &mut Report) -> io::Result<()> {
    let (mut file, meta) = open_regular(path)?;
    if path.ends_with("umber-finch.bin") {
        report.named(&path.to_string_lossy());
    } else {
        report.record(&path.to_string_lossy(), scan(&mut file, meta.len())?);
    }
    fingerprint(&mut file, path, &meta, report)
}

pub fn open_regular(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    // Linux O_NOFOLLOW | O_NONBLOCK avoids following a swapped link or waiting on a FIFO.
    let file = File::options().read(true).custom_flags(0o400000 | 0o4000).open(path)?;
    if super::stamp(&meta) != super::stamp(&file.metadata()?) {
        return Err(io::Error::other("file replaced before scan"));
    }
    Ok((file, meta))
}

pub fn inspect(program: &Path, target: &Path, report: &mut Report) {
    let dirs: BTreeSet<_> = [program.parent(), target.parent()].into_iter().flatten().collect();
    let mut archives = BTreeSet::new();
    for dir in dirs {
        let adjacent = dir.join("umber-finch.bin");
        match adjacent.symlink_metadata() {
            Ok(info) if info.is_file() => {
                if let Err(e) = resource(&adjacent, report) {
                    report.gaps.push(format!("{adjacent:?}: {e}"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => report.gaps.push(format!("{adjacent:?}: inaccessible or linked resource")),
        }
        if let Err(e) = discover(&dir.join("resources"), &mut archives, report) {
            report.gaps.push(format!("{dir:?}: {e}"));
        }
    }
    let mut paths: Vec<_> = archives.into_iter().collect();
    paths.sort_by_key(|p| !p.ends_with("app.asar"));
    let mut budget = 1024 * MIB;
    for (index, path) in paths.iter().enumerate() {
        if index >= 32 {
            report.gaps.push("archive limit".into());
            break;
        }
        let result = (|| {
            let (mut file, meta) = open_regular(path)?;
            budget = budget.checked_sub(meta.len()).ok_or_else(|| io::Error::other("archive byte limit"))?;
            let name = path.to_string_lossy();
            archive(&mut file, meta.len(), &name, report)?;
            fingerprint(&mut file, path, &meta, report)
        })();
        if let Err(e) = result {
            report.gaps.push(format!("{path:?}: {e}"));
        }
    }
}

fn fingerprint(file: &mut File, path: &Path, meta: &fs::Metadata, report: &mut Report) -> io::Result<()> {
    file.rewind()?;
    report.hash(path, file, meta.len())?;
    super::unchanged(path, meta)
}
