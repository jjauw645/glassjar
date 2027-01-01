//! Private per-user selection and event records, independent of the legacy installation.
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub type Selection = BTreeSet<PathBuf>;

pub fn dir() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME missing"))?;
    let dir = Path::new(&home).join(".local/state/glassjar");
    if !dir.is_absolute() {
        return Err(io::Error::other("expected absolute home"));
    }
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other("private state directory required"));
    }
    Ok(dir)
}

pub fn write(dir: &Path, path: &Path, data: &[u8]) -> io::Result<()> {
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = File::options().write(true).create_new(true).mode(0o600).open(&temp)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

pub fn selected(dir: &Path) -> io::Result<Selection> {
    Ok(selection(dir)?.0)
}

pub fn selection(dir: &Path) -> io::Result<(Selection, Selection)> {
    match crate::packages::open_regular(&dir.join("agents")) {
        Ok((file, _)) => {
            let value: Value = serde_json::from_reader(file)?;
            let (paths, paused): (Selection, Selection) = if value.is_array() {
                (serde_json::from_value(value)?, Selection::new())
            } else {
                (serde_json::from_value(value["selected"].clone())?,
                 serde_json::from_value(value["paused"].clone())?)
            };
            if !paths.is_disjoint(&paused) || paths.iter().chain(&paused).any(|p| !p.is_absolute()) {
                return Err(io::Error::other("invalid selection"));
            }
            Ok((paths, paused))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Default::default()),
        Err(e) => Err(e),
    }
}

pub fn update(dir: &Path, op: &str, name: &str) -> io::Result<()> {
    let path = Path::new(name);
    if !path.is_absolute() || name.chars().any(char::is_control) {
        return Err(io::Error::other("expected an absolute path without control characters"));
    }
    let lock = File::open(dir)?;
    lock.lock()?;
    let (mut paths, mut paused) = selection(dir)?;
    match op {
        "add" | "resume" => {
            let info = fs::metadata(path)?;
            if !info.is_file() || info.permissions().mode() & 0o111 == 0 {
                return Err(io::Error::other("expected an executable file"));
            }
            if !paused.remove(path) && op == "resume" {
                return Err(io::Error::other("agent is no longer paused"));
            }
            paths.insert(path.to_owned());
        }
        "pause" if paths.remove(path) => { paused.insert(path.to_owned()); }
        "remove" => {
            paths.remove(path);
            paused.remove(path);
        }
        _ => return Err(io::Error::other("invalid agent action or selection")),
    }
    // Preserve the original array format when no paths are paused.
    let value = if paused.is_empty() { json!(paths) }
        else { json!({"selected":paths, "paused":paused}) };
    write(dir, &dir.join("agents"), &serde_json::to_vec(&value)?)
}

pub fn agents(args: &[String]) -> io::Result<()> {
    let dir = dir()?;
    match args {
        [] => (),
        [op, name] => update(&dir, op, name)?,
        _ => return Err(io::Error::other("use agents add|remove|pause|resume /absolute/path")),
    }
    let (paths, paused) = selection(&dir)?;
    println!("Selected executables ({})", paths.len());
    for path in paths {
        println!("  {path:?}");
    }
    for path in paused {
        println!("  Paused: {path:?}");
    }
    Ok(())
}

pub fn event(dir: &Path, agent: &Path, kind: &str, detail: &str) -> io::Result<()> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let row = json!({"time":time, "agent":agent.to_string_lossy(), "kind":kind, "detail":detail});
    let _guard = crate::retention::lock(dir)?;
    let mut log = File::options().append(true).create(true).mode(0o600)
        .custom_flags(0o400000 | 0o4000).open(dir.join("events.log"))?;
    if !log.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular log"));
    }
    log.lock()?;
    writeln!(log, "{row}")?;
    println!("{time}  {kind}  {agent:?}  {detail}");
    Ok(())
}

pub fn active(dir: &Path) -> io::Result<bool> {
    let (file, _) = match crate::packages::open_regular(&dir.join("watch.lock")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

fn age(row: &Value) -> String {
    let Some(seconds) = row["time"].as_u64() else { return "?".into() };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    match now.checked_sub(seconds) {
        None => "clock changed".into(),
        Some(n) if n < 60 => format!("{n}s ago"),
        Some(n) if n < 3600 => format!("{}m ago", n / 60),
        Some(n) if n < 86400 => format!("{}h ago", n / 3600),
        Some(n) => format!("{}d ago", n / 86400),
    }
}

fn hints() {
    // A bare command can resolve to a different installation in the user's shell.
    let Ok(path) = std::env::current_exe() else { return };
    let Some(name) = path.to_str() else { return };
    let command = if name.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)) {
        name.to_owned()
    } else if !name.contains(['\'', '\\']) && !name.chars().any(char::is_control) {
        format!("'{name}'")
    } else {
        println!("Use this executable with --help for commands.");
        return;
    };
    println!("Replace /absolute/path with your agent's executable path.");
    println!("  {command} audit /absolute/path");
    println!("  {command} agents add /absolute/path");
    println!("  {command} watch");
}

pub fn dashboard(query: &str, raw: bool) -> io::Result<()> {
    let dir = dir()?;
    if !raw {
        let running = active(&dir)?;
        println!("Glassjar  |  Linux  |  {}", if running { "Running" } else { "Stopped" });
        println!();
        agents(&[])?;
        if !running {
            hints();
        }
        println!();
        println!("Recent events  |  Short connections can be missed.");
        println!("File matches and peers cannot establish what was sent.");
    }
    let file = match crate::packages::open_regular(&dir.join("events.log")) {
        Ok((file, _)) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("No recorded events.");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let mut tail = std::collections::VecDeque::new();
    let needle = query.to_lowercase();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if !line.to_lowercase().contains(&needle) { continue; }
        if tail.len() == 50 { tail.pop_front(); }
        tail.push_back(line);
    }
    if tail.is_empty() && !raw { println!("No matching events."); }
    for line in tail.into_iter().rev() {
        let Ok(row) = serde_json::from_str::<Value>(&line) else {
            println!("Incomplete log entry");
            continue;
        };
        if raw {
            println!("{row}");
        } else {
            let safe = |key: &str| row[key].as_str().unwrap_or("?").chars()
                .map(|c| if c.is_control() { ' ' } else { c }).collect::<String>();
            println!("{}  {}  {}", age(&row), safe("kind"), safe("agent"));
            println!("  {}", safe("detail"));
        }
    }
    Ok(())
}
