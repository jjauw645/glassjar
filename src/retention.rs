//! Serialize log replacement and append on a stable lock, independent of the log inode.
use crate::{packages::open_regular, store};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn lock(dir: &Path) -> io::Result<File> {
    let guard = File::options().write(true).create(true).truncate(false).mode(0o600)
        .custom_flags(0o400000 | 0o4000).open(dir.join("history.lock"))?;
    if !guard.metadata()?.is_file() { return Err(io::Error::other("invalid history lock")); }
    guard.lock()?;
    Ok(guard)
}

pub fn days(dir: &Path) -> io::Result<Option<u32>> {
    match open_regular(&dir.join("retention")) {
        Ok((file, _)) => parse(&serde_json::from_reader(file)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(180)),
        Err(e) => Err(e),
    }
}

fn parse(value: &Value) -> io::Result<Option<u32>> {
    if value == "forever" { return Ok(None); }
    value.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|&n| n > 0)
        .map(Some).ok_or_else(|| io::Error::other("Enter a positive whole number of days or choose Forever."))
}

pub fn save(dir: &Path, value: &Value) -> io::Result<()> {
    let days = parse(value)?;
    let _guard = lock(dir)?;
    store::write(dir, &dir.join("retention"), &serde_json::to_vec(value)?)?;
    prune(dir, days, now()?)
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_secs())
}

pub fn maintain(dir: &Path) -> io::Result<()> {
    let _guard = lock(dir)?;
    prune(dir, days(dir)?, now()?)
}

fn prune(dir: &Path, days: Option<u32>, time: u64) -> io::Result<()> {
    let Some(days) = days else { return Ok(()) };
    let cutoff = time.saturating_sub(u64::from(days) * 86400);
    let path = dir.join("events.log");
    let input = match open_regular(&path) {
        Ok((file, _)) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    input.lock()?;
    let mut reader = BufReader::new(input);
    let mut line = Vec::new();
    // Do not rewrite a large log until a record actually expires.
    let temp = dir.join(format!("history.{}.tmp", std::process::id()));
    let mut output = None;
    let mut offset = 0;
    let result = (|| -> io::Result<()> {
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 { break; }
            let expired = serde_json::from_slice::<Value>(&line).ok()
                .and_then(|row| row["time"].as_u64()).is_some_and(|t| t < cutoff);
            if expired && output.is_none() {
                let file = File::options().write(true).create_new(true).mode(0o600).open(&temp)?;
                output = Some(BufWriter::new(file));
                let (prefix, _) = open_regular(&path)?;
                let mut prefix = std::io::Read::take(prefix, offset);
                if io::copy(&mut prefix, output.as_mut().unwrap())? != offset {
                    return Err(io::Error::other("history changed during cleanup"));
                }
            }
            if !expired && let Some(out) = &mut output { out.write_all(&line)?; }
            offset += line.len() as u64;
        }
        if let Some(out) = &mut output {
            out.flush()?;
            out.get_ref().sync_all()?;
            fs::rename(&temp, &path)?;
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() && output.is_some() { let _ = fs::remove_file(temp); }
    result
}

pub fn clear(dir: &Path, revision: &str) -> io::Result<()> {
    let _guard = lock(dir)?;
    let path = dir.join("events.log");
    let (file, info) = open_regular(&path)?;
    file.lock()?;
    if revision != format!("{:?}", crate::stamp(&info)) {
        return Err(io::Error::other("History changed. Refresh and confirm again."));
    }
    store::write(dir, &path, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn history_policy() {
        let dir = std::env::temp_dir().join(format!("lw-retention-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let log = dir.join("events.log");
        assert_eq!(days(&dir).unwrap(), Some(180));
        let rows = "{\"time\":100}\ninvalid\n{\"time\":99}\n{\"time\":101}\n";
        fs::write(&log, rows).unwrap();
        save(&dir, &json!("forever")).unwrap();
        maintain(&dir).unwrap();
        for invalid in [json!(0),json!(-2),json!(1.5),json!(null),json!(4294967296u64)] {
            assert!(save(&dir, &invalid).is_err());
        }
        assert_eq!(days(&dir).unwrap(), None);
        assert_eq!(fs::read_to_string(&log).unwrap(), rows);
        prune(&dir, Some(180), 180*86400+100).unwrap();
        assert_eq!(fs::read_to_string(&log).unwrap(), rows.replace("{\"time\":99}\n",""));
        assert!(clear(&dir, "stale").is_err());
        assert!(log.metadata().unwrap().len()>0);
        clear(&dir, &format!("{:?}", crate::stamp(&log.metadata().unwrap()))).unwrap();
        assert_eq!(log.metadata().unwrap().len(),0);
        save(&dir, &json!(17)).unwrap();
        assert_eq!(days(&dir).unwrap(),Some(17));
        fs::remove_dir_all(dir).unwrap();
    }
}
