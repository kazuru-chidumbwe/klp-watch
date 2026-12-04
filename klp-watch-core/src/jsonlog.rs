//! The agent's JSON log file (`--json-log`). It is opened for appending, and before each line the path is checked
//! against the open file: when the path names another file or none, as after logrotate has renamed it, the file is
//! opened again (and created if missing). Rotation therefore needs no signal and no `copytruncate`, and no line goes
//! to a file that was rotated away. If the path cannot be opened again, the line goes to the file already open and
//! the next line tries again.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub struct JsonLog {
    path: PathBuf,
    file: File,
    id: (u64, u64),
}

impl JsonLog {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = open_append(path)?;
        let m = file.metadata()?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            id: (m.dev(), m.ino()),
        })
    }

    /// Appends one line, after opening the path again if it no longer names the open file.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let now = std::fs::metadata(&self.path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        if now != Some(self.id)
            && let Ok(f) = open_append(&self.path)
            && let Ok(m) = f.metadata()
        {
            self.file = f;
            self.id = (m.dev(), m.ino());
        }
        writeln!(self.file, "{line}")
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn appends_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        std::fs::write(&p, "old\n").unwrap();
        let mut l = JsonLog::open(&p).unwrap();
        l.write_line("a").unwrap();
        l.write_line("b").unwrap();
        assert_eq!(read(&p), "old\na\nb\n");
    }

    #[test]
    fn renamed_then_created_by_the_rotator() {
        // logrotate `create`: rename, then a new empty file at the path.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        let mut l = JsonLog::open(&p).unwrap();
        l.write_line("before").unwrap();
        std::fs::rename(&p, d.path().join("events.jsonl.1")).unwrap();
        std::fs::write(&p, "").unwrap();
        l.write_line("after").unwrap();
        assert_eq!(read(&d.path().join("events.jsonl.1")), "before\n");
        assert_eq!(read(&p), "after\n");
    }

    #[test]
    fn renamed_and_not_created() {
        // logrotate `nocreate` (the shipped configuration): the agent creates the file at its next line.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        let mut l = JsonLog::open(&p).unwrap();
        l.write_line("before").unwrap();
        std::fs::rename(&p, d.path().join("events.jsonl.1")).unwrap();
        l.write_line("after").unwrap();
        l.write_line("again").unwrap();
        assert_eq!(read(&d.path().join("events.jsonl.1")), "before\n");
        assert_eq!(read(&p), "after\nagain\n");
    }

    #[test]
    fn truncated_in_place() {
        // logrotate `copytruncate`: same file, length 0; appending continues at the new end, with no hole.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        let mut l = JsonLog::open(&p).unwrap();
        l.write_line("before").unwrap();
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        l.write_line("after").unwrap();
        assert_eq!(read(&p), "after\n");
    }

    #[test]
    fn directory_gone_keeps_the_open_file() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("log");
        std::fs::create_dir(&sub).unwrap();
        let p = sub.join("events.jsonl");
        let mut l = JsonLog::open(&p).unwrap();
        l.write_line("before").unwrap();
        let kept = d.path().join("kept.jsonl");
        std::fs::rename(&p, &kept).unwrap();
        std::fs::remove_dir(&sub).unwrap();
        l.write_line("after").unwrap();
        assert_eq!(read(&kept), "before\nafter\n");
        std::fs::create_dir(&sub).unwrap();
        l.write_line("back").unwrap();
        assert_eq!(read(&p), "back\n");
    }
}
