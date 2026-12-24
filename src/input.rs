//! Finding and opening the log files: plain or gzip, one file or a folder, oldest first.

use crate::time::Clock;
use crate::{Reader, next_line};
use flate2::bufread::MultiGzDecoder;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

/// What a file is that cannot be read as a log, or None.
fn not_text(start: &[u8]) -> Option<&'static str> {
    for (magic, what) in [
        (
            &b"\xfd7zXZ"[..],
            "it is packed with xz. Unpack it first: xz -dc FILE | logsift -",
        ),
        (
            &b"\x28\xb5\x2f\xfd"[..],
            "it is packed with zstd. Unpack it first: zstd -dc FILE | logsift -",
        ),
        (
            &b"BZh"[..],
            "it is packed with bzip2. Unpack it first: bzip2 -dc FILE | logsift -",
        ),
        (&b"PK\x03\x04"[..], "it is a zip file. Unpack it first"),
        (
            &b"\xff\xfe"[..],
            "it is UTF-16 text (PowerShell writes that with >). Save it as UTF-8 first",
        ),
    ] {
        if start.starts_with(magic) {
            return Some(what);
        }
    }
    start
        .iter()
        .take(1024)
        .any(|b| *b == 0)
        .then_some("it is not a text file")
}

/// Opens a log. Gzip is recognised by its first two bytes, not by the name.
pub fn open(path: &Path) -> io::Result<Box<dyn BufRead>> {
    let mut r = BufReader::with_capacity(128 * 1024, File::open(path)?);
    let mut r: Box<dyn BufRead> = if r.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
        Box::new(BufReader::with_capacity(128 * 1024, MultiGzDecoder::new(r)))
    } else {
        Box::new(r)
    };
    match not_text(r.fill_buf()?) {
        Some(what) => Err(io::Error::new(io::ErrorKind::InvalidData, what)),
        None => Ok(r),
    }
}

/// How deep a folder is searched: `/var/log` holds `nginx/`, `caddy/` and so on.
const DEPTH: usize = 3;

/// The files to read for what was named: a file is itself; a folder is every file in it and
/// in its folders whose name says it is a log (never links), without the error logs, which
/// have another format, and the login records that are not text.
///
/// `unread` gets the folders inside it that could not be opened.
pub fn expand(path: &Path, unread: &mut Vec<String>) -> io::Result<Vec<PathBuf>> {
    if !path.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut v = Vec::new();
    search(path, DEPTH, &mut v, unread)?;
    v.sort();
    Ok(v)
}

fn search(
    folder: &Path,
    deeper: usize,
    v: &mut Vec<PathBuf>,
    unread: &mut Vec<String>,
) -> io::Result<()> {
    for e in std::fs::read_dir(folder)? {
        let e = e?;
        let kind = e.file_type()?;
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if kind.is_dir()
            && deeper > 0
            && let Err(e) = search(&e.path(), deeper - 1, v, unread).map_err(|x| (x, e.path()))
        {
            unread.push(format!("{}: {}", e.1.display(), e.0));
        }
        let is_log = name.contains("log") || name.contains("access") || name.starts_with("secure");
        let other = name.contains("error") || matches!(&*name, "lastlog" | "faillog" | "tallylog");
        if kind.is_file() && is_log && !other {
            v.push(e.path());
        }
    }
    Ok(())
}

/// How many lines to look at for the first time in a file.
const PEEK: usize = 200;

/// The time of the first line that has one.
fn first_time(path: &Path, clock: Clock) -> io::Result<Option<i64>> {
    let mut r = open(path)?;
    let mut reader = Reader::new(clock);
    let mut line = String::new();
    for _ in 0..PEEK {
        if !next_line(&mut r, &mut line)? {
            break;
        }
        if let Some(t) = reader.read(&line).time() {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// Puts the files in time order, so that `access.log access.log.1` is read oldest first:
/// "a login after many failures" only means something in the right order. A file with no time
/// in it goes last.
///
/// A file that was named (`true`) and cannot be read is an error. One that was found in a
/// folder goes to `unread`, and the rest is still read.
pub fn oldest_first(
    files: Vec<(PathBuf, bool)>,
    clock: Clock,
    unread: &mut Vec<String>,
) -> Result<Vec<PathBuf>, String> {
    let mut v = Vec::with_capacity(files.len());
    for (f, named) in files {
        match first_time(&f, clock) {
            Ok(t) => v.push((t.unwrap_or(i64::MAX), f)),
            Err(e) if named => return Err(format!("cannot read {}: {e}", f.display())),
            Err(e) => unread.push(format!("{}: {e}", f.display())),
        }
    }
    v.sort();
    v.dedup();
    Ok(v.into_iter().map(|(_, f)| f).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("logsift-input-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn line(day: u32) -> String {
        format!("203.0.113.9 - - [{day:02}/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1\n")
    }

    #[test]
    fn rotated_files_are_read_oldest_first_gzip_or_not() {
        let d = dir("order");
        std::fs::write(d.join("access.log"), line(19)).unwrap();
        std::fs::write(d.join("access.log.1"), line(18)).unwrap();
        let mut gz = flate2::write::GzEncoder::new(
            File::create(d.join("access.log.2.gz")).unwrap(),
            flate2::Compression::default(),
        );
        gz.write_all(line(17).as_bytes()).unwrap();
        gz.finish().unwrap();
        std::fs::write(d.join("error.log"), "2026/12/19 [error] x\n").unwrap();
        std::fs::write(d.join("readme.txt"), "no\n").unwrap();
        std::fs::write(d.join("lastlog"), "no\n").unwrap();
        let files = expand(&d, &mut Vec::new()).unwrap();
        assert_eq!(files.len(), 3, "{files:?}");
        let files = files.into_iter().map(|f| (f, false)).collect();
        let files = oldest_first(files, Clock::fixed(2026), &mut Vec::new()).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["access.log.2.gz", "access.log.1", "access.log"]);
        let mut s = String::new();
        assert!(next_line(&mut open(&files[0]).unwrap(), &mut s).unwrap());
        assert_eq!(s, line(17).trim_end());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_damaged_gzip_is_an_error_not_an_empty_log() {
        let d = dir("bad");
        let f = d.join("a.log.gz");
        std::fs::write(&f, b"\x1f\x8bgarbage garbage garbage").unwrap();
        let mut unread = Vec::new();
        assert!(oldest_first(vec![(f.clone(), true)], Clock::fixed(2026), &mut unread).is_err());
        let rest = oldest_first(vec![(f, false)], Clock::fixed(2026), &mut unread).unwrap();
        assert_eq!((rest.len(), unread.len()), (0, 1), "told, not dropped");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_folder_of_folders_is_searched() {
        let d = dir("deep");
        let site = d.join("nginx").join("shop");
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(d.join("auth.log"), line(19)).unwrap();
        std::fs::write(site.join("access.log"), line(19)).unwrap();
        assert_eq!(
            expand(&d, &mut Vec::new()).unwrap(),
            [d.join("auth.log"), site.join("access.log")]
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn what_is_not_text_says_what_to_do() {
        let d = dir("binary");
        for (bytes, want) in [
            (&b"\xfd7zXZ\x00\x00"[..], "xz -dc"),
            (&b"BZh91AY"[..], "bzip2 -dc"),
            (&b"\xff\xfe1\x009\x00"[..], "UTF-16"),
            (&b"LPKSHHRH\x00\x00"[..], "not a text file"),
        ] {
            let f = d.join("a.log");
            std::fs::write(&f, bytes).unwrap();
            let e = open(&f).err().expect("must not be read").to_string();
            assert!(e.contains(want), "{e}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}
