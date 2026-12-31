//! Operasi manajemen file. Tidak pernah menimpa file yang sudah ada.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::detect::detect;

pub const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RESULTS: usize = 1000;

fn fail<T>(msg: impl Into<String>) -> Result<T, String> {
    Err(msg.into())
}

fn err(e: io::Error) -> String {
    e.to_string()
}

fn exists(p: &Path) -> bool {
    p.symlink_metadata().is_ok()
}

/// Satu entri = 5 kolom diakhiri NUL: folder?, ukuran, waktu, jenis enkripsi, path.
fn push_entry(out: &mut Vec<u8>, path: &Path) {
    let meta = fs::metadata(path).or_else(|_| fs::symlink_metadata(path));
    let (dir, size, time) = match &meta {
        Ok(m) => (
            m.is_dir(),
            m.len(),
            m.modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs()),
        ),
        Err(_) => (false, 0, 0),
    };
    let kind = if dir { "" } else { detect(path) };
    let row = format!(
        "{}\0{size}\0{time}\0{kind}\0{}\0",
        u8::from(dir),
        path.to_string_lossy()
    );
    out.extend_from_slice(row.as_bytes());
}

pub fn list(dir: &Path) -> Result<Vec<u8>, String> {
    let mut items: Vec<(bool, String, PathBuf)> = fs::read_dir(dir)
        .map_err(err)?
        .flatten()
        .map(|e| {
            let p = e.path();
            (!p.is_dir(), e.file_name().to_string_lossy().to_lowercase(), p)
        })
        .collect();
    items.sort();
    let mut out = Vec::new();
    for (_, _, p) in items {
        push_entry(&mut out, &p);
    }
    Ok(out)
}

/// Cari file terenkripsi secara rekursif; symlink tidak diikuti.
pub fn scan(root: &Path) -> Result<Vec<u8>, String> {
    let mut stack = vec![root.to_path_buf()];
    let mut out = Vec::new();
    let mut found = 0;
    fs::read_dir(root).map_err(err)?;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                stack.push(e.path());
            } else if kind.is_file() && !detect(&e.path()).is_empty() {
                push_entry(&mut out, &e.path());
                found += 1;
                if found == MAX_RESULTS {
                    return Ok(out);
                }
            }
        }
    }
    Ok(out)
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return fail("Nama tidak valid");
    }
    Ok(())
}

pub fn mkdir(parent: &Path, name: &str) -> Result<(), String> {
    check_name(name)?;
    fs::create_dir(parent.join(name)).map_err(err)
}

pub fn rename(path: &Path, name: &str) -> Result<(), String> {
    check_name(name)?;
    let target = path.with_file_name(name);
    if let Ok(t) = target.symlink_metadata() {
        let s = path.symlink_metadata().map_err(err)?;
        // boleh jika itu file yang sama (ganti huruf besar/kecil)
        if (t.dev(), t.ino()) != (s.dev(), s.ino()) {
            return fail("Nama itu sudah dipakai");
        }
    }
    fs::rename(path, target).map_err(err)
}

pub fn delete(path: &Path) -> Result<(), String> {
    let meta = path.symlink_metadata().map_err(err)?;
    if meta.is_dir() {
        fs::remove_dir_all(path).map_err(err)
    } else {
        fs::remove_file(path).map_err(err)
    }
}

/// "foto.jpg" -> "foto (1).jpg" bila sudah ada.
pub fn free_name(dir: &Path, name: &str) -> PathBuf {
    let mut candidate = dir.join(name);
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let mut n = 1;
    while exists(&candidate) {
        candidate = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    candidate
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    let meta = from.symlink_metadata()?;
    if meta.is_dir() {
        fs::create_dir(to)?;
        for e in fs::read_dir(from)? {
            let e = e?;
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        }
    } else if meta.is_file() {
        let mut src = fs::File::open(from)?;
        let mut dst = OpenOptions::new().write(true).create_new(true).open(to)?;
        io::copy(&mut src, &mut dst)?;
        dst.flush()?;
        dst.sync_all()?;
    } else {
        return Err(io::Error::other("symlink/file khusus tidak bisa disalin"));
    }
    Ok(())
}

pub fn transfer(from: &Path, into: &Path, is_move: bool) -> Result<(), String> {
    let name = match from.file_name() {
        Some(n) => n.to_string_lossy().into_owned(),
        None => return fail("Sumber tidak valid"),
    };
    let real_from = fs::canonicalize(from).map_err(err)?;
    let real_into = fs::canonicalize(into).map_err(err)?;
    if real_into.starts_with(&real_from) {
        return fail("Folder tidak bisa dipindah/disalin ke dalam dirinya sendiri");
    }
    if is_move && real_from.parent() == Some(real_into.as_path()) {
        return Ok(()); // sudah di folder itu
    }
    let target = free_name(into, &name);
    if is_move && fs::rename(from, &target).is_ok() {
        return Ok(());
    }
    if let Err(e) = copy_tree(from, &target) {
        let _ = delete(&target); // target baru dibuat oleh kita
        return Err(err(e));
    }
    if is_move {
        delete(from)?;
    }
    Ok(())
}

/// Baca maksimal MAX_BYTES (untuk pratinjau).
pub fn read_preview(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(err)?;
    if !meta.is_file() {
        return fail("Bukan file biasa");
    }
    let mut buf = Vec::new();
    fs::File::open(path)
        .map_err(err)?
        .take(MAX_BYTES)
        .read_to_end(&mut buf)
        .map_err(err)?;
    Ok(buf)
}

fn read_whole(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    if fs::metadata(path).map_err(err)?.len() > limit {
        return fail("File terlalu besar (maksimal 32 MB)");
    }
    read_preview(path)
}

pub fn encrypt_file(path: &Path, password: &str) -> Result<Vec<u8>, String> {
    if password.chars().count() < 6 {
        return fail("Password minimal 6 karakter");
    }
    let plain = read_whole(path, MAX_BYTES)?;
    let data = crate::crypto::encrypt(password.as_bytes(), &plain)?;
    let name = match path.file_name() {
        Some(n) => format!("{}.rfm", n.to_string_lossy()),
        None => return fail("Sumber tidak valid"),
    };
    let parent = path.parent().unwrap_or(Path::new("/"));
    let target = free_name(parent, &name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .map_err(err)?;
    if let Err(e) = f.write_all(&data).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&target);
        return Err(err(e));
    }
    Ok(target.to_string_lossy().into_owned().into_bytes())
}

/// Hasil dekripsi hanya ada di memori, tidak ditulis ke penyimpanan.
pub fn decrypt_file(path: &Path, password: &str) -> Result<Vec<u8>, String> {
    let data = read_whole(path, MAX_BYTES + 1024)?;
    crate::crypto::decrypt(password.as_bytes(), &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rfm-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn copy_move_never_overwrite() {
        let d = temp("copy");
        fs::write(d.join("a.txt"), "satu").unwrap();
        mkdir(&d, "sub").unwrap();
        fs::write(d.join("sub/a.txt"), "lama").unwrap();
        transfer(&d.join("a.txt"), &d.join("sub"), false).unwrap();
        assert_eq!(fs::read_to_string(d.join("sub/a.txt")).unwrap(), "lama");
        assert_eq!(fs::read_to_string(d.join("sub/a (1).txt")).unwrap(), "satu");
        transfer(&d.join("a.txt"), &d.join("sub"), true).unwrap();
        assert!(!d.join("a.txt").exists());
        assert!(d.join("sub/a (2).txt").exists());
        assert!(transfer(&d.join("sub"), &d.join("sub"), false).is_err());
        assert!(rename(&d.join("sub/a.txt"), "a (1).txt").is_err());
        assert!(mkdir(&d, "../x").is_err());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn delete_does_not_follow_symlinks() {
        let d = temp("link");
        mkdir(&d, "penting").unwrap();
        fs::write(d.join("penting/x"), "x").unwrap();
        mkdir(&d, "buang").unwrap();
        std::os::unix::fs::symlink(d.join("penting"), d.join("buang/link")).unwrap();
        delete(&d.join("buang")).unwrap();
        assert!(d.join("penting/x").exists());
        fs::remove_dir_all(d).unwrap();
    }
}
