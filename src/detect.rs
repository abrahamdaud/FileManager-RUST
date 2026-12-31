//! Mengenali file terenkripsi dari isi (magic bytes), lalu dari ekstensi.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const WINDOW: u64 = 66_000;

fn read_at(f: &mut File, pos: u64, len: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(pos)).is_ok() {
        let _ = f.take(len).read_to_end(&mut buf);
    }
    buf
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn u16le(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes([b[at], b[at + 1]]) as usize
}

/// Cek bit "terenkripsi" pada setiap entri central directory ZIP.
fn zip_encrypted(f: &mut File, size: u64) -> bool {
    let start = size.saturating_sub(WINDOW);
    let tail = read_at(f, start, WINDOW);
    let Some(end) = tail.windows(4).rposition(|w| w == b"PK\x05\x06") else {
        return false;
    };
    if end + 22 > tail.len() {
        return false;
    }
    let offset = u32::from_le_bytes(tail[end + 16..end + 20].try_into().unwrap()) as u64;
    let dir = read_at(f, offset, 1 << 20);
    let mut p = 0;
    while p + 46 <= dir.len() && &dir[p..p + 4] == b"PK\x01\x02" {
        if dir[p + 8] & 1 != 0 {
            return true;
        }
        p += 46 + u16le(&dir, p + 28) + u16le(&dir, p + 30) + u16le(&dir, p + 32);
    }
    false
}

/// Mengembalikan nama jenis enkripsi, atau "" bila tidak terdeteksi.
pub fn detect(path: &Path) -> &'static str {
    // Hanya file biasa: membuka FIFO/perangkat bisa membuat aplikasi menggantung.
    let Ok(meta) = std::fs::metadata(path) else { return "" };
    if !meta.is_file() {
        return "";
    }
    let Ok(mut f) = File::open(path) else { return "" };
    let size = meta.len();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let head = read_at(&mut f, 0, 64);

    if head.starts_with(crate::crypto::MAGIC) {
        return "RFM";
    }
    if head.starts_with(b"Salted__") {
        return "OpenSSL";
    }
    if head.starts_with(b"age-encryption.org/") || head.starts_with(b"-----BEGIN AGE ENCRYPTED") {
        return "age";
    }
    if head.starts_with(b"-----BEGIN PGP MESSAGE") {
        return "PGP";
    }
    if head.starts_with(b"LUKS\xba\xbe") {
        return "LUKS";
    }
    if head.starts_with(&[0x03, 0xd9, 0xa2, 0x9a]) {
        return "KeePass";
    }
    if head.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]) && matches!(ext.as_str(), "docx" | "xlsx" | "pptx") {
        return "Office (password)";
    }
    if head.starts_with(b"PK\x03\x04") && zip_encrypted(&mut f, size) {
        return "ZIP (password)";
    }
    if head.starts_with(b"%PDF")
        && (contains(&read_at(&mut f, size.saturating_sub(WINDOW), WINDOW), b"/Encrypt")
            || contains(&read_at(&mut f, 0, WINDOW), b"/Encrypt "))
    {
        return "PDF (password)";
    }
    match ext.as_str() {
        "gpg" | "pgp" => "PGP",
        "age" => "age",
        "axx" => "AxCrypt",
        "enc" | "aes" | "encrypted" => "Tidak dikenal",
        "hc" | "vc" => "VeraCrypt",
        _ => "",
    }
}
