//! Inti File Manager. Java mengirim "op\0arg1\0arg2", Rust membalas
//! byte status (0 = sukses, 1 = gagal) diikuti data atau pesan error.

mod crypto;
mod detect;
mod fsops;

use std::ffi::c_void;
use std::path::Path;

fn run(request: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(request).map_err(|_| "Teks bukan UTF-8")?;
    let args: Vec<&str> = text.split('\0').collect();
    let done = |r: Result<(), String>| r.map(|()| Vec::new());
    match args.as_slice() {
        ["list", dir] => fsops::list(Path::new(dir)),
        ["scan", dir] => fsops::scan(Path::new(dir)),
        ["mkdir", dir, name] => done(fsops::mkdir(Path::new(dir), name)),
        ["rename", path, name] => done(fsops::rename(Path::new(path), name)),
        ["delete", path] => done(fsops::delete(Path::new(path))),
        ["copy", from, into] => done(fsops::transfer(Path::new(from), Path::new(into), false)),
        ["move", from, into] => done(fsops::transfer(Path::new(from), Path::new(into), true)),
        ["read", path] => fsops::read_preview(Path::new(path)),
        ["encrypt", path, password] => fsops::encrypt_file(Path::new(path), password),
        ["decrypt", path, password] => fsops::decrypt_file(Path::new(path), password),
        _ => Err("Perintah tidak dikenal".into()),
    }
}

fn respond(request: &[u8]) -> Vec<u8> {
    let result = std::panic::catch_unwind(|| run(request))
        .unwrap_or_else(|_| Err("Kesalahan internal".into()));
    let (status, mut body) = match result {
        Ok(data) => (0, data),
        Err(message) => (1, message.into_bytes()),
    };
    body.insert(0, status);
    body
}

// ---------- JNI (tanpa crate luar) ----------

type JObject = *mut c_void;
type JniEnv = *const *const *const c_void;

/// Ambil fungsi dari tabel JNI berdasarkan nomor urut di spesifikasi JNI.
unsafe fn jni<F: Copy>(env: JniEnv, index: usize) -> F {
    let pointer: *const c_void = *(*env).add(index);
    std::mem::transmute_copy(&pointer)
}

#[no_mangle]
pub unsafe extern "system" fn Java_id_rfm_Core_call(env: JniEnv, _class: JObject, request: JObject) -> JObject {
    let length: unsafe extern "system" fn(JniEnv, JObject) -> i32 = jni(env, 171);
    let new_array: unsafe extern "system" fn(JniEnv, i32) -> JObject = jni(env, 176);
    let get: unsafe extern "system" fn(JniEnv, JObject, i32, i32, *mut i8) = jni(env, 200);
    let set: unsafe extern "system" fn(JniEnv, JObject, i32, i32, *const i8) = jni(env, 208);

    let n = length(env, request);
    let mut input = vec![0u8; n as usize];
    get(env, request, 0, n, input.as_mut_ptr().cast());

    let output = respond(&input);
    let array = new_array(env, output.len() as i32);
    if !array.is_null() {
        set(env, array, 0, output.len() as i32, output.as_ptr().cast());
    }
    array
}
