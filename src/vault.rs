use crate::{
    platform,
    store::{self, Finding},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    os::windows::io::AsRawHandle,
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_READ},
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
    Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
};
const BLOCK: usize = 256 * 1024;
#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub finding: Finding,
    pub key: String,
    #[serde(default)]
    pub isolated: bool,
}
fn entry_lock(root: &Path, key: &str) -> Result<platform::Instance> {
    let name = format!(
        "Vault.{:x}.{key}",
        Sha256::digest(root.as_os_str().as_encoded_bytes())
    );
    platform::Instance::lock(&name)?.context("This entry is busy. Try again.")
}
fn identity(file: &File) -> Result<[u32; 5]> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut i) } != 0,
        "Cannot identify the restored file"
    );
    Ok([
        i.dwVolumeSerialNumber,
        i.nFileIndexHigh,
        i.nFileIndexLow,
        i.ftCreationTime.dwHighDateTime,
        i.ftCreationTime.dwLowDateTime,
    ])
}
pub fn user_restored(root: &Path, hit: &Finding) -> bool {
    let receipt = root.join("restored").join(format!("{}.json", hit.id()));
    let Ok(saved) = store::read::<[u32; 5]>(&receipt) else {
        return false;
    };
    File::open(&hit.path).ok().and_then(|f| identity(&f).ok()) == Some(saved)
}
pub fn resolve(root: &Path, entry: &Entry, restore: bool) -> Result<()> {
    ensure!(entry.key == entry.finding.id(), "Invalid vault entry");
    let _lock = entry_lock(root, &entry.key)?;
    let dir = root.join("vault");
    let meta = dir.join(format!("{}.json", entry.key));
    let live: Entry = store::read(&meta)?;
    ensure!(
        live.key == entry.key
            && live.finding.id() == entry.key
            && live.finding.at == entry.finding.at,
        "Vault entry changed. Refresh and try again."
    );
    let sealed = dir.join(format!("{}.sealed", entry.key));
    if restore {
        let dest = &live.finding.path;
        ensure!(
            dest.is_absolute()
                && !dest
                    .ancestors()
                    .any(|p| fs::symlink_metadata(p).is_ok_and(|m| platform::reparse(&m))),
            "Original location is unavailable. Use Save a copy."
        );
        recover(root, &live, dest, true)?;
    }
    match fs::remove_file(&sealed) {
        Ok(()) => (),
        Err(e) if !restore && e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    fs::remove_file(meta)?;
    Ok(())
}
fn crypt(bytes: &[u8], seal: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        ensure!(
            ok != 0,
            "Windows encryption: {}",
            std::io::Error::last_os_error()
        );
        let result = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}
pub fn isolate(root: &Path, hit: &Finding) -> Result<()> {
    let _lock = entry_lock(root, &hit.id())?;
    ensure!(
        !hit.path.starts_with(root),
        "Cannot quarantine Serra data"
    );
    let src = OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&hit.path)
        .context("File is locked or removal is not permitted")?;
    let md = src.metadata()?;
    ensure!(
        md.is_file() && !platform::reparse(&md),
        "Not a regular file"
    );
    let dir = root.join("vault");
    fs::create_dir_all(&dir)?;
    let id = hit.id();
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; BLOCK];
    let mut file = &src;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        let blob = crypt(&buf[..n], true)?;
        tmp.write_all(&(blob.len() as u32).to_le_bytes())?;
        tmp.write_all(&blob)?;
    }
    ensure!(
        format!("{:x}", hash.finalize()) == hit.digest,
        "File changed since detection. Scan again"
    );
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    // Store the verified recovery copy and metadata before unlinking the exact opened handle.
    tmp.persist(dir.join(format!("{id}.sealed")))?;
    let meta = dir.join(format!("{id}.json"));
    let mut entry = Entry {
        finding: hit.clone(),
        key: id.clone(),
        isolated: false,
    };
    store::save(&meta, &entry)?;
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            src.as_raw_handle(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )
    };
    ensure!(
        ok != 0,
        "Recovery copy saved, but Windows kept the original: {}",
        std::io::Error::last_os_error()
    );
    drop(src);
    entry.isolated = true;
    store::save(&meta, &entry)?;
    let _ = fs::remove_file(root.join("findings").join(format!("{id}.json")));
    Ok(())
}
pub fn restore_copy(root: &Path, entry: &Entry, dest: &Path) -> Result<()> {
    recover(root, entry, dest, false)
}
pub fn read_decrypted(
    root: &Path,
    entry: &Entry,
    max_bytes: usize,
) -> Result<(Option<Vec<u8>>, String)> {
    ensure!(entry.key == entry.finding.id(), "Invalid vault entry");
    let mut src = File::open(root.join("vault").join(format!("{}.sealed", entry.key)))?;
    let mut hash = Sha256::new();
    let mut out = Vec::new();
    let mut keep = true;
    loop {
        let mut field = [0; 4];
        if src.read(&mut field[..1])? == 0 {
            break;
        }
        src.read_exact(&mut field[1..])?;
        let len = u32::from_le_bytes(field) as usize;
        ensure!(len > 0 && len < BLOCK + 65536, "Invalid encrypted block");
        let mut buf = vec![0; len];
        src.read_exact(&mut buf)?;
        let raw = crypt(&buf, false)?;
        hash.update(&raw);
        if keep {
            if out.len().saturating_add(raw.len()) <= max_bytes {
                out.extend_from_slice(&raw);
            } else {
                keep = false;
                out.clear();
                out.shrink_to_fit();
            }
        }
    }
    let digest = format!("{:x}", hash.finalize());
    ensure!(digest == entry.finding.digest, "Recovery checksum mismatch");
    Ok((if keep { Some(out) } else { None }, digest))
}
fn recover(root: &Path, entry: &Entry, dest: &Path, release: bool) -> Result<()> {
    ensure!(entry.key == entry.finding.id(), "Invalid vault entry");
    ensure!(!dest.exists(), "Choose a new filename");
    let parent = dest.parent().context("Missing destination")?;
    ensure!(
        !dest.starts_with(root),
        "Choose a destination outside the vault"
    );
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut src = File::open(root.join("vault").join(format!("{}.sealed", entry.key)))?;
    let mut hash = Sha256::new();
    loop {
        let mut field = [0; 4];
        if src.read(&mut field[..1])? == 0 {
            break;
        }
        src.read_exact(&mut field[1..])?;
        let len = u32::from_le_bytes(field) as usize;
        ensure!(len > 0 && len < BLOCK + 65536, "Invalid encrypted block");
        let mut buf = vec![0; len];
        src.read_exact(&mut buf)?;
        let raw = crypt(&buf, false)?;
        hash.update(&raw);
        tmp.write_all(&raw)?;
    }
    ensure!(
        format!("{:x}", hash.finalize()) == entry.finding.digest,
        "Recovery checksum mismatch"
    );
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    let published = tmp.persist_noclobber(dest)?;
    if release {
        let receipt = root.join("restored").join(format!("{}.json", entry.key));
        store::save(&receipt, &identity(&published)?)?;
    }
    Ok(())
}
