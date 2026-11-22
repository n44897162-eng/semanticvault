//! POSIX FUSE adapter for SemanticVault.
//!
//! This is the reference implementation of the virtual-disk contract used by the
//! Windows WinFsp adapter: a stateless file-system adapter forwards operations
//! to the local Vault service over loopback HTTP, while all durability and
//! version semantics stay in the service (staging -> commit).
//!
//! Supported: lookup/getattr/readdir/open/read/write/create/mkdir/unlink/rmdir/
//! rename(atomic replace)/flush/fsync/release/setattr(size)/statfs.
//! Unsupported on purpose: symlinks, hardlinks, device nodes, xattrs (ENOSYS).

use fuser::{
    FileAttr, FileType, Filesystem, KernelConfig, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use libc::{EACCES, EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOSYS, ENOTDIR, ENOTEMPTY};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TTL: Duration = Duration::from_secs(1);

struct ServiceError {
    errno: i32,
    message: String,
}

struct Client {
    host: String,
    token: String,
}

impl Client {
    fn connect(&self) -> Result<TcpStream, ServiceError> {
        let stream = TcpStream::connect(self.host.as_str()).map_err(|error| ServiceError {
            errno: EIO,
            message: format!("connect: {error}"),
        })?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .ok();
        stream.set_write_timeout(Some(Duration::from_secs(60))).ok();
        Ok(stream)
    }

    fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), ServiceError> {
        let mut stream = self.connect()?;
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nx-sv-service-token: {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
            host = self.host,
            token = self.token,
            len = body.len()
        );
        stream.write_all(header.as_bytes()).map_err(|error| ServiceError { errno: EIO, message: error.to_string() })?;
        stream.write_all(body).map_err(|error| ServiceError { errno: EIO, message: error.to_string() })?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(|error| ServiceError { errno: EIO, message: error.to_string() })?;
        let split = response.windows(4).position(|window| window == b"\r\n\r\n").ok_or(ServiceError {
            errno: EIO,
            message: "malformed HTTP response".to_string(),
        })?;
        let head = String::from_utf8_lossy(&response[..split]).to_string();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or(ServiceError { errno: EIO, message: "missing HTTP status".to_string() })?;
        Ok((status, response[split + 4..].to_vec()))
    }

    fn rpc(&self, op: &str, args: Value) -> Result<Value, ServiceError> {
        let body = json!({ "op": op, "args": args }).to_string();
        let (status, bytes) = self.post("/rpc", body.as_bytes())?;
        if status != 200 {
            return Err(parse_error(&bytes));
        }
        serde_json::from_slice(&bytes).map_err(|error| ServiceError { errno: EIO, message: error.to_string() })
    }

    fn read(&self, args: Value) -> Result<Vec<u8>, ServiceError> {
        let body = args.to_string();
        let (status, bytes) = self.post("/read", body.as_bytes())?;
        if status != 200 {
            return Err(parse_error(&bytes));
        }
        Ok(bytes)
    }

    fn write(&self, handle: &str, offset: u64, data: &[u8]) -> Result<(), ServiceError> {
        let (status, bytes) = self.post(&format!("/write?handle={handle}&offset={offset}"), data)?;
        if status != 200 {
            return Err(parse_error(&bytes));
        }
        Ok(())
    }
}

fn parse_error(bytes: &[u8]) -> ServiceError {
    let value: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
    let error = value.get("error");
    let code = error.and_then(|entry| entry.get("code")).and_then(Value::as_str).unwrap_or("EIO");
    let message = error
        .and_then(|entry| entry.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("service error")
        .to_string();
    let explicit = error.and_then(|entry| entry.get("errno")).and_then(Value::as_str);
    let errno = match explicit {
        Some("ENOENT") => ENOENT,
        Some("ENOTDIR") => ENOTDIR,
        Some("EISDIR") => EISDIR,
        Some("ENOTEMPTY") => ENOTEMPTY,
        Some("EEXIST") => EEXIST,
        Some("EACCES") => EACCES,
        Some("EBADF") => libc::EBADF,
        _ => match code {
            "NOT_FOUND" => ENOENT,
            "PERMISSION_DENIED" => EACCES,
            "NAME_CONFLICT" | "ALREADY_EXISTS" => EEXIST,
            "UNSUPPORTED_OPERATION" => EINVAL,
            _ => EIO,
        },
    };
    ServiceError { errno, message }
}

struct Handle {
    service: String,
    writable: bool,
    dirty: bool,
}

struct VaultFs {
    client: Client,
    ino_to_path: HashMap<u64, String>,
    path_to_ino: HashMap<String, u64>,
    next_ino: u64,
    handles: HashMap<u64, Handle>,
    next_fh: u64,
    dir_cache: HashMap<String, (Instant, Vec<(u64, FileType, String)>)>,
}

fn path_join(parent: &str, name: &str) -> String {
    if name == "." {
        return parent.to_string();
    }
    if name == ".." {
        if parent == "/" {
            return "/".to_string();
        }
        let trimmed = parent.trim_end_matches('/');
        return match trimmed.rfind('/') {
            Some(0) | None => "/".to_string(),
            Some(index) => trimmed[..index].to_string(),
        };
    }
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

impl VaultFs {
    fn new(client: Client) -> Self {
        let mut ino_to_path = HashMap::new();
        let mut path_to_ino = HashMap::new();
        ino_to_path.insert(1, "/".to_string());
        path_to_ino.insert("/".to_string(), 1);
        Self { client, ino_to_path, path_to_ino, next_ino: 2, handles: HashMap::new(), next_fh: 1, dir_cache: HashMap::new() }
    }

    fn ino_for(&mut self, path: &str) -> u64 {
        if let Some(ino) = self.path_to_ino.get(path) {
            return *ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.ino_to_path.insert(ino, path.to_string());
        self.path_to_ino.insert(path.to_string(), ino);
        ino
    }

    fn path_for(&self, ino: u64) -> Option<String> {
        self.ino_to_path.get(&ino).cloned()
    }

    fn forget_subtree(&mut self, prefix: &str) {
        let stale: Vec<String> = self
            .path_to_ino
            .keys()
            .filter(|path| path.as_str() == prefix || path.starts_with(&format!("{prefix}/")))
            .cloned()
            .collect();
        for path in stale {
            if let Some(ino) = self.path_to_ino.remove(&path) {
                self.ino_to_path.remove(&ino);
            }
        }
    }

    fn attr_for(&mut self, _path: &str, stat: &Value, ino: u64) -> FileAttr {
        let is_dir = stat.get("type").and_then(Value::as_str) == Some("dir");
        let size = stat.get("size").and_then(Value::as_u64).unwrap_or(0);
        let mtime_ms = stat.get("mtime_ms").and_then(Value::as_u64).unwrap_or(0);
        let modified = UNIX_EPOCH + Duration::from_millis(mtime_ms);
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        FileAttr {
            ino,
            size,
            blocks: (size + 511) / 512,
            atime: modified,
            mtime: modified,
            ctime: modified,
            crtime: modified,
            kind: if is_dir { FileType::Directory } else { FileType::RegularFile },
            perm: if is_dir { 0o755 } else { 0o644 },
            nlink: if is_dir { 2 } else { 1 },
            uid,
            gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn stat_path(&mut self, path: &str) -> Result<(u64, FileAttr), ServiceError> {
        let stat = self.client.rpc("stat", json!({ "path": path }))?;
        let ino = self.ino_for(path);
        let attr = self.attr_for(path, &stat, ino);
        Ok((ino, attr))
    }

    fn reply_errno(reply: impl FnOnce(i32), error: ServiceError) {
        eprintln!("fuse error: {} (errno {})", error.message, error.errno);
        reply(error.errno);
    }

    fn open_write(&mut self, path: &str, truncate: bool) -> Result<u64, ServiceError> {
        let result = self.client.rpc("open_write", json!({ "path": path, "truncate": truncate }))?;
        let service = result
            .get("handle")
            .and_then(Value::as_str)
            .ok_or(ServiceError { errno: EIO, message: "missing write handle".to_string() })?
            .to_string();
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(fh, Handle { service, writable: true, dirty: false });
        Ok(fh)
    }
}

impl Filesystem for VaultFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        // Larger transfers amortize the loopback RPC; the service caps reads.
        let _ = config.set_max_write(1024 * 1024);
        let _ = config.set_max_readahead(1024 * 1024);
        Ok(())
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(ENOENT);
            return;
        };
        let name = String::from_utf8_lossy(name.as_bytes()).to_string();
        let path = path_join(&parent_path, &name);
        match self.stat_path(&path) {
            Ok((_ino, attr)) => reply.entry(&TTL, &attr, 0),
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyAttr) {
        let Some(path) = self.path_for(ino) else {
            reply.error(ENOENT);
            return;
        };
        match self.stat_path(&path) {
            Ok((_ino, attr)) => reply.attr(&TTL, &attr),
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn readdir(&mut self, _req: &Request<'_>, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectory) {
        let Some(path) = self.path_for(ino) else {
            reply.error(ENOENT);
            return;
        };
        let cached = self.dir_cache.get(&path).cloned();
        let cached = match cached {
            Some((stamp, rows)) if stamp.elapsed() < Duration::from_secs(1) => Some(rows),
            _ => None,
        };
        let rows: Vec<(u64, FileType, String)> = if let Some(rows) = cached {
            rows
        } else {
            let listing = match self.client.rpc("list_names", json!({ "path": path })) {
                Ok(value) => value,
                Err(error) => return Self::reply_errno(|errno| reply.error(errno), error),
            };
            let entries = listing.get("entries").and_then(Value::as_array).cloned().unwrap_or_default();
            let parent_path = if path == "/" { "/".to_string() } else {
                let trimmed = path.trim_end_matches('/');
                match trimmed.rfind('/') {
                    Some(0) | None => "/".to_string(),
                    Some(index) => trimmed[..index].to_string(),
                }
            };
            let parent_ino = self.ino_for(&parent_path);
            let mut rows: Vec<(u64, FileType, String)> = vec![
                (ino, FileType::Directory, ".".to_string()),
                (parent_ino, FileType::Directory, "..".to_string()),
            ];
            for entry in entries {
                let name = entry.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                if name.is_empty() { continue; }
                let kind = if entry.get("type").and_then(Value::as_str) == Some("dir") { FileType::Directory } else { FileType::RegularFile };
                let child = path_join(&path, &name);
                let child_ino = self.ino_for(&child);
                rows.push((child_ino, kind, name));
            }
            self.dir_cache.insert(path.clone(), (Instant::now(), rows.clone()));
            rows
        };
        for (index, (child_ino, kind, name)) in rows.iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(*child_ino, (index + 1) as i64, *kind, name) {
                break;
            }
        }
        reply.ok();
        return;
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let Some(path) = self.path_for(ino) else {
            reply.error(ENOENT);
            return;
        };
        let access = flags & libc::O_ACCMODE;
        let writable = access == libc::O_WRONLY || access == libc::O_RDWR;
        if !writable {
            reply.opened(0, 0);
            return;
        }
        let truncate = flags & libc::O_TRUNC != 0;
        match self.open_write(&path, truncate) {
            Ok(fh) => { eprintln!("OPEN {path:?} fh={fh}"); reply.opened(fh, 0) },
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock: Option<u64>,
        reply: ReplyData,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(ENOENT);
            return;
        };
        let args = match self.handles.get(&fh) {
            Some(handle) if handle.writable => json!({ "handle": handle.service, "offset": offset as u64, "size": size }),
            _ => json!({ "path": path, "offset": offset as u64, "size": size }),
        };
        match self.client.read(args) {
            Ok(bytes) => reply.data(&bytes),
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(service) = self.handles.get_mut(&fh).map(|handle| {
            handle.dirty = true;
            handle.service.clone()
        }) else {
            reply.error(libc::EBADF);
            return;
        };
        let _ = ino;
        match self.client.write(&service, offset as u64, data) {
            Ok(()) => reply.written(data.len() as u32),
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
        let _ = ino;
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(ENOENT);
            return;
        };
        let name = String::from_utf8_lossy(name.as_bytes()).to_string();
        let path = path_join(&parent_path, &name);
        self.dir_cache.clear();
        match self.open_write(&path, true) {
            Ok(fh) => {
                eprintln!("CREATE {path:?} fh={fh}");
                let ino = self.ino_for(&path);
                let attr = FileAttr {
                    ino,
                    size: 0,
                    blocks: 0,
                    atime: UNIX_EPOCH,
                    mtime: UNIX_EPOCH,
                    ctime: UNIX_EPOCH,
                    crtime: UNIX_EPOCH,
                    kind: FileType::RegularFile,
                    perm: 0o644,
                    nlink: 1,
                    uid: unsafe { libc::getuid() },
                    gid: unsafe { libc::getgid() },
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                };
                reply.created(&TTL, &attr, 0, fh, 0);
            }
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn mkdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, _mode: u32, _umask: u32, reply: ReplyEntry) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(ENOENT);
            return;
        };
        let name = String::from_utf8_lossy(name.as_bytes()).to_string();
        let path = path_join(&parent_path, &name);
        self.dir_cache.clear();
        match self.client.rpc("mkdir", json!({ "path": path })) {
            Ok(_) => match self.stat_path(&path) {
                Ok((_ino, attr)) => reply.entry(&TTL, &attr, 0),
                Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
            },
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(ENOENT);
            return;
        };
        let name = String::from_utf8_lossy(name.as_bytes()).to_string();
        let path = path_join(&parent_path, &name);
        self.dir_cache.clear();
        match self.client.rpc("unlink", json!({ "path": path })) {
            Ok(_) => {
                self.forget_subtree(&path);
                reply.ok();
            }
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(ENOENT);
            return;
        };
        let name = String::from_utf8_lossy(name.as_bytes()).to_string();
        let path = path_join(&parent_path, &name);
        self.dir_cache.clear();
        match self.client.rpc("rmdir", json!({ "path": path })) {
            Ok(_) => {
                self.forget_subtree(&path);
                reply.ok();
            }
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        let (Some(parent_path), Some(new_parent_path)) = (self.path_for(parent), self.path_for(newparent)) else {
            reply.error(ENOENT);
            return;
        };
        let from = path_join(&parent_path, &String::from_utf8_lossy(name.as_bytes()));
        let to = path_join(&new_parent_path, &String::from_utf8_lossy(newname.as_bytes()));
        self.dir_cache.clear();
        match self.client.rpc("rename", json!({ "from": from, "to": to })) {
            Ok(_) => {
                self.forget_subtree(&from);
                self.forget_subtree(&to);
                reply.ok();
            }
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(ENOENT);
            return;
        };
        if let Some(new_size) = size {
            // If the kernel passes an open handle, truncate the staging file so
            // the later close-time commit writes the truncated content.
            let result = match fh.and_then(|handle| self.handles.get(&handle)) {
                Some(handle) => self.client.rpc("truncate_open", json!({ "handle": handle.service, "size": new_size })),
                None => self.client.rpc("truncate", json!({ "path": path, "size": new_size })),
            };
            if let Err(error) = result {
                return Self::reply_errno(|errno| reply.error(errno), error);
            }
        }
        match self.stat_path(&path) {
            Ok((_ino, mut attr)) => {
                // An open-handle truncate is still staged; report the requested
                // size so the kernel updates the inode immediately.
                if let Some(new_size) = size {
                    attr.size = new_size;
                    attr.blocks = (new_size + 511) / 512;
                }
                reply.attr(&TTL, &attr)
            }
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        // Commit on flush: close(2) waits for flush, whereas release may be
        // delivered asynchronously.  This makes "save then continue" ordering
        // (e.g. truncate after copy) deterministic.
        let Some(handle) = self.handles.get(&fh) else {
            reply.ok();
            return;
        };
        if !handle.writable {
            reply.ok();
            return;
        }
        if !handle.dirty {
            // Kernels may flush immediately after create/open, before any data
            // arrives; keep the staging handle so later writes still work.
            match self.client.rpc("fsync", json!({ "handle": handle.service })) {
                Ok(_) => reply.ok(),
                Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
            }
            return;
        }
        let handle = self.handles.remove(&fh).expect("handle checked");
        match self.client.rpc("commit", json!({ "handle": handle.service })) {
            Ok(_) => reply.ok(),
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn release(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _flags: i32, _lock_owner: Option<u64>, _flush: bool, reply: ReplyEmpty) {
        let Some(handle) = self.handles.remove(&fh) else {
            reply.ok();
            return;
        };
        if !handle.writable {
            reply.ok();
            return;
        }
        match self.client.rpc("commit", json!({ "handle": handle.service })) {
            Ok(_) => {
                // The path stays valid; do not drop its inode mapping or the
                // kernel will see the cached inode as ENOENT until a re-lookup.
                reply.ok();
            }
            Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
        }
    }

    fn fsync(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _datasync: bool, reply: ReplyEmpty) {
        if let Some(handle) = self.handles.get(&fh) {
            match self.client.rpc("fsync", json!({ "handle": handle.service })) {
                Ok(_) => reply.ok(),
                Err(error) => Self::reply_errno(|errno| reply.error(errno), error),
            }
        } else {
            reply.ok();
        }
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        match self.client.rpc("statfs", json!({})) {
            Ok(value) => {
                let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
                let free = value.get("free").and_then(Value::as_u64).unwrap_or(0);
                let bsize = value.get("bsize").and_then(Value::as_u64).unwrap_or(4096);
                let blocks = total / bsize.max(1);
                let bfree = free / bsize.max(1);
                reply.statfs(blocks, bfree, bfree, 0, 0, bsize as u32, 255, bsize as u32);
            }
            Err(_) => reply.statfs(0, 0, 0, 0, 0, 4096, 255, 4096),
        }
    }

    fn access(&mut self, _req: &Request<'_>, ino: u64, _mask: i32, reply: ReplyEmpty) {
        if self.path_for(ino).is_some() {
            reply.ok();
        } else {
            reply.error(ENOENT);
        }
    }

    fn opendir(&mut self, _req: &Request<'_>, _ino: u64, _flags: i32, reply: ReplyOpen) {
        reply.opened(0, 0);
    }

    fn releasedir(&mut self, _req: &Request<'_>, _ino: u64, _fh: u64, _flags: i32, reply: ReplyEmpty) {
        reply.ok();
    }

    fn readlink(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyData) {
        reply.error(EINVAL);
    }

    fn symlink(&mut self, _req: &Request<'_>, _parent: u64, _name: &OsStr, _link: &std::path::Path, reply: ReplyEntry) {
        reply.error(ENOSYS);
    }

    fn link(&mut self, _req: &Request<'_>, _ino: u64, _newparent: u64, _newname: &OsStr, reply: ReplyEntry) {
        reply.error(ENOSYS);
    }

    fn mknod(&mut self, _req: &Request<'_>, _parent: u64, _name: &OsStr, _mode: u32, _umask: u32, _rdev: u32, reply: ReplyEntry) {
        reply.error(ENOSYS);
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mountpoint = args.next().expect("usage: semanticvault-fuse <mountpoint> (env SV_SERVICE_URL, SV_SERVICE_TOKEN)");
    let url = std::env::var("SV_SERVICE_URL").expect("SV_SERVICE_URL is required");
    let token = std::env::var("SV_SERVICE_TOKEN").expect("SV_SERVICE_TOKEN is required");
    let host = url
        .strip_prefix("http://")
        .unwrap_or(&url)
        .trim_end_matches('/')
        .to_string();
    let fs = VaultFs::new(Client { host, token });
    let options = vec![
        MountOption::FSName("SemanticVault".to_string()),
        MountOption::Subtype("semanticvault".to_string()),
        MountOption::DefaultPermissions,
        MountOption::AutoUnmount,
    ];
    if let Err(error) = fuser::mount2(fs, mountpoint, &options) {
        eprintln!("mount failed: {error}");
        std::process::exit(1);
    }
}
