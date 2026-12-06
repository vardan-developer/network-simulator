#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::mpsc::{Receiver, Sender, SyncSender, sync_channel};
#[cfg(target_os = "linux")]
use std::thread::JoinHandle;

use crate::Res;
#[cfg(target_os = "linux")]
use crate::io_err;
#[cfg(target_os = "linux")]
use crate::topo::{MountCache, MountMode, MountSpec, ShareSpec};

// ---------------------------------------------------------------- Constants & Metrics

pub const MAX_RPC_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const FUSE_ROOT_ID: u64 = 1;
pub const FUSE_MAX_WRITE: u32 = 131_072;
pub const FUSE_READ_BUF_SIZE: usize = (FUSE_MAX_WRITE as usize) + 4096;

/// Lock-free per-mount counters exported to Prometheus `/metrics`.
#[derive(Debug, Default)]
pub struct MountCounters {
    pub ops_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub bytes_read: AtomicU64,
    pub bytes_written: AtomicU64,
    pub reconnects_total: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct MountCounterEntry {
    pub machine: String,
    pub share: String,
    pub path: String,
    pub counters: Arc<MountCounters>,
}

// ---------------------------------------------------------------- Linux FUSE ABI (7.23+)

pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 23;

pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SETATTR: u32 = 4;
pub const FUSE_READLINK: u32 = 5;
pub const FUSE_SYMLINK: u32 = 6;
pub const FUSE_MKDIR: u32 = 9;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RMDIR: u32 = 11;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_LINK: u32 = 13;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_STATFS: u32 = 17;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_FSYNC: u32 = 20;
pub const FUSE_FLUSH: u32 = 25;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_FSYNCDIR: u32 = 30;
pub const FUSE_GETLK: u32 = 31;
pub const FUSE_SETLK: u32 = 32;
pub const FUSE_SETLKW: u32 = 33;
pub const FUSE_ACCESS: u32 = 34;
pub const FUSE_CREATE: u32 = 35;
pub const FUSE_INTERRUPT: u32 = 36;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_BATCH_FORGET: u32 = 42;
pub const FUSE_RENAME2: u32 = 45;

pub const FATTR_MODE: u32 = 1 << 0;
pub const FATTR_SIZE: u32 = 1 << 3;
pub const FATTR_ATIME: u32 = 1 << 4;
pub const FATTR_MTIME: u32 = 1 << 5;
pub const FATTR_FH: u32 = 1 << 6;
pub const FATTR_ATIME_NOW: u32 = 1 << 7;
pub const FATTR_MTIME_NOW: u32 = 1 << 8;

pub const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub const FUSE_ASYNC_READ: u32 = 1 << 0;
pub const FUSE_POSIX_LOCKS: u32 = 1 << 1;
pub const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
pub const FUSE_BIG_WRITES: u32 = 1 << 5;
pub const FUSE_FLOCK_LOCKS: u32 = 1 << 10;
pub const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseOutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseInitInPrefix {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseInitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
    pub unused: [u16; 11],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseEntryOut {
    pub nodeid: u64,
    pub generation: u64,
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub entry_valid_nsec: u32,
    pub attr_valid_nsec: u32,
    pub attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseAttrOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub dummy: u32,
    pub attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseSetattrIn {
    pub valid: u32,
    pub padding: u32,
    pub fh: u64,
    pub size: u64,
    pub lock_owner: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub unused4: u32,
    pub uid: u32,
    pub gid: u32,
    pub unused5: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseOpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseOpenOut {
    pub fh: u64,
    pub open_flags: u32,
    pub backing_id: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseCreateIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseWriteIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub write_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseWriteOut {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseReleaseIn {
    pub fh: u64,
    pub flags: u32,
    pub release_flags: u32,
    pub lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseFsyncIn {
    pub fh: u64,
    pub fsync_flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseFlushIn {
    pub fh: u64,
    pub unused: u32,
    pub padding: u32,
    pub lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseMkdirIn {
    pub mode: u32,
    pub umask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseRenameIn {
    pub newdir: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseRename2In {
    pub newdir: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseLinkIn {
    pub oldnodeid: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseForgetIn {
    pub nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseBatchForgetIn {
    pub count: u32,
    pub dummy: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseDirent {
    pub ino: u64,
    pub off: u64,
    pub namelen: u32,
    pub typ: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseKstatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub padding: u32,
    pub spare: [u32; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseFileLock {
    pub start: u64,
    pub end: u64,
    pub typ: u32,
    pub pid: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseLkIn {
    pub fh: u64,
    pub owner: u64,
    pub lk: FuseFileLock,
    pub lk_flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseLkOut {
    pub lk: FuseFileLock,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FuseInterruptIn {
    pub unique: u64,
}

// Compile-time Linux FUSE ABI size checks (verified against <linux/fuse.h>).
const _: () = {
    assert!(std::mem::size_of::<FuseInHeader>() == 40);
    assert!(std::mem::size_of::<FuseOutHeader>() == 16);
    assert!(std::mem::size_of::<FuseInitOut>() == 64);
    assert!(std::mem::size_of::<FuseAttr>() == 88);
    assert!(std::mem::size_of::<FuseEntryOut>() == 128);
    assert!(std::mem::size_of::<FuseAttrOut>() == 104);
    assert!(std::mem::size_of::<FuseSetattrIn>() == 88);
    assert!(std::mem::size_of::<FuseOpenIn>() == 8);
    assert!(std::mem::size_of::<FuseOpenOut>() == 16);
    assert!(std::mem::size_of::<FuseCreateIn>() == 16);
    assert!(std::mem::size_of::<FuseReadIn>() == 40);
    assert!(std::mem::size_of::<FuseWriteIn>() == 40);
    assert!(std::mem::size_of::<FuseWriteOut>() == 8);
    assert!(std::mem::size_of::<FuseReleaseIn>() == 24);
    assert!(std::mem::size_of::<FuseFsyncIn>() == 16);
    assert!(std::mem::size_of::<FuseFlushIn>() == 24);
    assert!(std::mem::size_of::<FuseMkdirIn>() == 8);
    assert!(std::mem::size_of::<FuseRenameIn>() == 8);
    assert!(std::mem::size_of::<FuseRename2In>() == 16);
    assert!(std::mem::size_of::<FuseLinkIn>() == 8);
    assert!(std::mem::size_of::<FuseForgetIn>() == 8);
    assert!(std::mem::size_of::<FuseBatchForgetIn>() == 8);
    assert!(std::mem::size_of::<FuseForgetOne>() == 16);
    assert!(std::mem::size_of::<FuseDirent>() == 24);
    assert!(std::mem::size_of::<FuseKstatfs>() == 80);
    assert!(std::mem::size_of::<FuseFileLock>() == 24);
    assert!(std::mem::size_of::<FuseLkIn>() == 48);
    assert!(std::mem::size_of::<FuseLkOut>() == 24);
    assert!(std::mem::size_of::<FuseInterruptIn>() == 8);
};

fn read_struct<T: Copy>(buf: &[u8]) -> Option<(T, &[u8])> {
    let sz = std::mem::size_of::<T>();
    if buf.len() < sz {
        return None;
    }
    let val = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const T) };
    Some((val, &buf[sz..]))
}

fn as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T) as *const u8, std::mem::size_of::<T>()) }
}

fn cstr_from_slice(buf: &[u8]) -> Option<(&str, &[u8])> {
    let nul = buf.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&buf[..nul]).ok()?;
    Some((s, &buf[nul + 1..]))
}

pub fn pack_dirents(entries: &[WireDirent], offset: u64, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let start = offset as usize;
    if start >= entries.len() {
        return out;
    }
    for (idx, e) in entries.iter().enumerate().skip(start) {
        let name = e.name.as_bytes();
        let raw_len = std::mem::size_of::<FuseDirent>() + name.len();
        let aligned = (raw_len + 7) & !7;
        if out.len() + aligned > max_bytes {
            break;
        }
        let d = FuseDirent {
            ino: e.ino,
            off: (idx + 1) as u64,
            namelen: name.len() as u32,
            typ: e.typ,
        };
        out.extend_from_slice(as_bytes(&d));
        out.extend_from_slice(name);
        let pad = aligned - raw_len;
        out.resize(out.len() + pad, 0);
    }
    out
}

// ---------------------------------------------------------------- Binary TCP Wire Protocol

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: i64,
    pub atime_nsec: u32,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub ctime: i64,
    pub ctime_nsec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
}

impl WireAttr {
    pub fn to_fuse(&self, nodeid: u64) -> FuseAttr {
        FuseAttr {
            ino: nodeid,
            size: self.size,
            blocks: self.blocks,
            atime: self.atime.max(0) as u64,
            mtime: self.mtime.max(0) as u64,
            ctime: self.ctime.max(0) as u64,
            atimensec: self.atime_nsec,
            mtimensec: self.mtime_nsec,
            ctimensec: self.ctime_nsec,
            mode: self.mode,
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: self.rdev,
            blksize: self.blksize,
            flags: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDirent {
    pub ino: u64,
    pub typ: u32,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireStatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireLock {
    pub start: u64,
    pub end: u64,
    pub typ: u32,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetFsReq {
    Getattr {
        path: String,
    },
    Lookup {
        parent: String,
        name: String,
    },
    Setattr {
        path: String,
        fh: u64,
        valid: u32,
        size: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        atime: i64,
        atime_nsec: u32,
        mtime: i64,
        mtime_nsec: u32,
    },
    Readdir {
        path: String,
    },
    Open {
        path: String,
        flags: u32,
    },
    Create {
        parent: String,
        name: String,
        mode: u32,
        flags: u32,
    },
    Read {
        path: String,
        fh: u64,
        offset: u64,
        size: u32,
    },
    Write {
        path: String,
        fh: u64,
        offset: u64,
        open_flags: u32,
        data: Vec<u8>,
    },
    Release {
        fh: u64,
        owner: u64,
    },
    Flush {
        path: String,
        fh: u64,
        owner: u64,
    },
    Fsync {
        path: String,
        fh: u64,
        datasync: bool,
    },
    Mkdir {
        parent: String,
        name: String,
        mode: u32,
    },
    Unlink {
        parent: String,
        name: String,
    },
    Rmdir {
        parent: String,
        name: String,
    },
    Rename {
        old_parent: String,
        old_name: String,
        new_parent: String,
        new_name: String,
        flags: u32,
    },
    Symlink {
        parent: String,
        name: String,
        target: String,
    },
    Readlink {
        path: String,
    },
    Link {
        old_path: String,
        new_parent: String,
        new_name: String,
    },
    Statfs,
    Getlk {
        path: String,
        owner: u64,
        lock: WireLock,
    },
    Setlk {
        path: String,
        owner: u64,
        lock: WireLock,
        sleep: bool,
    },
    Hello {
        client_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetFsResp {
    Ok,
    Err(i32),
    Attr(WireAttr),
    Opened { fh: u64, attr: WireAttr },
    Bytes(Vec<u8>),
    Written(u32),
    Dirents(Vec<WireDirent>),
    Text(String),
    Statfs(WireStatfs),
    Lock(WireLock),
}

struct WireEnc {
    buf: Vec<u8>,
}

impl WireEnc {
    fn new() -> Self {
        Self { buf: Vec::with_capacity(128) }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn attr(&mut self, a: &WireAttr) {
        self.u64(a.ino);
        self.u64(a.size);
        self.u64(a.blocks);
        self.i64(a.atime);
        self.u32(a.atime_nsec);
        self.i64(a.mtime);
        self.u32(a.mtime_nsec);
        self.i64(a.ctime);
        self.u32(a.ctime_nsec);
        self.u32(a.mode);
        self.u32(a.nlink);
        self.u32(a.uid);
        self.u32(a.gid);
        self.u32(a.rdev);
        self.u32(a.blksize);
    }
    fn lock(&mut self, l: &WireLock) {
        self.u64(l.start);
        self.u64(l.end);
        self.u32(l.typ);
        self.u32(l.pid);
    }
}

struct WireDec<'a> {
    buf: &'a [u8],
}

impl<'a> WireDec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.buf.len() < n {
            return Err("truncated netfs frame".into());
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> Res<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Res<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Res<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > MAX_RPC_FRAME_BYTES {
            return Err("netfs byte field exceeds frame cap".into());
        }
        Ok(self.take(len)?.to_vec())
    }
    fn str(&mut self) -> Res<String> {
        let b = self.bytes()?;
        String::from_utf8(b).map_err(|_| "invalid utf-8 in netfs frame".into())
    }
    fn attr(&mut self) -> Res<WireAttr> {
        Ok(WireAttr {
            ino: self.u64()?,
            size: self.u64()?,
            blocks: self.u64()?,
            atime: self.i64()?,
            atime_nsec: self.u32()?,
            mtime: self.i64()?,
            mtime_nsec: self.u32()?,
            ctime: self.i64()?,
            ctime_nsec: self.u32()?,
            mode: self.u32()?,
            nlink: self.u32()?,
            uid: self.u32()?,
            gid: self.u32()?,
            rdev: self.u32()?,
            blksize: self.u32()?,
        })
    }
    fn lock(&mut self) -> Res<WireLock> {
        Ok(WireLock {
            start: self.u64()?,
            end: self.u64()?,
            typ: self.u32()?,
            pid: self.u32()?,
        })
    }
}

pub fn encode_req(req: &NetFsReq) -> Vec<u8> {
    let mut e = WireEnc::new();
    match req {
        NetFsReq::Getattr { path } => {
            e.u8(1);
            e.str(path);
        }
        NetFsReq::Lookup { parent, name } => {
            e.u8(2);
            e.str(parent);
            e.str(name);
        }
        NetFsReq::Setattr {
            path,
            fh,
            valid,
            size,
            mode,
            uid,
            gid,
            atime,
            atime_nsec,
            mtime,
            mtime_nsec,
        } => {
            e.u8(3);
            e.str(path);
            e.u64(*fh);
            e.u32(*valid);
            e.u64(*size);
            e.u32(*mode);
            e.u32(*uid);
            e.u32(*gid);
            e.i64(*atime);
            e.u32(*atime_nsec);
            e.i64(*mtime);
            e.u32(*mtime_nsec);
        }
        NetFsReq::Readdir { path } => {
            e.u8(4);
            e.str(path);
        }
        NetFsReq::Open { path, flags } => {
            e.u8(5);
            e.str(path);
            e.u32(*flags);
        }
        NetFsReq::Create { parent, name, mode, flags } => {
            e.u8(6);
            e.str(parent);
            e.str(name);
            e.u32(*mode);
            e.u32(*flags);
        }
        NetFsReq::Read { path, fh, offset, size } => {
            e.u8(7);
            e.str(path);
            e.u64(*fh);
            e.u64(*offset);
            e.u32(*size);
        }
        NetFsReq::Write { path, fh, offset, open_flags, data } => {
            e.u8(8);
            e.str(path);
            e.u64(*fh);
            e.u64(*offset);
            e.u32(*open_flags);
            e.bytes(data);
        }
        NetFsReq::Release { fh, owner } => {
            e.u8(9);
            e.u64(*fh);
            e.u64(*owner);
        }
        NetFsReq::Flush { path, fh, owner } => {
            e.u8(10);
            e.str(path);
            e.u64(*fh);
            e.u64(*owner);
        }
        NetFsReq::Fsync { path, fh, datasync } => {
            e.u8(11);
            e.str(path);
            e.u64(*fh);
            e.u8(u8::from(*datasync));
        }
        NetFsReq::Mkdir { parent, name, mode } => {
            e.u8(12);
            e.str(parent);
            e.str(name);
            e.u32(*mode);
        }
        NetFsReq::Unlink { parent, name } => {
            e.u8(13);
            e.str(parent);
            e.str(name);
        }
        NetFsReq::Rmdir { parent, name } => {
            e.u8(14);
            e.str(parent);
            e.str(name);
        }
        NetFsReq::Rename { old_parent, old_name, new_parent, new_name, flags } => {
            e.u8(15);
            e.str(old_parent);
            e.str(old_name);
            e.str(new_parent);
            e.str(new_name);
            e.u32(*flags);
        }
        NetFsReq::Symlink { parent, name, target } => {
            e.u8(16);
            e.str(parent);
            e.str(name);
            e.str(target);
        }
        NetFsReq::Readlink { path } => {
            e.u8(17);
            e.str(path);
        }
        NetFsReq::Link { old_path, new_parent, new_name } => {
            e.u8(18);
            e.str(old_path);
            e.str(new_parent);
            e.str(new_name);
        }
        NetFsReq::Statfs => {
            e.u8(19);
        }
        NetFsReq::Getlk { path, owner, lock } => {
            e.u8(20);
            e.str(path);
            e.u64(*owner);
            e.lock(lock);
        }
        NetFsReq::Setlk { path, owner, lock, sleep } => {
            e.u8(21);
            e.str(path);
            e.u64(*owner);
            e.lock(lock);
            e.u8(u8::from(*sleep));
        }
        NetFsReq::Hello { client_id } => {
            e.u8(22);
            e.u64(*client_id);
        }
    }
    e.buf
}

pub fn decode_req(buf: &[u8]) -> Res<NetFsReq> {
    let mut d = WireDec::new(buf);
    match d.u8()? {
        1 => Ok(NetFsReq::Getattr { path: d.str()? }),
        2 => Ok(NetFsReq::Lookup { parent: d.str()?, name: d.str()? }),
        3 => Ok(NetFsReq::Setattr {
            path: d.str()?,
            fh: d.u64()?,
            valid: d.u32()?,
            size: d.u64()?,
            mode: d.u32()?,
            uid: d.u32()?,
            gid: d.u32()?,
            atime: d.i64()?,
            atime_nsec: d.u32()?,
            mtime: d.i64()?,
            mtime_nsec: d.u32()?,
        }),
        4 => Ok(NetFsReq::Readdir { path: d.str()? }),
        5 => Ok(NetFsReq::Open { path: d.str()?, flags: d.u32()? }),
        6 => Ok(NetFsReq::Create {
            parent: d.str()?,
            name: d.str()?,
            mode: d.u32()?,
            flags: d.u32()?,
        }),
        7 => Ok(NetFsReq::Read {
            path: d.str()?,
            fh: d.u64()?,
            offset: d.u64()?,
            size: d.u32()?,
        }),
        8 => Ok(NetFsReq::Write {
            path: d.str()?,
            fh: d.u64()?,
            offset: d.u64()?,
            open_flags: d.u32()?,
            data: d.bytes()?,
        }),
        9 => Ok(NetFsReq::Release { fh: d.u64()?, owner: d.u64()? }),
        10 => Ok(NetFsReq::Flush { path: d.str()?, fh: d.u64()?, owner: d.u64()? }),
        11 => Ok(NetFsReq::Fsync { path: d.str()?, fh: d.u64()?, datasync: d.u8()? != 0 }),
        12 => Ok(NetFsReq::Mkdir { parent: d.str()?, name: d.str()?, mode: d.u32()? }),
        13 => Ok(NetFsReq::Unlink { parent: d.str()?, name: d.str()? }),
        14 => Ok(NetFsReq::Rmdir { parent: d.str()?, name: d.str()? }),
        15 => Ok(NetFsReq::Rename {
            old_parent: d.str()?,
            old_name: d.str()?,
            new_parent: d.str()?,
            new_name: d.str()?,
            flags: d.u32()?,
        }),
        16 => Ok(NetFsReq::Symlink { parent: d.str()?, name: d.str()?, target: d.str()? }),
        17 => Ok(NetFsReq::Readlink { path: d.str()? }),
        18 => Ok(NetFsReq::Link {
            old_path: d.str()?,
            new_parent: d.str()?,
            new_name: d.str()?,
        }),
        19 => Ok(NetFsReq::Statfs),
        20 => Ok(NetFsReq::Getlk { path: d.str()?, owner: d.u64()?, lock: d.lock()? }),
        21 => Ok(NetFsReq::Setlk {
            path: d.str()?,
            owner: d.u64()?,
            lock: d.lock()?,
            sleep: d.u8()? != 0,
        }),
        22 => Ok(NetFsReq::Hello { client_id: d.u64()? }),
        op => Err(format!("unknown netfs req op {op}")),
    }
}

pub fn encode_resp(resp: &NetFsResp) -> Vec<u8> {
    let mut e = WireEnc::new();
    match resp {
        NetFsResp::Ok => e.u8(0),
        NetFsResp::Err(errno) => {
            e.u8(1);
            e.i32(*errno);
        }
        NetFsResp::Attr(a) => {
            e.u8(2);
            e.attr(a);
        }
        NetFsResp::Opened { fh, attr } => {
            e.u8(3);
            e.u64(*fh);
            e.attr(attr);
        }
        NetFsResp::Bytes(b) => {
            e.u8(4);
            e.bytes(b);
        }
        NetFsResp::Written(n) => {
            e.u8(5);
            e.u32(*n);
        }
        NetFsResp::Dirents(list) => {
            e.u8(6);
            e.u32(list.len() as u32);
            for d in list {
                e.u64(d.ino);
                e.u32(d.typ);
                e.str(&d.name);
            }
        }
        NetFsResp::Text(s) => {
            e.u8(7);
            e.str(s);
        }
        NetFsResp::Statfs(s) => {
            e.u8(8);
            e.u64(s.blocks);
            e.u64(s.bfree);
            e.u64(s.bavail);
            e.u64(s.files);
            e.u64(s.ffree);
            e.u32(s.bsize);
            e.u32(s.namelen);
            e.u32(s.frsize);
        }
        NetFsResp::Lock(l) => {
            e.u8(9);
            e.lock(l);
        }
    }
    e.buf
}

pub fn decode_resp(buf: &[u8]) -> Res<NetFsResp> {
    let mut d = WireDec::new(buf);
    match d.u8()? {
        0 => Ok(NetFsResp::Ok),
        1 => Ok(NetFsResp::Err(d.i32()?)),
        2 => Ok(NetFsResp::Attr(d.attr()?)),
        3 => Ok(NetFsResp::Opened { fh: d.u64()?, attr: d.attr()? }),
        4 => Ok(NetFsResp::Bytes(d.bytes()?)),
        5 => Ok(NetFsResp::Written(d.u32()?)),
        6 => {
            let n = d.u32()? as usize;
            if n > 1_000_000 {
                return Err("too many dirents".into());
            }
            let mut list = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                list.push(WireDirent {
                    ino: d.u64()?,
                    typ: d.u32()?,
                    name: d.str()?,
                });
            }
            Ok(NetFsResp::Dirents(list))
        }
        7 => Ok(NetFsResp::Text(d.str()?)),
        8 => Ok(NetFsResp::Statfs(WireStatfs {
            blocks: d.u64()?,
            bfree: d.u64()?,
            bavail: d.u64()?,
            files: d.u64()?,
            ffree: d.u64()?,
            bsize: d.u32()?,
            namelen: d.u32()?,
            frsize: d.u32()?,
        })),
        9 => Ok(NetFsResp::Lock(d.lock()?)),
        op => Err(format!("unknown netfs resp tag {op}")),
    }
}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = payload.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid netfs frame length {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------- Path Confinement & Inode Table

pub fn validate_name_component(name: &str) -> Result<(), i32> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(libc::EINVAL);
    }
    Ok(())
}

pub fn join_rel_path(parent: &str, name: &str) -> Result<String, i32> {
    validate_name_component(name)?;
    if parent.is_empty() {
        Ok(name.to_string())
    } else {
        Ok(format!("{parent}/{name}"))
    }
}

/// Resolve a clean relative path safely inside canonical `root_canon`.
/// Verifies every intermediate parent stays inside `root_canon` (blocking symlink escapes),
/// while NOT following a final-component symlink itself (so lstat/unlink/readlink/rename work).
pub fn resolve_confined_path(root_canon: &Path, rel: &str) -> Result<PathBuf, i32> {
    if rel.is_empty() {
        return Ok(root_canon.to_path_buf());
    }
    if rel.starts_with('/') || rel.ends_with('/') || rel.contains('\0') {
        return Err(libc::EINVAL);
    }
    let comps: Vec<&str> = rel.split('/').collect();
    for &c in &comps {
        validate_name_component(c)?;
    }
    let mut cur = root_canon.to_path_buf();
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp);
        let is_last = idx + 1 == comps.len();
        if !is_last {
            // Intermediate directory must resolve strictly within root_canon.
            let canon = std::fs::canonicalize(&cur).map_err(io_errno)?;
            if !canon.starts_with(root_canon) {
                return Err(libc::EACCES);
            }
            cur = canon;
        }
    }
    Ok(cur)
}

fn io_errno(e: io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Client-side bidirectional `nodeid <-> rel_path` table with FUSE lookup refcounting.
#[derive(Debug)]
pub struct InodeTable {
    next_id: u64,
    id_to_path: HashMap<u64, (String, u64)>, // nodeid -> (rel_path, nlookup)
    path_to_id: HashMap<String, u64>,
}

impl Default for InodeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeTable {
    pub fn new() -> Self {
        let mut id_to_path = HashMap::new();
        let mut path_to_id = HashMap::new();
        id_to_path.insert(FUSE_ROOT_ID, (String::new(), 1));
        path_to_id.insert(String::new(), FUSE_ROOT_ID);
        Self {
            next_id: FUSE_ROOT_ID + 1,
            id_to_path,
            path_to_id,
        }
    }

    pub fn path_of(&self, nodeid: u64) -> Option<String> {
        self.id_to_path.get(&nodeid).map(|(p, _)| p.clone())
    }

    pub fn lookup_or_insert(&mut self, rel_path: String) -> u64 {
        if let Some(&id) = self.path_to_id.get(&rel_path) {
            if let Some((_, n)) = self.id_to_path.get_mut(&id) {
                *n = n.saturating_add(1);
            }
            return id;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.id_to_path.insert(id, (rel_path.clone(), 1));
        self.path_to_id.insert(rel_path, id);
        id
    }

    pub fn forget(&mut self, nodeid: u64, nlookup: u64) {
        if nodeid == FUSE_ROOT_ID {
            return;
        }
        let remove_path = if let Some((path, ref mut cnt)) = self.id_to_path.get_mut(&nodeid) {
            *cnt = cnt.saturating_sub(nlookup);
            if *cnt == 0 {
                Some(path.clone())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(p) = remove_path {
            self.id_to_path.remove(&nodeid);
            if self.path_to_id.get(&p).copied() == Some(nodeid) {
                self.path_to_id.remove(&p);
            }
        }
    }

    pub fn rename_path(&mut self, old_path: &str, new_path: &str) {
        if old_path == new_path {
            return;
        }
        // Detach any overwritten target path from path_to_id (keep its old nodeid alive if kernel still holds refs).
        self.path_to_id.remove(new_path);

        let prefix = format!("{old_path}/");
        let affected: Vec<(u64, String)> = self
            .id_to_path
            .iter()
            .filter_map(|(&id, (p, _))| {
                if p == old_path {
                    Some((id, new_path.to_string()))
                } else if let Some(rest) = p.strip_prefix(&prefix) {
                    Some((id, format!("{new_path}/{rest}")))
                } else {
                    None
                }
            })
            .collect();

        for (id, new_p) in affected {
            if let Some((old_p, _)) = self.id_to_path.get_mut(&id) {
                let prev = std::mem::replace(old_p, new_p.clone());
                if self.path_to_id.get(&prev).copied() == Some(id) {
                    self.path_to_id.remove(&prev);
                }
                self.path_to_id.insert(new_p, id);
            }
        }
    }
}

// ---------------------------------------------------------------- Server Advisory Lock Table

#[derive(Debug, Clone)]
struct LockEntry {
    conn_id: u64,
    owner: u64,
    pid: u32,
    start: u64,
    end: u64,
    exclusive: bool,
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start <= b_end && b_start <= a_end
}

#[derive(Default)]
pub struct LockTable {
    inner: Mutex<HashMap<String, Vec<LockEntry>>>,
    cv: Condvar,
}

impl LockTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn find_conflict(entries: &[LockEntry], conn_id: u64, owner: u64, start: u64, end: u64, exclusive: bool) -> Option<WireLock> {
        for e in entries {
            if e.conn_id == conn_id && e.owner == owner {
                continue;
            }
            if !ranges_overlap(start, end, e.start, e.end) {
                continue;
            }
            if exclusive || e.exclusive {
                return Some(WireLock {
                    start: e.start,
                    end: e.end,
                    typ: if e.exclusive { libc::F_WRLCK as u32 } else { libc::F_RDLCK as u32 },
                    pid: e.pid,
                });
            }
        }
        None
    }

    pub fn getlk(&self, path: &str, conn_id: u64, owner: u64, req: WireLock) -> WireLock {
        let exclusive = req.typ == libc::F_WRLCK as u32;
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = map.get(path) {
            if let Some(conflict) = Self::find_conflict(entries, conn_id, owner, req.start, req.end, exclusive) {
                return conflict;
            }
        }
        WireLock {
            start: req.start,
            end: req.end,
            typ: libc::F_UNLCK as u32,
            pid: 0,
        }
    }

    pub fn setlk(
        &self,
        path: &str,
        conn_id: u64,
        owner: u64,
        req: WireLock,
        sleep: bool,
        shutdown: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<(), i32> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if req.typ == libc::F_UNLCK as u32 {
            if let Some(entries) = map.get_mut(path) {
                Self::remove_owner_range(entries, conn_id, owner, req.start, req.end);
                if entries.is_empty() {
                    map.remove(path);
                }
            }
            self.cv.notify_all();
            return Ok(());
        }

        let exclusive = if req.typ == libc::F_WRLCK as u32 {
            true
        } else if req.typ == libc::F_RDLCK as u32 {
            false
        } else {
            return Err(libc::EINVAL);
        };

        loop {
            let conflict = map
                .get(path)
                .and_then(|entries| Self::find_conflict(entries, conn_id, owner, req.start, req.end, exclusive));
            if conflict.is_none() {
                let entries = map.entry(path.to_string()).or_default();
                Self::remove_owner_range(entries, conn_id, owner, req.start, req.end);
                entries.push(LockEntry {
                    conn_id,
                    owner,
                    pid: req.pid,
                    start: req.start,
                    end: req.end,
                    exclusive,
                });
                self.cv.notify_all();
                return Ok(());
            }
            if !sleep {
                return Err(libc::EAGAIN);
            }
            if shutdown.load(Ordering::Acquire) {
                return Err(libc::EINTR);
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(libc::ETIMEDOUT);
                }
            }
            let (guard, _) = self
                .cv
                .wait_timeout(map, Duration::from_millis(50))
                .unwrap_or_else(|e| e.into_inner());
            map = guard;
        }
    }

    fn remove_owner_range(entries: &mut Vec<LockEntry>, conn_id: u64, owner: u64, start: u64, end: u64) {
        let mut next = Vec::with_capacity(entries.len());
        for e in entries.drain(..) {
            if e.conn_id != conn_id || e.owner != owner || !ranges_overlap(start, end, e.start, e.end) {
                next.push(e);
                continue;
            }
            if e.start < start {
                next.push(LockEntry {
                    end: start - 1,
                    ..e.clone()
                });
            }
            if e.end > end && end < u64::MAX {
                next.push(LockEntry {
                    start: end + 1,
                    ..e
                });
            }
        }
        *entries = next;
    }

    pub fn release_owner(&self, conn_id: u64, owner: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        map.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| !(e.conn_id == conn_id && e.owner == owner));
            if entries.len() != before {
                changed = true;
            }
            !entries.is_empty()
        });
        if changed {
            self.cv.notify_all();
        }
    }

    pub fn release_conn(&self, conn_id: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        map.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| e.conn_id != conn_id);
            if entries.len() != before {
                changed = true;
            }
            !entries.is_empty()
        });
        if changed {
            self.cv.notify_all();
        }
    }
}

// ---------------------------------------------------------------- Linux Runtime

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use crate::control::{
        CtrlMsg, enter_private_mounts_and_cwd, recv_msg_with_fds, send_msg_with_fds, setns_or_err,
    };
    use crate::ns::Machine;
    use crate::service::linux::{MachineWatchInfo, ServiceAttachOk, SupervisorWake};
    use serde::{Deserialize, Serialize};
    use tokio::sync::watch;

    // -------------------------------- Persistent Mount Namespace Setup (`__mnt-setup`)

    #[derive(Debug, Serialize, Deserialize)]
    struct MntSetupMsg {
        hosts_path: String,
        resolv_path: String,
        private_tmp_path: Option<String>,
        private_run_path: Option<String>,
        mounts: Vec<MntSetupEntry>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct MntSetupEntry {
        path: String,
        read_only: bool,
    }

    pub struct MountedMachineResult {
        pub mnt_ns: File,
        pub fuse_fds: Vec<OwnedFd>,
    }

    /// Spawn single-threaded `netsim __mnt-setup --fd <sock>` to build a persistent mount namespace
    /// with `/etc/hosts`, `/etc/resolv.conf`, optional private `/tmp`+`/var/run`, and `/dev/fuse` mounts.
    pub fn setup_machine_mounts(
        hosts_path: &Path,
        resolv_path: &Path,
        private_tmp_path: Option<&Path>,
        private_run_path: Option<&Path>,
        mounts: &[MountSpec],
    ) -> Res<MountedMachineResult> {
        let mut sv = [-1i32; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) }
            != 0
        {
            return Err(format!("socketpair(__mnt-setup): {}", io_err(&io::Error::last_os_error())));
        }
        let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };

        let child_fd = child_sock.as_raw_fd();
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut cmd = Command::new(&exe);
        cmd.args(["__mnt-setup", "--fd", &child_fd.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                let fl = libc::fcntl(child_fd, libc::F_GETFD);
                if fl < 0 || libc::fcntl(child_fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn __mnt-setup: {e}"))?;
        drop(child_sock);

        let req = MntSetupMsg {
            hosts_path: hosts_path.display().to_string(),
            resolv_path: resolv_path.display().to_string(),
            private_tmp_path: private_tmp_path.map(|p| p.display().to_string()),
            private_run_path: private_run_path.map(|p| p.display().to_string()),
            mounts: mounts
                .iter()
                .map(|m| MntSetupEntry {
                    path: m.path.clone(),
                    read_only: m.read_only,
                })
                .collect(),
        };
        let payload = serde_json::to_vec(&req).map_err(|e| format!("serialize mnt-setup: {e}"))?;
        send_msg_with_fds(parent_sock.as_raw_fd(), &payload, &[])?;

        let (rsp, fds) = recv_msg_with_fds(parent_sock.as_raw_fd(), 1 + mounts.len() + 2)?;
        drop(parent_sock);
        let status = child.wait().map_err(|e| format!("wait __mnt-setup: {e}"))?;
        let mut stderr_s = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut stderr_s);
        }

        if rsp.is_empty() || rsp[0] != b'O' {
            let msg = String::from_utf8_lossy(&rsp);
            let detail = if !msg.is_empty() {
                msg.trim().to_string()
            } else if !stderr_s.trim().is_empty() {
                stderr_s.trim().to_string()
            } else {
                format!("__mnt-setup exited with {status}")
            };
            return Err(detail);
        }
        if !status.success() {
            return Err(format!("__mnt-setup failed ({status}): {}", stderr_s.trim()));
        }
        if fds.len() != 1 + mounts.len() {
            return Err(format!(
                "__mnt-setup returned {} fds, expected {}",
                fds.len(),
                1 + mounts.len()
            ));
        }
        let mut it = fds.into_iter();
        let mnt_ns = File::from(it.next().unwrap());
        let fuse_fds: Vec<OwnedFd> = it.collect();
        Ok(MountedMachineResult { mnt_ns, fuse_fds })
    }

    pub fn mnt_setup_helper(sock_fd: i32) -> Res<()> {
        let sock = unsafe { OwnedFd::from_raw_fd(sock_fd) };
        let (payload, _fds) = recv_msg_with_fds(sock.as_raw_fd(), 4)?;
        let res = (|| -> Res<Vec<OwnedFd>> {
            let req: MntSetupMsg =
                serde_json::from_slice(&payload).map_err(|e| format!("parse mnt-setup: {e}"))?;
            enter_private_mounts_and_cwd(
                &req.hosts_path,
                &req.resolv_path,
                req.private_tmp_path.as_deref(),
                req.private_run_path.as_deref(),
                None,
                None,
                false,
            )?;

            // If any mount targets `/mnt/...`, overlay `/mnt` once with an isolated tmpfs so
            // unprivileged users can create `/mnt/<anything>` without touching host `/mnt`.
            let needs_mnt_tmpfs = req.mounts.iter().any(|m| m.path.starts_with("/mnt/"));
            if needs_mnt_tmpfs {
                if !Path::new("/mnt").is_dir() {
                    return Err("host has no /mnt directory for /mnt/... mount target".into());
                }
                let src = CString::new("tmpfs").unwrap();
                let dst = CString::new("/mnt").unwrap();
                let fstype = CString::new("tmpfs").unwrap();
                let opts = CString::new("size=4M,mode=0755").unwrap();
                let flags = libc::MS_NOSUID | libc::MS_NODEV;
                if unsafe {
                    libc::mount(
                        src.as_ptr(),
                        dst.as_ptr(),
                        fstype.as_ptr(),
                        flags,
                        opts.as_ptr() as *const libc::c_void,
                    )
                } != 0
                {
                    return Err(format!(
                        "mount tmpfs on /mnt: {}",
                        io_err(&io::Error::last_os_error())
                    ));
                }
            }

            let mut fuse_fds: Vec<OwnedFd> = Vec::with_capacity(req.mounts.len());
            for entry in &req.mounts {
                let p = Path::new(&entry.path);
                if !p.is_dir() {
                    std::fs::create_dir_all(p).map_err(|e| {
                        format!(
                            "mount target '{}' cannot be created rootlessly ({e}); use /mnt/..., /tmp/..., or an existing writable directory",
                            entry.path
                        )
                    })?;
                }
                let dev_fuse = CString::new("/dev/fuse").unwrap();
                let ffd = unsafe { libc::open(dev_fuse.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
                if ffd < 0 {
                    return Err(format!(
                        "open /dev/fuse for '{}': {} (check /dev/fuse permissions)",
                        entry.path,
                        io_err(&io::Error::last_os_error())
                    ));
                }
                let fuse_owned = unsafe { OwnedFd::from_raw_fd(ffd) };
                let src = CString::new("netsim-fs").unwrap();
                let dst = CString::new(entry.path.as_str())
                    .map_err(|_| format!("invalid mount path '{}'", entry.path))?;
                let fstype = CString::new("fuse").unwrap();
                let opts = CString::new(format!(
                    "fd={},rootmode=40000,user_id=0,group_id=0,allow_other",
                    fuse_owned.as_raw_fd()
                ))
                .unwrap();
                let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
                if entry.read_only {
                    flags |= libc::MS_RDONLY;
                }
                if unsafe {
                    libc::mount(
                        src.as_ptr(),
                        dst.as_ptr(),
                        fstype.as_ptr(),
                        flags,
                        opts.as_ptr() as *const libc::c_void,
                    )
                } != 0
                {
                    return Err(format!(
                        "mount fuse on '{}': {}",
                        entry.path,
                        io_err(&io::Error::last_os_error())
                    ));
                }
                fuse_fds.push(fuse_owned);
            }

            let mnt_path = CString::new("/proc/self/ns/mnt").unwrap();
            let mfd = unsafe { libc::open(mnt_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if mfd < 0 {
                return Err(format!(
                    "open /proc/self/ns/mnt: {}",
                    io_err(&io::Error::last_os_error())
                ));
            }
            let mut out = Vec::with_capacity(1 + fuse_fds.len());
            out.push(unsafe { OwnedFd::from_raw_fd(mfd) });
            out.extend(fuse_fds);
            Ok(out)
        })();

        match res {
            Ok(fds) => {
                let raw: Vec<RawFd> = fds.iter().map(|f| f.as_raw_fd()).collect();
                send_msg_with_fds(sock.as_raw_fd(), b"OK", &raw)?;
                Ok(())
            }
            Err(e) => {
                let _ = send_msg_with_fds(sock.as_raw_fd(), format!("ERR:{e}").as_bytes(), &[]);
                Err(e)
            }
        }
    }

    // -------------------------------- Client FUSE-over-TCP Worker (`MountClientManager`)

    static NEXT_MOUNT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

    struct MountClientConfig {
        client_id: u64,
        server_addr: SocketAddrV4,
        mode: MountMode,
        timeout: Duration,
        cache: MountCache,
        read_only: bool,
    }

    struct OpenHandle {
        path: String,
        srv_fh: u64,
        open_flags: u32,
    }

    struct ClientMountState {
        inodes: InodeTable,
        next_fh: u64,
        files: HashMap<u64, OpenHandle>,
        dirs: HashMap<u64, (String, Vec<WireDirent>)>,
        interrupted: HashSet<u64>,
    }

    impl ClientMountState {
        fn new() -> Self {
            Self {
                inodes: InodeTable::new(),
                next_fh: 1,
                files: HashMap::new(),
                dirs: HashMap::new(),
                interrupted: HashSet::new(),
            }
        }

        fn alloc_fh(&mut self) -> u64 {
            let id = self.next_fh;
            self.next_fh += 1;
            id
        }
    }

    struct MountWorker {
        shutdown: Arc<AtomicBool>,
        wake_efd: OwnedFd,
        fuse_slot: Arc<Mutex<Option<OwnedFd>>>,
        reader_jh: Option<JoinHandle<()>>,
        worker_jhs: Vec<JoinHandle<()>>,
    }

    impl MountWorker {
        fn spawn(
            client_net_fd: OwnedFd,
            fuse_fd: OwnedFd,
            cfg: MountClientConfig,
            counters: Arc<MountCounters>,
        ) -> Res<Self> {
            let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if wake_fd < 0 {
                return Err(format!("eventfd(netfs): {}", io_err(&io::Error::last_os_error())));
            }
            let wake_efd = unsafe { OwnedFd::from_raw_fd(wake_fd) };
            let wake_raw = wake_efd.as_raw_fd();

            let shutdown = Arc::new(AtomicBool::new(false));
            let fuse_slot = Arc::new(Mutex::new(Some(fuse_fd)));
            let state = Arc::new(Mutex::new(ClientMountState::new()));
            let cfg = Arc::new(cfg);

            let num_workers = 4usize;
            let (work_tx, work_rx) = sync_channel::<Vec<u8>>(64);
            let work_rx = Arc::new(Mutex::new(work_rx));

            let mut worker_jhs = Vec::with_capacity(num_workers);
            for wi in 0..num_workers {
                let net_dup = dup_cloexec(client_net_fd.as_raw_fd())?;
                let rx = Arc::clone(&work_rx);
                let fuse_slot_w = Arc::clone(&fuse_slot);
                let state_w = Arc::clone(&state);
                let cfg_w = Arc::clone(&cfg);
                let shutdown_w = Arc::clone(&shutdown);
                let counters_w = Arc::clone(&counters);
                let jh = std::thread::Builder::new()
                    .name(format!("netfs-w{wi}"))
                    .spawn(move || {
                        if setns_or_err(net_dup.as_raw_fd(), libc::CLONE_NEWNET, "netfs-client").is_err() {
                            return;
                        }
                        drop(net_dup);
                        let mut conn: Option<TcpStream> = None;
                        loop {
                            let req_buf = {
                                let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                                match guard.recv() {
                                    Ok(b) => b,
                                    Err(_) => break,
                                }
                            };
                            if shutdown_w.load(Ordering::Acquire) {
                                break;
                            }
                            handle_fuse_request(
                                &req_buf,
                                &mut conn,
                                &fuse_slot_w,
                                &state_w,
                                &cfg_w,
                                &shutdown_w,
                                &counters_w,
                            );
                        }
                    })
                    .map_err(|e| format!("spawn netfs worker: {e}"))?;
                worker_jhs.push(jh);
            }
            drop(client_net_fd);

            let fuse_slot_r = Arc::clone(&fuse_slot);
            let state_r = Arc::clone(&state);
            let cfg_r = Arc::clone(&cfg);
            let shutdown_r = Arc::clone(&shutdown);
            let reader_jh = std::thread::Builder::new()
                .name("netfs-fuse".into())
                .spawn(move || {
                    fuse_reader_loop(wake_raw, fuse_slot_r, state_r, cfg_r, shutdown_r, work_tx);
                })
                .map_err(|e| format!("spawn netfs reader: {e}"))?;

            Ok(Self {
                shutdown,
                wake_efd,
                fuse_slot,
                reader_jh: Some(reader_jh),
                worker_jhs,
            })
        }

        /// Close `/dev/fuse` immediately (waking any blocked VFS callers with ENOTCONN) and join all threads.
        fn abort_and_join(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            let one: u64 = 1;
            let _ = unsafe {
                libc::write(
                    self.wake_efd.as_raw_fd(),
                    (&one as *const u64) as *const libc::c_void,
                    8,
                )
            };
            // Reader exits poll loop immediately, closes `fuse_slot` (dropping /dev/fuse), and drops `work_tx`.
            if let Some(jh) = self.reader_jh.take() {
                let _ = jh.join();
            }
            // Defensive close in case reader exited early.
            let _ = self.fuse_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            for jh in self.worker_jhs.drain(..) {
                let _ = jh.join();
            }
        }
    }

    impl Drop for MountWorker {
        fn drop(&mut self) {
            self.abort_and_join();
        }
    }

    fn fuse_reader_loop(
        wake_raw: RawFd,
        fuse_slot: Arc<Mutex<Option<OwnedFd>>>,
        state: Arc<Mutex<ClientMountState>>,
        cfg: Arc<MountClientConfig>,
        shutdown: Arc<AtomicBool>,
        work_tx: SyncSender<Vec<u8>>,
    ) {
        let fuse_raw = match fuse_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(f) => f.as_raw_fd(),
            None => return,
        };
        let mut buf = vec![0u8; FUSE_READ_BUF_SIZE];
        loop {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let mut pfds = [
                libc::pollfd {
                    fd: fuse_raw,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_raw,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if shutdown.load(Ordering::Acquire) || (pfds[1].revents & libc::POLLIN) != 0 {
                break;
            }
            if rc == 0 || (pfds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) == 0 {
                continue;
            }
            let n = unsafe {
                libc::read(fuse_raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
            };
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EINTR || err == libc::EAGAIN || err == libc::ENOENT {
                    continue;
                }
                break;
            }
            let n = n as usize;
            let Some((hdr, body)) = read_struct::<FuseInHeader>(&buf[..n]) else {
                continue;
            };

            // Fast inline handling for lifecycle / non-blocking kernel opcodes.
            match hdr.opcode {
                FUSE_INIT => {
                    if let Some((init_in, _)) = read_struct::<FuseInitInPrefix>(body) {
                        let minor = init_in.minor.min(FUSE_KERNEL_MINOR_VERSION);
                        let want_flags = FUSE_ASYNC_READ
                            | FUSE_POSIX_LOCKS
                            | FUSE_ATOMIC_O_TRUNC
                            | FUSE_BIG_WRITES
                            | FUSE_FLOCK_LOCKS
                            | FUSE_AUTO_INVAL_DATA;
                        let out = FuseInitOut {
                            major: FUSE_KERNEL_VERSION,
                            minor,
                            max_readahead: if cfg.cache == MountCache::None { 0 } else { init_in.max_readahead.min(131_072) },
                            flags: init_in.flags & want_flags,
                            max_background: 32,
                            congestion_threshold: 24,
                            max_write: FUSE_MAX_WRITE,
                            time_gran: 1,
                            max_pages: 32,
                            ..Default::default()
                        };
                        fuse_reply(&fuse_slot, hdr.unique, 0, as_bytes(&out));
                    } else {
                        fuse_reply(&fuse_slot, hdr.unique, -libc::EIO, &[]);
                    }
                    continue;
                }
                FUSE_DESTROY => {
                    fuse_reply(&fuse_slot, hdr.unique, 0, &[]);
                    break;
                }
                FUSE_FORGET => {
                    if let Some((f, _)) = read_struct::<FuseForgetIn>(body) {
                        state.lock().unwrap_or_else(|e| e.into_inner()).inodes.forget(hdr.nodeid, f.nlookup);
                    }
                    continue;
                }
                FUSE_BATCH_FORGET => {
                    if let Some((bf, mut rest)) = read_struct::<FuseBatchForgetIn>(body) {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        for _ in 0..bf.count {
                            let Some((one, tail)) = read_struct::<FuseForgetOne>(rest) else {
                                break;
                            };
                            st.inodes.forget(one.nodeid, one.nlookup);
                            rest = tail;
                        }
                    }
                    continue;
                }
                FUSE_INTERRUPT => {
                    if let Some((intr, _)) = read_struct::<FuseInterruptIn>(body) {
                        state.lock().unwrap_or_else(|e| e.into_inner()).interrupted.insert(intr.unique);
                    }
                    continue;
                }
                _ => {}
            }

            if work_tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
        // Close /dev/fuse immediately while no reader is active -> kernel aborts blocked callers with ENOTCONN!
        let _ = fuse_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    fn fuse_reply(fuse_slot: &Arc<Mutex<Option<OwnedFd>>>, unique: u64, error: i32, payload: &[u8]) {
        let guard = fuse_slot.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref f) = *guard else {
            return;
        };
        let hdr = FuseOutHeader {
            len: (std::mem::size_of::<FuseOutHeader>() + payload.len()) as u32,
            error,
            unique,
        };
        let iov = [
            libc::iovec {
                iov_base: (&hdr as *const FuseOutHeader) as *mut libc::c_void,
                iov_len: std::mem::size_of::<FuseOutHeader>(),
            },
            libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            },
        ];
        let count = if payload.is_empty() { 1 } else { 2 };
        let _ = unsafe { libc::writev(f.as_raw_fd(), iov.as_ptr(), count) };
    }

    fn rpc_call(
        conn: &mut Option<TcpStream>,
        req: &NetFsReq,
        unique: u64,
        state: &Arc<Mutex<ClientMountState>>,
        cfg: &MountClientConfig,
        shutdown: &AtomicBool,
        counters: &MountCounters,
    ) -> Result<NetFsResp, i32> {
        let payload = encode_req(req);
        let start = Instant::now();
        let mut backoff_ms = 50u64;

        loop {
            if shutdown.load(Ordering::Acquire) {
                return Err(libc::ENOTCONN);
            }
            if state.lock().unwrap_or_else(|e| e.into_inner()).interrupted.remove(&unique) {
                return Err(libc::EINTR);
            }
            if cfg.mode == MountMode::Soft && start.elapsed() >= cfg.timeout {
                counters.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err(libc::ETIMEDOUT);
            }

            if conn.is_none() {
                let slice = if cfg.mode == MountMode::Soft {
                    let rem = cfg.timeout.saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        counters.errors_total.fetch_add(1, Ordering::Relaxed);
                        return Err(libc::ETIMEDOUT);
                    }
                    rem.min(Duration::from_millis(200))
                } else {
                    Duration::from_millis(200)
                };
                match TcpStream::connect_timeout(&std::net::SocketAddr::V4(cfg.server_addr), slice) {
                    Ok(mut s) => {
                        let _ = s.set_nodelay(true);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                        let hello = encode_req(&NetFsReq::Hello { client_id: cfg.client_id });
                        let h_start = Instant::now();
                        let h_res = write_frame_interruptible(
                            &mut s,
                            &hello,
                            unique,
                            state,
                            cfg,
                            start,
                            h_start,
                            shutdown,
                        )
                        .and_then(|()| {
                            read_frame_interruptible(&mut s, unique, state, cfg, start, h_start, shutdown)
                        });
                        match h_res {
                            Ok(_) => *conn = Some(s),
                            Err(RpcIoErr::Interrupted) => return Err(libc::EINTR),
                            Err(RpcIoErr::Shutdown) => return Err(libc::ENOTCONN),
                            Err(RpcIoErr::SoftTimeout) => {
                                counters.errors_total.fetch_add(1, Ordering::Relaxed);
                                return Err(libc::ETIMEDOUT);
                            }
                            Err(RpcIoErr::Retry) => {
                                counters.reconnects_total.fetch_add(1, Ordering::Relaxed);
                                if cfg.mode == MountMode::Soft && start.elapsed() >= cfg.timeout {
                                    counters.errors_total.fetch_add(1, Ordering::Relaxed);
                                    return Err(libc::ETIMEDOUT);
                                }
                                sleep_interruptible(backoff_ms, unique, state, shutdown);
                                backoff_ms = (backoff_ms * 2).min(400);
                                continue;
                            }
                        }
                    }
                    Err(_) => {
                        counters.reconnects_total.fetch_add(1, Ordering::Relaxed);
                        if cfg.mode == MountMode::Soft && start.elapsed() >= cfg.timeout {
                            counters.errors_total.fetch_add(1, Ordering::Relaxed);
                            return Err(libc::ETIMEDOUT);
                        }
                        sleep_interruptible(backoff_ms, unique, state, shutdown);
                        backoff_ms = (backoff_ms * 2).min(400);
                        continue;
                    }
                }
            }

            let attempt_start = Instant::now();
            let res = {
                let s = conn.as_mut().unwrap();
                write_frame_interruptible(s, &payload, unique, state, cfg, start, attempt_start, shutdown)
                    .and_then(|()| {
                        read_frame_interruptible(s, unique, state, cfg, start, attempt_start, shutdown)
                    })
            };

            match res {
                Ok(raw) => match decode_resp(&raw) {
                    Ok(resp) => return Ok(resp),
                    Err(_) => {
                        *conn = None;
                        counters.reconnects_total.fetch_add(1, Ordering::Relaxed);
                    }
                },
                Err(RpcIoErr::Interrupted) => {
                    *conn = None;
                    return Err(libc::EINTR);
                }
                Err(RpcIoErr::Shutdown) => {
                    *conn = None;
                    return Err(libc::ENOTCONN);
                }
                Err(RpcIoErr::SoftTimeout) => {
                    *conn = None;
                    counters.errors_total.fetch_add(1, Ordering::Relaxed);
                    return Err(libc::ETIMEDOUT);
                }
                Err(RpcIoErr::Retry) => {
                    *conn = None;
                    counters.reconnects_total.fetch_add(1, Ordering::Relaxed);
                    if cfg.mode == MountMode::Soft && start.elapsed() >= cfg.timeout {
                        counters.errors_total.fetch_add(1, Ordering::Relaxed);
                        return Err(libc::ETIMEDOUT);
                    }
                    sleep_interruptible(backoff_ms, unique, state, shutdown);
                    backoff_ms = (backoff_ms * 2).min(400);
                }
            }
        }
    }

    enum RpcIoErr {
        Interrupted,
        Shutdown,
        SoftTimeout,
        Retry,
    }

    fn sleep_interruptible(
        total_ms: u64,
        unique: u64,
        state: &Arc<Mutex<ClientMountState>>,
        shutdown: &AtomicBool,
    ) {
        let mut left = total_ms;
        while left > 0 {
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            if state.lock().unwrap_or_else(|e| e.into_inner()).interrupted.contains(&unique) {
                return;
            }
            let step = left.min(25);
            std::thread::sleep(Duration::from_millis(step));
            left -= step;
        }
    }

    fn write_frame_interruptible(
        s: &mut TcpStream,
        payload: &[u8],
        unique: u64,
        state: &Arc<Mutex<ClientMountState>>,
        cfg: &MountClientConfig,
        overall_start: Instant,
        attempt_start: Instant,
        shutdown: &AtomicBool,
    ) -> Result<(), RpcIoErr> {
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        let mut off = 0usize;
        while off < frame.len() {
            if shutdown.load(Ordering::Acquire) {
                return Err(RpcIoErr::Shutdown);
            }
            if state.lock().unwrap_or_else(|e| e.into_inner()).interrupted.remove(&unique) {
                return Err(RpcIoErr::Interrupted);
            }
            match s.write(&frame[off..]) {
                Ok(0) => return Err(RpcIoErr::Retry),
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => {
                    if cfg.mode == MountMode::Soft && overall_start.elapsed() >= cfg.timeout {
                        return Err(RpcIoErr::SoftTimeout);
                    }
                    if attempt_start.elapsed() >= cfg.timeout {
                        return Err(RpcIoErr::Retry);
                    }
                }
                Err(_) => return Err(RpcIoErr::Retry),
            }
        }
        Ok(())
    }

    fn read_exact_interruptible(
        s: &mut TcpStream,
        buf: &mut [u8],
        unique: u64,
        state: &Arc<Mutex<ClientMountState>>,
        cfg: &MountClientConfig,
        overall_start: Instant,
        attempt_start: Instant,
        shutdown: &AtomicBool,
    ) -> Result<(), RpcIoErr> {
        let mut off = 0usize;
        while off < buf.len() {
            if shutdown.load(Ordering::Acquire) {
                return Err(RpcIoErr::Shutdown);
            }
            if state.lock().unwrap_or_else(|e| e.into_inner()).interrupted.remove(&unique) {
                return Err(RpcIoErr::Interrupted);
            }
            match s.read(&mut buf[off..]) {
                Ok(0) => return Err(RpcIoErr::Retry),
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => {
                    if cfg.mode == MountMode::Soft && overall_start.elapsed() >= cfg.timeout {
                        return Err(RpcIoErr::SoftTimeout);
                    }
                    if attempt_start.elapsed() >= cfg.timeout {
                        return Err(RpcIoErr::Retry);
                    }
                }
                Err(_) => return Err(RpcIoErr::Retry),
            }
        }
        Ok(())
    }

    fn read_frame_interruptible(
        s: &mut TcpStream,
        unique: u64,
        state: &Arc<Mutex<ClientMountState>>,
        cfg: &MountClientConfig,
        overall_start: Instant,
        attempt_start: Instant,
        shutdown: &AtomicBool,
    ) -> Result<Vec<u8>, RpcIoErr> {
        let mut hdr = [0u8; 4];
        read_exact_interruptible(s, &mut hdr, unique, state, cfg, overall_start, attempt_start, shutdown)?;
        let len = u32::from_le_bytes(hdr) as usize;
        if len == 0 || len > MAX_RPC_FRAME_BYTES {
            return Err(RpcIoErr::Retry);
        }
        let mut buf = vec![0u8; len];
        read_exact_interruptible(s, &mut buf, unique, state, cfg, overall_start, attempt_start, shutdown)?;
        Ok(buf)
    }

    fn cache_ttl(cache: MountCache) -> u64 {
        match cache {
            MountCache::None => 0,
            MountCache::Metadata => 1,
        }
    }

    fn handle_fuse_request(
        raw: &[u8],
        conn: &mut Option<TcpStream>,
        fuse_slot: &Arc<Mutex<Option<OwnedFd>>>,
        state: &Arc<Mutex<ClientMountState>>,
        cfg: &MountClientConfig,
        shutdown: &AtomicBool,
        counters: &MountCounters,
    ) {
        let Some((hdr, body)) = read_struct::<FuseInHeader>(raw) else {
            return;
        };
        counters.ops_total.fetch_add(1, Ordering::Relaxed);
        let ttl = cache_ttl(cfg.cache);

        let reply_err = |errno: i32| {
            fuse_reply(fuse_slot, hdr.unique, -errno.abs(), &[]);
        };

        let path_of = |nid: u64| -> Result<String, i32> {
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .inodes
                .path_of(nid)
                .ok_or(libc::ESTALE)
        };

        match hdr.opcode {
            FUSE_GETATTR => {
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(conn, &NetFsReq::Getattr { path }, hdr.unique, state, cfg, shutdown, counters) {
                    Ok(NetFsResp::Attr(a)) => {
                        let out = FuseAttrOut {
                            attr_valid: ttl,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: a.to_fuse(hdr.nodeid),
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_LOOKUP => {
                let Some((name, _)) = cstr_from_slice(body) else {
                    return reply_err(libc::EINVAL);
                };
                let parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let child_path = match join_rel_path(&parent, name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Lookup { parent, name: name.to_string() },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Attr(a)) => {
                        let nid = state.lock().unwrap_or_else(|e| e.into_inner()).inodes.lookup_or_insert(child_path);
                        let out = FuseEntryOut {
                            nodeid: nid,
                            generation: 1,
                            entry_valid: ttl,
                            attr_valid: ttl,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: a.to_fuse(nid),
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_SETATTR => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((sa, _)) = read_struct::<FuseSetattrIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let srv_fh = if (sa.valid & FATTR_FH) != 0 {
                    state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .files
                        .get(&sa.fh)
                        .map(|h| h.srv_fh)
                        .unwrap_or(0)
                } else {
                    0
                };
                let req = NetFsReq::Setattr {
                    path,
                    fh: srv_fh,
                    valid: sa.valid,
                    size: sa.size,
                    mode: sa.mode,
                    uid: sa.uid,
                    gid: sa.gid,
                    atime: sa.atime as i64,
                    atime_nsec: sa.atimensec,
                    mtime: sa.mtime as i64,
                    mtime_nsec: sa.mtimensec,
                };
                match rpc_call(conn, &req, hdr.unique, state, cfg, shutdown, counters) {
                    Ok(NetFsResp::Attr(a)) => {
                        let out = FuseAttrOut {
                            attr_valid: ttl,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: a.to_fuse(hdr.nodeid),
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_OPENDIR => {
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(conn, &NetFsReq::Readdir { path: path.clone() }, hdr.unique, state, cfg, shutdown, counters) {
                    Ok(NetFsResp::Dirents(list)) => {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        let fh = st.alloc_fh();
                        st.dirs.insert(fh, (path, list));
                        let out = FuseOpenOut { fh, open_flags: 0, backing_id: 0 };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_READDIR => {
                let Some((ri, _)) = read_struct::<FuseReadIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let entries = if ri.offset == 0 {
                    let path = {
                        let st = state.lock().unwrap_or_else(|e| e.into_inner());
                        st.dirs
                            .get(&ri.fh)
                            .map(|(p, _)| p.clone())
                            .or_else(|| st.inodes.path_of(hdr.nodeid))
                    };
                    let Some(path) = path else {
                        return reply_err(libc::ESTALE);
                    };
                    match rpc_call(conn, &NetFsReq::Readdir { path: path.clone() }, hdr.unique, state, cfg, shutdown, counters) {
                        Ok(NetFsResp::Dirents(list)) => {
                            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                            st.dirs.insert(ri.fh, (path, list.clone()));
                            list
                        }
                        Ok(NetFsResp::Err(e)) => return reply_err(e),
                        Err(e) => return reply_err(e),
                        _ => return reply_err(libc::EIO),
                    }
                } else {
                    state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .dirs
                        .get(&ri.fh)
                        .map(|(_, l)| l.clone())
                        .unwrap_or_default()
                };
                let packed = pack_dirents(&entries, ri.offset, ri.size as usize);
                fuse_reply(fuse_slot, hdr.unique, 0, &packed);
            }
            FUSE_RELEASEDIR => {
                if let Some((rel, _)) = read_struct::<FuseReleaseIn>(body) {
                    state.lock().unwrap_or_else(|e| e.into_inner()).dirs.remove(&rel.fh);
                }
                fuse_reply(fuse_slot, hdr.unique, 0, &[]);
            }
            FUSE_OPEN => {
                let Some((oi, _)) = read_struct::<FuseOpenIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let acc = (oi.flags as i32) & libc::O_ACCMODE;
                if cfg.read_only && (acc != libc::O_RDONLY || (oi.flags as i32 & libc::O_TRUNC) != 0) {
                    return reply_err(libc::EROFS);
                }
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Open { path: path.clone(), flags: oi.flags },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Opened { fh: srv_fh, .. }) => {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        let fh = st.alloc_fh();
                        st.files.insert(fh, OpenHandle { path, srv_fh, open_flags: oi.flags });
                        let open_flags = if cfg.cache == MountCache::None { FOPEN_DIRECT_IO } else { 0 };
                        let out = FuseOpenOut { fh, open_flags, backing_id: 0 };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_CREATE => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((ci, rest)) = read_struct::<FuseCreateIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let Some((name, _)) = cstr_from_slice(rest) else {
                    return reply_err(libc::EINVAL);
                };
                let parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let child_path = match join_rel_path(&parent, name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let mode = ci.mode & !ci.umask;
                match rpc_call(
                    conn,
                    &NetFsReq::Create {
                        parent,
                        name: name.to_string(),
                        mode,
                        flags: ci.flags,
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Opened { fh: srv_fh, attr }) => {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        let nid = st.inodes.lookup_or_insert(child_path.clone());
                        let fh = st.alloc_fh();
                        st.files.insert(fh, OpenHandle { path: child_path, srv_fh, open_flags: ci.flags });
                        let entry = FuseEntryOut {
                            nodeid: nid,
                            generation: 1,
                            entry_valid: ttl,
                            attr_valid: ttl,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: attr.to_fuse(nid),
                        };
                        let open_flags = if cfg.cache == MountCache::None { FOPEN_DIRECT_IO } else { 0 };
                        let open_out = FuseOpenOut { fh, open_flags, backing_id: 0 };
                        let mut combined = Vec::with_capacity(
                            std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseOpenOut>(),
                        );
                        combined.extend_from_slice(as_bytes(&entry));
                        combined.extend_from_slice(as_bytes(&open_out));
                        fuse_reply(fuse_slot, hdr.unique, 0, &combined);
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_READ => {
                let Some((ri, _)) = read_struct::<FuseReadIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let (path, srv_fh) = {
                    let st = state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(h) = st.files.get(&ri.fh) {
                        (h.path.clone(), h.srv_fh)
                    } else if let Some(p) = st.inodes.path_of(hdr.nodeid) {
                        (p, 0)
                    } else {
                        return reply_err(libc::ESTALE);
                    }
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Read { path, fh: srv_fh, offset: ri.offset, size: ri.size },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Bytes(b)) => {
                        counters.bytes_read.fetch_add(b.len() as u64, Ordering::Relaxed);
                        fuse_reply(fuse_slot, hdr.unique, 0, &b);
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_WRITE => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((wi, data)) = read_struct::<FuseWriteIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let sz = (wi.size as usize).min(data.len());
                let (path, srv_fh, open_flags) = {
                    let st = state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(h) = st.files.get(&wi.fh) {
                        (h.path.clone(), h.srv_fh, h.open_flags)
                    } else if let Some(p) = st.inodes.path_of(hdr.nodeid) {
                        (p, 0, wi.flags)
                    } else {
                        return reply_err(libc::ESTALE);
                    }
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Write {
                        path,
                        fh: srv_fh,
                        offset: wi.offset,
                        open_flags,
                        data: data[..sz].to_vec(),
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Written(n)) => {
                        counters.bytes_written.fetch_add(n as u64, Ordering::Relaxed);
                        let out = FuseWriteOut { size: n, padding: 0 };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_RELEASE => {
                let Some((rel, _)) = read_struct::<FuseReleaseIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let srv_fh = state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .files
                    .remove(&rel.fh)
                    .map(|h| h.srv_fh)
                    .unwrap_or(0);
                // Best-effort server release (never stall close indefinitely in soft mode).
                let _ = rpc_call(
                    conn,
                    &NetFsReq::Release { fh: srv_fh, owner: rel.lock_owner },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                );
                fuse_reply(fuse_slot, hdr.unique, 0, &[]);
            }
            FUSE_FLUSH => {
                let Some((fl, _)) = read_struct::<FuseFlushIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let (path, srv_fh) = {
                    let st = state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(h) = st.files.get(&fl.fh) {
                        (h.path.clone(), h.srv_fh)
                    } else {
                        (st.inodes.path_of(hdr.nodeid).unwrap_or_default(), 0)
                    }
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Flush { path, fh: srv_fh, owner: fl.lock_owner },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Ok) => fuse_reply(fuse_slot, hdr.unique, 0, &[]),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_FSYNC | FUSE_FSYNCDIR => {
                let Some((fs, _)) = read_struct::<FuseFsyncIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let (path, srv_fh) = {
                    let st = state.lock().unwrap_or_else(|e| e.into_inner());
                    if hdr.opcode == FUSE_FSYNC {
                        if let Some(h) = st.files.get(&fs.fh) {
                            (h.path.clone(), h.srv_fh)
                        } else {
                            (st.inodes.path_of(hdr.nodeid).unwrap_or_default(), 0)
                        }
                    } else {
                        (st.inodes.path_of(hdr.nodeid).unwrap_or_default(), 0)
                    }
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Fsync { path, fh: srv_fh, datasync: (fs.fsync_flags & 1) != 0 },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Ok) => fuse_reply(fuse_slot, hdr.unique, 0, &[]),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_MKDIR => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((mi, rest)) = read_struct::<FuseMkdirIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let Some((name, _)) = cstr_from_slice(rest) else {
                    return reply_err(libc::EINVAL);
                };
                let parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let child_path = match join_rel_path(&parent, name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Mkdir { parent, name: name.to_string(), mode: mi.mode & !mi.umask },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Attr(a)) => {
                        let nid = state.lock().unwrap_or_else(|e| e.into_inner()).inodes.lookup_or_insert(child_path);
                        let out = FuseEntryOut {
                            nodeid: nid,
                            generation: 1,
                            entry_valid: ttl,
                            attr_valid: ttl,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: a.to_fuse(nid),
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_UNLINK => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((name, _)) = cstr_from_slice(body) else {
                    return reply_err(libc::EINVAL);
                };
                let parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Unlink { parent, name: name.to_string() },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Ok) => fuse_reply(fuse_slot, hdr.unique, 0, &[]),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_RMDIR => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((name, _)) = cstr_from_slice(body) else {
                    return reply_err(libc::EINVAL);
                };
                let parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Rmdir { parent, name: name.to_string() },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Ok) => fuse_reply(fuse_slot, hdr.unique, 0, &[]),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_RENAME | FUSE_RENAME2 => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let (newdir, flags, rest) = if hdr.opcode == FUSE_RENAME {
                    let Some((ri, r)) = read_struct::<FuseRenameIn>(body) else {
                        return reply_err(libc::EINVAL);
                    };
                    (ri.newdir, 0u32, r)
                } else {
                    let Some((ri, r)) = read_struct::<FuseRename2In>(body) else {
                        return reply_err(libc::EINVAL);
                    };
                    (ri.newdir, ri.flags, r)
                };
                let Some((old_name, rest2)) = cstr_from_slice(rest) else {
                    return reply_err(libc::EINVAL);
                };
                let Some((new_name, _)) = cstr_from_slice(rest2) else {
                    return reply_err(libc::EINVAL);
                };
                let old_parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let new_parent = match path_of(newdir) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let old_full = match join_rel_path(&old_parent, old_name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let new_full = match join_rel_path(&new_parent, new_name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Rename {
                        old_parent,
                        old_name: old_name.to_string(),
                        new_parent,
                        new_name: new_name.to_string(),
                        flags,
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Ok) => {
                        state.lock().unwrap_or_else(|e| e.into_inner()).inodes.rename_path(&old_full, &new_full);
                        fuse_reply(fuse_slot, hdr.unique, 0, &[]);
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_SYMLINK => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((name, rest)) = cstr_from_slice(body) else {
                    return reply_err(libc::EINVAL);
                };
                let Some((target, _)) = cstr_from_slice(rest) else {
                    return reply_err(libc::EINVAL);
                };
                let parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let child_path = match join_rel_path(&parent, name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Symlink {
                        parent,
                        name: name.to_string(),
                        target: target.to_string(),
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Attr(a)) => {
                        let nid = state.lock().unwrap_or_else(|e| e.into_inner()).inodes.lookup_or_insert(child_path);
                        let out = FuseEntryOut {
                            nodeid: nid,
                            generation: 1,
                            entry_valid: ttl,
                            attr_valid: ttl,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: a.to_fuse(nid),
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_READLINK => {
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(conn, &NetFsReq::Readlink { path }, hdr.unique, state, cfg, shutdown, counters) {
                    Ok(NetFsResp::Text(t)) => fuse_reply(fuse_slot, hdr.unique, 0, t.as_bytes()),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_LINK => {
                if cfg.read_only {
                    return reply_err(libc::EROFS);
                }
                let Some((li, rest)) = read_struct::<FuseLinkIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let Some((new_name, _)) = cstr_from_slice(rest) else {
                    return reply_err(libc::EINVAL);
                };
                let old_path = match path_of(li.oldnodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let new_parent = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                let child_path = match join_rel_path(&new_parent, new_name) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Link {
                        old_path,
                        new_parent,
                        new_name: new_name.to_string(),
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Attr(a)) => {
                        let nid = state.lock().unwrap_or_else(|e| e.into_inner()).inodes.lookup_or_insert(child_path);
                        let out = FuseEntryOut {
                            nodeid: nid,
                            generation: 1,
                            entry_valid: ttl,
                            attr_valid: ttl,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: a.to_fuse(nid),
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_STATFS => match rpc_call(conn, &NetFsReq::Statfs, hdr.unique, state, cfg, shutdown, counters) {
                Ok(NetFsResp::Statfs(s)) => {
                    let out = FuseKstatfs {
                        blocks: s.blocks,
                        bfree: s.bfree,
                        bavail: s.bavail,
                        files: s.files,
                        ffree: s.ffree,
                        bsize: s.bsize,
                        namelen: s.namelen,
                        frsize: s.frsize,
                        padding: 0,
                        spare: [0; 6],
                    };
                    fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                }
                Ok(NetFsResp::Err(e)) => reply_err(e),
                Err(e) => reply_err(e),
                _ => reply_err(libc::EIO),
            },
            FUSE_ACCESS => {
                // Allow access when path exists (RO enforced on write ops / MS_RDONLY).
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(conn, &NetFsReq::Getattr { path }, hdr.unique, state, cfg, shutdown, counters) {
                    Ok(NetFsResp::Attr(_)) => fuse_reply(fuse_slot, hdr.unique, 0, &[]),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_GETLK => {
                let Some((lk, _)) = read_struct::<FuseLkIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Getlk {
                        path,
                        owner: lk.owner,
                        lock: WireLock {
                            start: lk.lk.start,
                            end: lk.lk.end,
                            typ: lk.lk.typ,
                            pid: lk.lk.pid,
                        },
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Lock(l)) => {
                        let out = FuseLkOut {
                            lk: FuseFileLock {
                                start: l.start,
                                end: l.end,
                                typ: l.typ,
                                pid: l.pid,
                            },
                        };
                        fuse_reply(fuse_slot, hdr.unique, 0, as_bytes(&out));
                    }
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            FUSE_SETLK | FUSE_SETLKW => {
                let Some((lk, _)) = read_struct::<FuseLkIn>(body) else {
                    return reply_err(libc::EINVAL);
                };
                let path = match path_of(hdr.nodeid) {
                    Ok(p) => p,
                    Err(e) => return reply_err(e),
                };
                match rpc_call(
                    conn,
                    &NetFsReq::Setlk {
                        path,
                        owner: lk.owner,
                        lock: WireLock {
                            start: lk.lk.start,
                            end: lk.lk.end,
                            typ: lk.lk.typ,
                            pid: lk.lk.pid,
                        },
                        sleep: hdr.opcode == FUSE_SETLKW,
                    },
                    hdr.unique,
                    state,
                    cfg,
                    shutdown,
                    counters,
                ) {
                    Ok(NetFsResp::Ok) => fuse_reply(fuse_slot, hdr.unique, 0, &[]),
                    Ok(NetFsResp::Err(e)) => reply_err(e),
                    Err(e) => reply_err(e),
                    _ => reply_err(libc::EIO),
                }
            }
            _ => reply_err(libc::ENOSYS),
        }
    }

    pub struct MountClientManager {
        shares: Vec<ShareSpec>,
        workers_by_machine: Vec<Vec<MountWorker>>,
        counters: Arc<Mutex<Vec<MountCounterEntry>>>,
    }

    impl MountClientManager {
        pub fn new(num_machines: usize, shares: Vec<ShareSpec>) -> Self {
            Self {
                shares,
                workers_by_machine: (0..num_machines).map(|_| Vec::new()).collect(),
                counters: Arc::new(Mutex::new(Vec::new())),
            }
        }

        pub fn counters_handle(&self) -> Arc<Mutex<Vec<MountCounterEntry>>> {
            Arc::clone(&self.counters)
        }

        pub fn start_machine_mounts(
            &mut self,
            mid: usize,
            machine_name: &str,
            machine: &Machine,
            mounts: &[MountSpec],
            fuse_fds: Vec<OwnedFd>,
        ) -> Res<()> {
            self.stop_machine_mounts(mid);
            let mut started = Vec::with_capacity(mounts.len());
            for (ms, fuse_fd) in mounts.iter().zip(fuse_fds.into_iter()) {
                let sh = &self.shares[ms.share_id];
                let server_addr = SocketAddrV4::new(Ipv4Addr::from(sh.server_ip), sh.port);
                let net_dup = dup_cloexec(machine.net.as_raw_fd())?;
                let ctrs = {
                    let mut list = self.counters.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(existing) = list
                        .iter()
                        .find(|e| e.machine == machine_name && e.path == ms.path)
                    {
                        Arc::clone(&existing.counters)
                    } else {
                        let c = Arc::new(MountCounters::default());
                        list.push(MountCounterEntry {
                            machine: machine_name.to_string(),
                            share: sh.name.clone(),
                            path: ms.path.clone(),
                            counters: Arc::clone(&c),
                        });
                        c
                    }
                };
                let cfg = MountClientConfig {
                    client_id: NEXT_MOUNT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
                    server_addr,
                    mode: ms.mode,
                    timeout: Duration::from_nanos(ms.timeout_ns),
                    cache: ms.cache,
                    read_only: ms.read_only,
                };
                match MountWorker::spawn(net_dup, fuse_fd, cfg, ctrs) {
                    Ok(w) => started.push(w),
                    Err(e) => {
                        for mut prev in started {
                            prev.abort_and_join();
                        }
                        return Err(e);
                    }
                }
            }
            self.workers_by_machine[mid] = started;
            Ok(())
        }

        pub fn stop_machine_mounts(&mut self, mid: usize) {
            if let Some(slot) = self.workers_by_machine.get_mut(mid) {
                for mut w in slot.drain(..) {
                    w.abort_and_join();
                }
            }
        }

        pub fn shutdown_all(&mut self) {
            for mid in 0..self.workers_by_machine.len() {
                self.stop_machine_mounts(mid);
            }
        }
    }

    impl Drop for MountClientManager {
        fn drop(&mut self) {
            self.shutdown_all();
        }
    }

    // -------------------------------- Storage Server (`__netfs-server` & Supervisor)

    #[derive(Debug, Serialize, Deserialize)]
    struct ServerLaunchMsg {
        port: u16,
        root_dir: String,
        read_only: bool,
        no_cgroup: bool,
    }

    struct ServerState {
        root_canon: PathBuf,
        read_only: bool,
        next_fh: AtomicU64,
        open_files: Mutex<HashMap<u64, Arc<File>>>,
        locks: LockTable,
        client_conns: Mutex<HashMap<u64, usize>>,
        shutdown: AtomicBool,
    }

    impl ServerState {
        fn new(root_canon: PathBuf, read_only: bool) -> Self {
            Self {
                root_canon,
                read_only,
                next_fh: AtomicU64::new(1),
                open_files: Mutex::new(HashMap::new()),
                locks: LockTable::new(),
                client_conns: Mutex::new(HashMap::new()),
                shutdown: AtomicBool::new(false),
            }
        }
    }

    fn meta_to_attr(m: &std::fs::Metadata) -> WireAttr {
        WireAttr {
            ino: m.ino(),
            size: m.size(),
            blocks: m.blocks(),
            atime: m.atime(),
            atime_nsec: m.atime_nsec() as u32,
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec() as u32,
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec() as u32,
            mode: m.mode(),
            nlink: m.nlink() as u32,
            uid: 0,
            gid: 0,
            rdev: m.rdev() as u32,
            blksize: m.blksize() as u32,
        }
    }

    fn mode_to_dt(mode: u32) -> u32 {
        match mode & libc::S_IFMT {
            libc::S_IFDIR => libc::DT_DIR as u32,
            libc::S_IFREG => libc::DT_REG as u32,
            libc::S_IFLNK => libc::DT_LNK as u32,
            libc::S_IFIFO => libc::DT_FIFO as u32,
            libc::S_IFSOCK => libc::DT_SOCK as u32,
            libc::S_IFCHR => libc::DT_CHR as u32,
            libc::S_IFBLK => libc::DT_BLK as u32,
            _ => libc::DT_UNKNOWN as u32,
        }
    }

    fn handle_server_req(st: &ServerState, conn_id: u64, conn_fhs: &mut Vec<u64>, req: NetFsReq) -> NetFsResp {
        let run = || -> Result<NetFsResp, i32> {
            match req {
                NetFsReq::Getattr { path } => {
                    let full = resolve_confined_path(&st.root_canon, &path)?;
                    let md = std::fs::symlink_metadata(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Attr(meta_to_attr(&md)))
                }
                NetFsReq::Lookup { parent, name } => {
                    let rel = join_rel_path(&parent, &name)?;
                    let full = resolve_confined_path(&st.root_canon, &rel)?;
                    let md = std::fs::symlink_metadata(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Attr(meta_to_attr(&md)))
                }
                NetFsReq::Setattr {
                    path,
                    fh,
                    valid,
                    size,
                    mode,
                    uid: _,
                    gid: _,
                    atime,
                    atime_nsec,
                    mtime,
                    mtime_nsec,
                } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let full = resolve_confined_path(&st.root_canon, &path)?;
                    if (valid & FATTR_SIZE) != 0 {
                        let f_opt = if fh != 0 {
                            st.open_files.lock().unwrap_or_else(|e| e.into_inner()).get(&fh).cloned()
                        } else {
                            None
                        };
                        if let Some(f) = f_opt {
                            f.set_len(size).map_err(io_errno)?;
                        } else {
                            let f = OpenOptions::new().write(true).open(&full).map_err(io_errno)?;
                            f.set_len(size).map_err(io_errno)?;
                        }
                    }
                    if (valid & FATTR_MODE) != 0 {
                        std::fs::set_permissions(&full, std::fs::Permissions::from_mode(mode & 0o7777))
                            .map_err(io_errno)?;
                    }
                    if (valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW)) != 0 {
                        let at = if (valid & FATTR_ATIME_NOW) != 0 {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW }
                        } else if (valid & FATTR_ATIME) != 0 {
                            libc::timespec { tv_sec: atime as libc::time_t, tv_nsec: atime_nsec as libc::c_long }
                        } else {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT }
                        };
                        let mt = if (valid & FATTR_MTIME_NOW) != 0 {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW }
                        } else if (valid & FATTR_MTIME) != 0 {
                            libc::timespec { tv_sec: mtime as libc::time_t, tv_nsec: mtime_nsec as libc::c_long }
                        } else {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT }
                        };
                        let times = [at, mt];
                        let c = CString::new(full.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
                        if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) }
                            != 0
                        {
                            return Err(io_errno(io::Error::last_os_error()));
                        }
                    }
                    let md = std::fs::symlink_metadata(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Attr(meta_to_attr(&md)))
                }
                NetFsReq::Readdir { path } => {
                    let full = resolve_confined_path(&st.root_canon, &path)?;
                    let md = std::fs::symlink_metadata(&full).map_err(io_errno)?;
                    let mut entries = vec![
                        WireDirent { ino: md.ino(), typ: libc::DT_DIR as u32, name: ".".into() },
                        WireDirent { ino: md.ino(), typ: libc::DT_DIR as u32, name: "..".into() },
                    ];
                    let rd = std::fs::read_dir(&full).map_err(io_errno)?;
                    for item in rd {
                        let ent = item.map_err(io_errno)?;
                        let name = ent.file_name().to_string_lossy().into_owned();
                        let emd = std::fs::symlink_metadata(ent.path()).map_err(io_errno)?;
                        entries.push(WireDirent {
                            ino: emd.ino(),
                            typ: mode_to_dt(emd.mode()),
                            name,
                        });
                    }
                    Ok(NetFsResp::Dirents(entries))
                }
                NetFsReq::Open { path, flags } => {
                    let acc = (flags as i32) & libc::O_ACCMODE;
                    let want_write = acc == libc::O_WRONLY || acc == libc::O_RDWR;
                    let want_trunc = (flags as i32 & libc::O_TRUNC) != 0;
                    if st.read_only && (want_write || want_trunc) {
                        return Err(libc::EROFS);
                    }
                    let full = resolve_confined_path(&st.root_canon, &path)?;
                    let mut opts = OpenOptions::new();
                    opts.read(acc == libc::O_RDONLY || acc == libc::O_RDWR)
                        .write(want_write)
                        .truncate(want_trunc)
                        .append((flags as i32 & libc::O_APPEND) != 0);
                    let f = opts.open(&full).map_err(io_errno)?;
                    let md = f.metadata().map_err(io_errno)?;
                    let fh = st.next_fh.fetch_add(1, Ordering::Relaxed);
                    st.open_files.lock().unwrap_or_else(|e| e.into_inner()).insert(fh, Arc::new(f));
                    conn_fhs.push(fh);
                    Ok(NetFsResp::Opened { fh, attr: meta_to_attr(&md) })
                }
                NetFsReq::Create { parent, name, mode, flags } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let rel = join_rel_path(&parent, &name)?;
                    let full = resolve_confined_path(&st.root_canon, &rel)?;
                    let acc = (flags as i32) & libc::O_ACCMODE;
                    let mut opts = OpenOptions::new();
                    opts.read(acc == libc::O_RDONLY || acc == libc::O_RDWR)
                        .write(acc == libc::O_WRONLY || acc == libc::O_RDWR || acc == libc::O_RDONLY)
                        .create(true)
                        .create_new((flags as i32 & libc::O_EXCL) != 0)
                        .truncate((flags as i32 & libc::O_TRUNC) != 0)
                        .append((flags as i32 & libc::O_APPEND) != 0)
                        .mode(mode & 0o777);
                    let f = opts.open(&full).map_err(io_errno)?;
                    let md = f.metadata().map_err(io_errno)?;
                    let fh = st.next_fh.fetch_add(1, Ordering::Relaxed);
                    st.open_files.lock().unwrap_or_else(|e| e.into_inner()).insert(fh, Arc::new(f));
                    conn_fhs.push(fh);
                    Ok(NetFsResp::Opened { fh, attr: meta_to_attr(&md) })
                }
                NetFsReq::Read { path, fh, offset, size } => {
                    let want = (size as usize).min(FUSE_MAX_WRITE as usize);
                    let f = {
                        let guard = st.open_files.lock().unwrap_or_else(|e| e.into_inner());
                        guard.get(&fh).cloned()
                    };
                    let file_arc = match f {
                        Some(f) => f,
                        None => {
                            // Transparent reconnect recovery after storage server restart.
                            let full = resolve_confined_path(&st.root_canon, &path)?;
                            Arc::new(File::open(&full).map_err(io_errno)?)
                        }
                    };
                    let mut buf = vec![0u8; want];
                    let n = file_arc.read_at(&mut buf, offset).map_err(io_errno)?;
                    buf.truncate(n);
                    Ok(NetFsResp::Bytes(buf))
                }
                NetFsReq::Write { path, fh, offset, open_flags, data } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let f = {
                        let guard = st.open_files.lock().unwrap_or_else(|e| e.into_inner());
                        guard.get(&fh).cloned()
                    };
                    let file_arc = match f {
                        Some(f) => f,
                        None => {
                            let full = resolve_confined_path(&st.root_canon, &path)?;
                            let mut opts = OpenOptions::new();
                            opts.write(true).append((open_flags as i32 & libc::O_APPEND) != 0);
                            Arc::new(opts.open(&full).map_err(io_errno)?)
                        }
                    };
                    let n = file_arc.write_at(&data, offset).map_err(io_errno)?;
                    Ok(NetFsResp::Written(n as u32))
                }
                NetFsReq::Release { fh, owner } => {
                    if fh != 0 {
                        st.open_files.lock().unwrap_or_else(|e| e.into_inner()).remove(&fh);
                        conn_fhs.retain(|&x| x != fh);
                    }
                    if owner != 0 {
                        st.locks.release_owner(conn_id, owner);
                    }
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Flush { path: _, fh: _, owner } => {
                    if owner != 0 {
                        st.locks.release_owner(conn_id, owner);
                    }
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Fsync { path, fh, datasync } => {
                    let f = {
                        let guard = st.open_files.lock().unwrap_or_else(|e| e.into_inner());
                        guard.get(&fh).cloned()
                    };
                    let file_arc = match f {
                        Some(f) => f,
                        None => {
                            let full = resolve_confined_path(&st.root_canon, &path)?;
                            Arc::new(File::open(&full).map_err(io_errno)?)
                        }
                    };
                    if datasync {
                        file_arc.sync_data().map_err(io_errno)?;
                    } else {
                        file_arc.sync_all().map_err(io_errno)?;
                    }
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Mkdir { parent, name, mode } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let rel = join_rel_path(&parent, &name)?;
                    let full = resolve_confined_path(&st.root_canon, &rel)?;
                    let c = CString::new(full.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
                    if unsafe { libc::mkdir(c.as_ptr(), (mode & 0o777) as libc::mode_t) } != 0 {
                        return Err(io_errno(io::Error::last_os_error()));
                    }
                    let md = std::fs::symlink_metadata(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Attr(meta_to_attr(&md)))
                }
                NetFsReq::Unlink { parent, name } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let rel = join_rel_path(&parent, &name)?;
                    let full = resolve_confined_path(&st.root_canon, &rel)?;
                    std::fs::remove_file(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Rmdir { parent, name } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let rel = join_rel_path(&parent, &name)?;
                    let full = resolve_confined_path(&st.root_canon, &rel)?;
                    std::fs::remove_dir(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Rename { old_parent, old_name, new_parent, new_name, flags } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let old_rel = join_rel_path(&old_parent, &old_name)?;
                    let new_rel = join_rel_path(&new_parent, &new_name)?;
                    let old_full = resolve_confined_path(&st.root_canon, &old_rel)?;
                    let new_full = resolve_confined_path(&st.root_canon, &new_rel)?;
                    if flags == 0 {
                        std::fs::rename(&old_full, &new_full).map_err(io_errno)?;
                    } else {
                        let c_old = CString::new(old_full.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
                        let c_new = CString::new(new_full.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
                        let rc = unsafe {
                            libc::syscall(
                                libc::SYS_renameat2,
                                libc::AT_FDCWD,
                                c_old.as_ptr(),
                                libc::AT_FDCWD,
                                c_new.as_ptr(),
                                flags,
                            )
                        };
                        if rc != 0 {
                            return Err(io_errno(io::Error::last_os_error()));
                        }
                    }
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Symlink { parent, name, target } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let rel = join_rel_path(&parent, &name)?;
                    let full = resolve_confined_path(&st.root_canon, &rel)?;
                    std::os::unix::fs::symlink(&target, &full).map_err(io_errno)?;
                    let md = std::fs::symlink_metadata(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Attr(meta_to_attr(&md)))
                }
                NetFsReq::Readlink { path } => {
                    let full = resolve_confined_path(&st.root_canon, &path)?;
                    let target = std::fs::read_link(&full).map_err(io_errno)?;
                    Ok(NetFsResp::Text(target.to_string_lossy().into_owned()))
                }
                NetFsReq::Link { old_path, new_parent, new_name } => {
                    if st.read_only {
                        return Err(libc::EROFS);
                    }
                    let old_full = resolve_confined_path(&st.root_canon, &old_path)?;
                    let new_rel = join_rel_path(&new_parent, &new_name)?;
                    let new_full = resolve_confined_path(&st.root_canon, &new_rel)?;
                    std::fs::hard_link(&old_full, &new_full).map_err(io_errno)?;
                    let md = std::fs::symlink_metadata(&new_full).map_err(io_errno)?;
                    Ok(NetFsResp::Attr(meta_to_attr(&md)))
                }
                NetFsReq::Statfs => {
                    let c = CString::new(st.root_canon.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
                    let mut svfs: libc::statvfs = unsafe { std::mem::zeroed() };
                    if unsafe { libc::statvfs(c.as_ptr(), &mut svfs) } != 0 {
                        return Err(io_errno(io::Error::last_os_error()));
                    }
                    Ok(NetFsResp::Statfs(WireStatfs {
                        blocks: svfs.f_blocks,
                        bfree: svfs.f_bfree,
                        bavail: svfs.f_bavail,
                        files: svfs.f_files,
                        ffree: svfs.f_ffree,
                        bsize: svfs.f_bsize as u32,
                        namelen: svfs.f_namemax as u32,
                        frsize: svfs.f_frsize as u32,
                    }))
                }
                NetFsReq::Getlk { path, owner, lock } => {
                    Ok(NetFsResp::Lock(st.locks.getlk(&path, conn_id, owner, lock)))
                }
                NetFsReq::Setlk { path, owner, lock, sleep } => {
                    st.locks.setlk(&path, conn_id, owner, lock, sleep, &st.shutdown, None)?;
                    Ok(NetFsResp::Ok)
                }
                NetFsReq::Hello { .. } => Ok(NetFsResp::Ok),
            }
        };
        match run() {
            Ok(resp) => resp,
            Err(errno) => NetFsResp::Err(errno),
        }
    }

    pub fn netfs_server_helper(sock_fd: i32) -> Res<()> {
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        }
        let sock = unsafe { OwnedFd::from_raw_fd(sock_fd) };
        let (payload, fds) = recv_msg_with_fds(sock.as_raw_fd(), 4)?;
        let cfg: ServerLaunchMsg =
            serde_json::from_slice(&payload).map_err(|e| format!("parse __netfs-server: {e}"))?;
        if fds.len() < 2 {
            let _ = send_msg_with_fds(sock.as_raw_fd(), b"ERR:missing net/uts fds", &[]);
            return Err("missing net/uts fds".into());
        }
        setns_or_err(fds[0].as_raw_fd(), libc::CLONE_NEWNET, "net")?;
        setns_or_err(fds[1].as_raw_fd(), libc::CLONE_NEWUTS, "uts")?;
        drop(fds);

        let root_canon = match std::fs::canonicalize(&cfg.root_dir) {
            Ok(p) if p.is_dir() => p,
            Ok(_) => {
                let msg = format!("ERR:share backing path '{}' is not a directory", cfg.root_dir);
                let _ = send_msg_with_fds(sock.as_raw_fd(), msg.as_bytes(), &[]);
                return Err(msg);
            }
            Err(e) => {
                let msg = format!("ERR:share backing path '{}': {e}", cfg.root_dir);
                let _ = send_msg_with_fds(sock.as_raw_fd(), msg.as_bytes(), &[]);
                return Err(msg);
            }
        };

        let listener = match TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, cfg.port)) {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("ERR:bind 0.0.0.0:{}: {e}", cfg.port);
                let _ = send_msg_with_fds(sock.as_raw_fd(), msg.as_bytes(), &[]);
                return Err(msg);
            }
        };
        let _ = listener.set_nonblocking(true);

        // Signal ready to NetFsServerSupervisor!
        send_msg_with_fds(sock.as_raw_fd(), b"OK", &[])?;

        let st = Arc::new(ServerState::new(root_canon, cfg.read_only));
        let next_conn = AtomicU64::new(1);
        let active_conns = Arc::new(AtomicU64::new(0));
        let sock_raw = sock.as_raw_fd();
        let list_raw = listener.as_raw_fd();

        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: sock_raw,
                    events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                    revents: 0,
                },
                libc::pollfd {
                    fd: list_raw,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            // Control socket closed or received STOP -> exit immediately (also covers parent kill -9!).
            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let mut tmp = [0u8; 16];
                let n = unsafe { libc::recv(sock_raw, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len(), libc::MSG_DONTWAIT) };
                if n <= 0 || &tmp[..n as usize] == b"STOP" {
                    break;
                }
            }
            if (pfds[1].revents & libc::POLLIN) != 0 {
                while let Ok((stream, _)) = listener.accept() {
                    if active_conns.load(Ordering::Relaxed) >= 128 {
                        drop(stream);
                        continue;
                    }
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let st_c = Arc::clone(&st);
                    let active_c = Arc::clone(&active_conns);
                    let cid = next_conn.fetch_add(1, Ordering::Relaxed);
                    active_c.fetch_add(1, Ordering::Relaxed);
                    let _ = std::thread::Builder::new().name(format!("netfs-s{cid}")).spawn(move || {
                        serve_connection(stream, st_c, cid);
                        active_c.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
        st.shutdown.store(true, Ordering::Release);
        st.locks.cv.notify_all();
        Ok(())
    }

    fn serve_connection(mut stream: TcpStream, st: Arc<ServerState>, conn_id: u64) {
        let mut conn_fhs: Vec<u64> = Vec::new();
        let mut registered_client_id: Option<u64> = None;
        loop {
            if st.shutdown.load(Ordering::Acquire) {
                break;
            }
            let raw = match read_frame(&mut stream) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(_) => break,
            };
            let req = match decode_req(&raw) {
                Ok(r) => r,
                Err(_) => break,
            };
            let resp = if let NetFsReq::Hello { client_id } = req {
                if registered_client_id.is_none() {
                    let mut m = st.client_conns.lock().unwrap_or_else(|e| e.into_inner());
                    *m.entry(client_id).or_insert(0) += 1;
                    registered_client_id = Some(client_id);
                }
                NetFsResp::Ok
            } else {
                let lock_cid = registered_client_id.unwrap_or(conn_id);
                handle_server_req(&st, lock_cid, &mut conn_fhs, req)
            };
            let encoded = encode_resp(&resp);
            if write_frame(&mut stream, &encoded).is_err() {
                break;
            }
        }
        // Clean up any files held by this connection, and release advisory locks once the
        // client's last connection closes.
        if !conn_fhs.is_empty() {
            let mut guard = st.open_files.lock().unwrap_or_else(|e| e.into_inner());
            for fh in conn_fhs {
                guard.remove(&fh);
            }
        }
        if let Some(cid) = registered_client_id {
            let release_locks = {
                let mut m = st.client_conns.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cnt) = m.get_mut(&cid) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        m.remove(&cid);
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            };
            if release_locks {
                st.locks.release_conn(cid);
            }
        } else {
            st.locks.release_conn(conn_id);
        }
    }

    // -------------------------------- Storage Server Supervisor (`NetFsServerSupervisor`)

    struct RunningShare {
        child: Child,
        ctrl_sock: OwnedFd,
        epoch: u64,
    }

    pub struct NetFsServerSupervisor {
        shutdown: Arc<AtomicBool>,
        wake: Arc<SupervisorWake>,
        jh: Option<JoinHandle<()>>,
    }

    impl NetFsServerSupervisor {
        #[allow(clippy::too_many_arguments)]
        pub fn spawn(
            shares: Vec<ShareSpec>,
            backing_dirs: Vec<PathBuf>,
            run_id: String,
            no_cgroup: bool,
            ctrl_tx: Sender<CtrlMsg>,
            ctrl_efd: RawFd,
            machine_watch_rx: watch::Receiver<Vec<MachineWatchInfo>>,
            sup_wake: Arc<SupervisorWake>,
            engine_ready_rx: Receiver<Res<()>>,
        ) -> Res<Self> {
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_t = Arc::clone(&shutdown);
            let wake_t = Arc::clone(&sup_wake);
            let jh = std::thread::Builder::new()
                .name("netfs-srv-sup".into())
                .spawn(move || {
                    netfs_supervisor_loop(
                        shares,
                        backing_dirs,
                        run_id,
                        no_cgroup,
                        ctrl_tx,
                        ctrl_efd,
                        machine_watch_rx,
                        wake_t,
                        engine_ready_rx,
                        shutdown_t,
                    );
                })
                .map_err(|e| format!("spawn netfs-srv-sup: {e}"))?;
            Ok(Self {
                shutdown,
                wake: sup_wake,
                jh: Some(jh),
            })
        }

        pub fn shutdown_and_join(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            self.wake.signal_shutdown();
            if let Some(jh) = self.jh.take() {
                let _ = jh.join();
            }
        }
    }

    impl Drop for NetFsServerSupervisor {
        fn drop(&mut self) {
            self.shutdown_and_join();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn netfs_supervisor_loop(
        shares: Vec<ShareSpec>,
        backing_dirs: Vec<PathBuf>,
        run_id: String,
        no_cgroup: bool,
        ctrl_tx: Sender<CtrlMsg>,
        ctrl_efd: RawFd,
        machine_watch_rx: watch::Receiver<Vec<MachineWatchInfo>>,
        wake: Arc<SupervisorWake>,
        engine_ready_rx: Receiver<Res<()>>,
        shutdown: Arc<AtomicBool>,
    ) {
        // Wait for engine to be ready.
        loop {
            if shutdown.load(Ordering::Acquire) || wake.is_shutdown() {
                return;
            }
            match engine_ready_rx.recv_timeout(Duration::from_millis(25)) {
                Ok(Ok(())) => break,
                Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }

        let mut running: Vec<Option<RunningShare>> = (0..shares.len()).map(|_| None).collect();

        loop {
            if shutdown.load(Ordering::Acquire) || wake.is_shutdown() {
                break;
            }
            let watch_snap = machine_watch_rx.borrow().clone();

            for (idx, sh) in shares.iter().enumerate() {
                if shutdown.load(Ordering::Acquire) || wake.is_shutdown() {
                    break;
                }
                let m_info = watch_snap.get(sh.server_machine_id);
                let m_state = m_info.map(|i| i.state);
                let is_running = m_state == Some(crate::sim::MachineState::Running);
                let is_crashed = m_state == Some(crate::sim::MachineState::Crashed);
                let cur_epoch = m_info.map(|i| i.epoch).unwrap_or(0);

                // Check existing server child health / epoch match.
                // Note: while Paused (frozen cgroup), leave the server child untouched so it freezes & resumes!
                if let Some(ref mut rs) = running[idx] {
                    let exited = matches!(rs.child.try_wait(), Ok(Some(_)));
                    if exited || is_crashed || rs.epoch != cur_epoch {
                        if let Some(old) = running[idx].take() {
                            stop_share_child(old);
                        }
                    }
                }

                if running[idx].is_none() && is_running {
                    if let Ok(rs) = launch_share_server(
                        sh,
                        &backing_dirs[idx],
                        cur_epoch,
                        &run_id,
                        no_cgroup,
                        &ctrl_tx,
                        ctrl_efd,
                    ) {
                        running[idx] = Some(rs);
                    }
                }
            }

            wake.wait_timeout(Duration::from_millis(100));
        }

        for slot in &mut running {
            if let Some(old) = slot.take() {
                stop_share_child(old);
            }
        }
    }

    fn stop_share_child(mut rs: RunningShare) {
        let _ = send_msg_with_fds(rs.ctrl_sock.as_raw_fd(), b"STOP", &[]);
        drop(rs.ctrl_sock);
        let dl = Instant::now() + Duration::from_millis(250);
        loop {
            if matches!(rs.child.try_wait(), Ok(Some(_))) {
                return;
            }
            if Instant::now() >= dl {
                let _ = rs.child.kill();
                let kill_dl = Instant::now() + Duration::from_millis(200);
                while Instant::now() < kill_dl {
                    if matches!(rs.child.try_wait(), Ok(Some(_))) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                // If still un-reaped (e.g. frozen cgroup during Ctrl-C), SimCleanup will thaw & cgroup.kill it.
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn launch_share_server(
        sh: &ShareSpec,
        backing_dir: &Path,
        epoch: u64,
        run_id: &str,
        no_cgroup: bool,
        ctrl_tx: &Sender<CtrlMsg>,
        ctrl_efd: RawFd,
    ) -> Res<RunningShare> {
        let mut sv = [-1i32; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) }
            != 0
        {
            return Err(format!("socketpair(__netfs-server): {}", io_err(&io::Error::last_os_error())));
        }
        let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let child_fd = child_sock.as_raw_fd();

        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut cmd = Command::new(&exe);
        cmd.args(["__netfs-server", "--fd", &child_fd.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                let fl = libc::fcntl(child_fd, libc::F_GETFD);
                if fl < 0 || libc::fcntl(child_fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn __netfs-server: {e}"))?;
        drop(child_sock);

        let pid = child.id() as i32;
        let (rsp_tx, rsp_rx) = sync_channel(1);
        let send_res = ctrl_tx.send(CtrlMsg::ServiceAttach {
            machine_id: sh.server_machine_id,
            run_id: run_id.to_string(),
            expected_epoch: Some(epoch),
            pid,
            rsp_tx,
        });
        if send_res.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("engine channel closed".into());
        }
        let one: u64 = 1;
        let _ = unsafe { libc::write(ctrl_efd, (&one as *const u64) as *const libc::c_void, 8) };

        let attach: ServiceAttachOk = match rsp_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(ok)) => ok,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("attach __netfs-server for share '{}' failed", sh.name));
            }
        };

        let msg = ServerLaunchMsg {
            port: sh.port,
            root_dir: backing_dir.display().to_string(),
            read_only: sh.read_only,
            no_cgroup,
        };
        let payload = serde_json::to_vec(&msg).map_err(|e| format!("serialize server msg: {e}"))?;
        if let Err(e) = send_msg_with_fds(
            parent_sock.as_raw_fd(),
            &payload,
            &[attach.net_fd.as_raw_fd(), attach.uts_fd.as_raw_fd()],
        ) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        drop(attach);

        // Wait for "OK" from __netfs-server (with 2s timeout via poll).
        let mut pfd = libc::pollfd {
            fd: parent_sock.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
        if rc <= 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("__netfs-server '{}' startup timeout", sh.name));
        }
        let (rsp, _) = recv_msg_with_fds(parent_sock.as_raw_fd(), 2)?;
        if rsp != b"OK" {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "__netfs-server '{}' failed: {}",
                sh.name,
                String::from_utf8_lossy(&rsp)
            ));
        }

        Ok(RunningShare {
            child,
            ctrl_sock: parent_sock,
            epoch,
        })
    }

    pub fn dup_cloexec(fd: RawFd) -> Res<OwnedFd> {
        let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if n < 0 {
            Err(format!("dup fd: {}", io_err(&io::Error::last_os_error())))
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(n) })
        }
    }
}

// ---------------------------------------------------------------- Portable Unit Tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn wire_rpc_roundtrip_all_variants() {
        let attr = WireAttr {
            ino: 42,
            size: 1234,
            blocks: 8,
            atime: 1700000000,
            atime_nsec: 123,
            mtime: 1700000001,
            mtime_nsec: 456,
            ctime: 1700000002,
            ctime_nsec: 789,
            mode: 0o100644,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
            blksize: 4096,
        };
        let reqs = vec![
            NetFsReq::Getattr { path: "a/b.txt".into() },
            NetFsReq::Lookup { parent: "a".into(), name: "b.txt".into() },
            NetFsReq::Setattr {
                path: "a/b.txt".into(),
                fh: 7,
                valid: FATTR_SIZE | FATTR_MODE,
                size: 512,
                mode: 0o600,
                uid: 0,
                gid: 0,
                atime: 10,
                atime_nsec: 20,
                mtime: 30,
                mtime_nsec: 40,
            },
            NetFsReq::Readdir { path: "".into() },
            NetFsReq::Open { path: "f".into(), flags: 2 },
            NetFsReq::Create { parent: "".into(), name: "new".into(), mode: 0o644, flags: 66 },
            NetFsReq::Read { path: "f".into(), fh: 9, offset: 128, size: 4096 },
            NetFsReq::Write {
                path: "f".into(),
                fh: 9,
                offset: 0,
                open_flags: 1,
                data: b"hello world".to_vec(),
            },
            NetFsReq::Release { fh: 9, owner: 77 },
            NetFsReq::Flush { path: "f".into(), fh: 9, owner: 77 },
            NetFsReq::Fsync { path: "f".into(), fh: 9, datasync: true },
            NetFsReq::Mkdir { parent: "".into(), name: "dir".into(), mode: 0o755 },
            NetFsReq::Unlink { parent: "dir".into(), name: "x".into() },
            NetFsReq::Rmdir { parent: "".into(), name: "dir".into() },
            NetFsReq::Rename {
                old_parent: "a".into(),
                old_name: "1".into(),
                new_parent: "b".into(),
                new_name: "2".into(),
                flags: 1,
            },
            NetFsReq::Symlink { parent: "".into(), name: "l".into(), target: "t".into() },
            NetFsReq::Readlink { path: "l".into() },
            NetFsReq::Link { old_path: "a".into(), new_parent: "b".into(), new_name: "c".into() },
            NetFsReq::Statfs,
            NetFsReq::Getlk {
                path: "f".into(),
                owner: 5,
                lock: WireLock { start: 0, end: 99, typ: libc::F_WRLCK as u32, pid: 123 },
            },
            NetFsReq::Setlk {
                path: "f".into(),
                owner: 5,
                lock: WireLock { start: 0, end: u64::MAX, typ: libc::F_RDLCK as u32, pid: 123 },
                sleep: true,
            },
            NetFsReq::Hello { client_id: 99 },
        ];
        for r in reqs {
            let mut framed = Vec::new();
            write_frame(&mut framed, &encode_req(&r)).unwrap();
            let raw = read_frame(&mut Cursor::new(framed)).unwrap();
            assert_eq!(decode_req(&raw).unwrap(), r);
        }

        let resps = vec![
            NetFsResp::Ok,
            NetFsResp::Err(libc::ENOENT),
            NetFsResp::Attr(attr.clone()),
            NetFsResp::Opened { fh: 11, attr },
            NetFsResp::Bytes(vec![1, 2, 3, 4]),
            NetFsResp::Written(4),
            NetFsResp::Dirents(vec![
                WireDirent { ino: 1, typ: 4, name: ".".into() },
                WireDirent { ino: 2, typ: 8, name: "hello.txt".into() },
            ]),
            NetFsResp::Text("/target".into()),
            NetFsResp::Statfs(WireStatfs {
                blocks: 1000,
                bfree: 500,
                bavail: 400,
                files: 100,
                ffree: 90,
                bsize: 4096,
                namelen: 255,
                frsize: 4096,
            }),
            NetFsResp::Lock(WireLock { start: 0, end: 10, typ: libc::F_UNLCK as u32, pid: 0 }),
        ];
        for r in resps {
            let mut framed = Vec::new();
            write_frame(&mut framed, &encode_resp(&r)).unwrap();
            let raw = read_frame(&mut Cursor::new(framed)).unwrap();
            assert_eq!(decode_resp(&raw).unwrap(), r);
        }
    }

    #[test]
    fn path_confinement_blocks_traversal_and_symlink_escapes() {
        let base = std::env::temp_dir().join(format!("netsim-netfs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "nope").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("esc")).unwrap();

        let root_canon = std::fs::canonicalize(&root).unwrap();
        assert_eq!(resolve_confined_path(&root_canon, "").unwrap(), root_canon);
        assert_eq!(resolve_confined_path(&root_canon, "sub/file.txt").unwrap(), root_canon.join("sub/file.txt"));
        // Reject traversal, absolute paths, empty segments
        assert_eq!(resolve_confined_path(&root_canon, "../outside").unwrap_err(), libc::EINVAL);
        assert_eq!(resolve_confined_path(&root_canon, "/etc/passwd").unwrap_err(), libc::EINVAL);
        assert_eq!(resolve_confined_path(&root_canon, "sub/../etc").unwrap_err(), libc::EINVAL);
        assert_eq!(resolve_confined_path(&root_canon, "sub//a").unwrap_err(), libc::EINVAL);
        // Final symlink itself can be stat/readlink'd, but traversing THROUGH it is blocked!
        assert!(resolve_confined_path(&root_canon, "esc").is_ok());
        assert_eq!(resolve_confined_path(&root_canon, "esc/secret.txt").unwrap_err(), libc::EACCES);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn inode_table_refcounts_and_subtree_rename() {
        let mut t = InodeTable::new();
        let d = t.lookup_or_insert("dir".into());
        let f = t.lookup_or_insert("dir/a.txt".into());
        assert_eq!(t.lookup_or_insert("dir/a.txt".into()), f);
        t.rename_path("dir", "moved");
        assert_eq!(t.path_of(d).as_deref(), Some("moved"));
        assert_eq!(t.path_of(f).as_deref(), Some("moved/a.txt"));
        t.forget(f, 1);
        assert_eq!(t.path_of(f).as_deref(), Some("moved/a.txt"));
        t.forget(f, 1);
        assert!(t.path_of(f).is_none());
        t.forget(FUSE_ROOT_ID, 999);
        assert_eq!(t.path_of(FUSE_ROOT_ID).as_deref(), Some(""));
    }

    #[test]
    fn lock_table_shared_exclusive_and_disconnect_cleanup() {
        let tbl = LockTable::new();
        let shut = AtomicBool::new(false);
        let rd = WireLock { start: 0, end: 100, typ: libc::F_RDLCK as u32, pid: 1 };
        let wr = WireLock { start: 50, end: 150, typ: libc::F_WRLCK as u32, pid: 2 };
        let un = WireLock { start: 0, end: 100, typ: libc::F_UNLCK as u32, pid: 1 };

        // Shared locks from two clients coexist
        tbl.setlk("f", 1, 10, rd, false, &shut, None).unwrap();
        tbl.setlk("f", 2, 20, rd, false, &shut, None).unwrap();
        // Exclusive lock from third client conflicts
        assert_eq!(tbl.setlk("f", 3, 30, wr, false, &shut, None).unwrap_err(), libc::EAGAIN);
        let got = tbl.getlk("f", 3, 30, wr);
        assert_eq!(got.typ, libc::F_RDLCK as u32);
        // Release conn 1 via unlock, conn 2 via disconnect -> conn 3 acquires exclusive lock
        tbl.setlk("f", 1, 10, un, false, &shut, None).unwrap();
        assert_eq!(tbl.setlk("f", 3, 30, wr, false, &shut, None).unwrap_err(), libc::EAGAIN);
        tbl.release_conn(2);
        tbl.setlk("f", 3, 30, wr, false, &shut, None).unwrap();
        assert_eq!(tbl.setlk("f", 1, 10, rd, false, &shut, None).unwrap_err(), libc::EAGAIN);
    }

    #[test]
    fn pack_dirents_aligns_8_bytes_and_paginates() {
        let list = vec![
            WireDirent { ino: 1, typ: 4, name: ".".into() },
            WireDirent { ino: 1, typ: 4, name: "..".into() },
            WireDirent { ino: 5, typ: 8, name: "alpha.txt".into() },
        ];
        // First 2 entries fit in 64 bytes (32 + 32); third needs 40 bytes
        let p1 = pack_dirents(&list, 0, 64);
        assert_eq!(p1.len(), 64);
        let (d1, rest) = read_struct::<FuseDirent>(&p1).unwrap();
        assert_eq!(d1.off, 1);
        assert_eq!(d1.namelen, 1);
        assert_eq!(&rest[..1], b".");
        let p2 = pack_dirents(&list, 2, 64);
        assert_eq!(p2.len(), 40);
        let p3 = pack_dirents(&list, 3, 64);
        assert!(p3.is_empty());
    }
}
