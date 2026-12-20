// Growable binary buffer and POSIX file I/O helpers for cluster-pack
import std.sysutil

struct BinBuf:
    data: ptr
    len: int
    cap: int

fn bin_new(init_cap: int) -> BinBuf:
    c := if init_cap > 64: init_cap else: 64
    return BinBuf(data: mem_alloc(c), len: 0, cap: c)

fn bin_free(&b: BinBuf):
    if b.data != null:
        mem_free(b.data)
        b.data = null
    b.len = 0
    b.cap = 0

fn bin_ensure(&b: BinBuf, extra: int):
    need := b.len + extra
    if need <= b.cap: return
    mut ncap := if b.cap > 0: b.cap else: 64
    while ncap < need:
        ncap = ncap * 2
    nb := mem_alloc(ncap)
    if b.len > 0 and b.data != null:
        mem_copy(nb, b.data, b.len)
    if b.data != null:
        mem_free(b.data)
    b.data = nb
    b.cap = ncap

fn bin_push(&b: BinBuf, v: int):
    bin_ensure(&b, 1)
    ptr_write_u8(ptr_add(b.data, b.len), v & 255)
    b.len += 1

fn bin_push_u32le(&b: BinBuf, v: int):
    bin_ensure(&b, 4)
    ptr_write_u8(ptr_add(b.data, b.len), v & 255)
    ptr_write_u8(ptr_add(b.data, b.len + 1), (v >> 8) & 255)
    ptr_write_u8(ptr_add(b.data, b.len + 2), (v >> 16) & 255)
    ptr_write_u8(ptr_add(b.data, b.len + 3), (v >> 24) & 255)
    b.len += 4

fn bin_push_u64le(&b: BinBuf, v: int):
    bin_push_u32le(&b, v & 4294967295)
    bin_push_u32le(&b, (v >> 32) & 4294967295)

fn bin_push_bytes(&b: BinBuf, src: ptr, n: int):
    if n <= 0: return
    bin_ensure(&b, n)
    mem_copy(ptr_add(b.data, b.len), src, n)
    b.len += n

fn bin_push_str(&b: BinBuf, s: string):
    n := len(s)
    if n > 0:
        bin_push_bytes(&b, str_cstr(s), n)

fn bin_read_u32le(p: ptr, off: int) -> int:
    b0 := ptr_read_u8(ptr_add(p, off)) & 255
    b1 := ptr_read_u8(ptr_add(p, off + 1)) & 255
    b2 := ptr_read_u8(ptr_add(p, off + 2)) & 255
    b3 := ptr_read_u8(ptr_add(p, off + 3)) & 255
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)

fn bin_read_u64le(p: ptr, off: int) -> int:
    lo := bin_read_u32le(p, off) & 4294967295
    hi := bin_read_u32le(p, off + 4) & 4294967295
    return lo | (hi << 32)

fn bin_read_file(path: string, &out: BinBuf) -> int:
    fd := sys_posix_open_ro(path)
    if fd < 0: return 0
    sz := sys_posix_lseek(fd, 0, 2)
    _s := sys_posix_lseek(fd, 0, 0)
    if sz < 0:
        _c := sys_posix_close(fd)
        return 0
    out = bin_new(if sz > 0: sz else: 16)
    mut done := 0
    while done < sz:
        nr := sys_posix_read(fd, ptr_add(out.data, done), sz - done)
        if nr <= 0: break
        done += nr
    out.len = done
    _c := sys_posix_close(fd)
    return 1

fn bin_write_file(b: BinBuf, path: string) -> int:
    fd := sys_posix_open_wo_trunc(path)
    if fd < 0: return 0
    mut done := 0
    while done < b.len:
        nw := sys_posix_write(fd, ptr_add(b.data, done), b.len - done)
        if nw <= 0:
            _c := sys_posix_close(fd)
            return 0
        done += nw
    _c := sys_posix_close(fd)
    return 1
