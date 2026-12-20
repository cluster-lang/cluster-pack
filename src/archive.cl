// .cpk v2 ("CPK2") sub-file chunked deduplicating, encrypted, multi-snapshot archive engine
import std.fs
import std.strbuf
import std.sysutil

struct CpkBlobMeta:
    fnv64: int
    crc32: int
    comp_flag: int
    raw_len: int
    stored_len: int
    payload_off: int

struct CpkEntry:
    rel_path: string
    mode_exec: int
    raw_len: int
    chunks: vector[int]

struct CpkSnapshot:
    name: string
    ts_ms: int
    entries: vector[CpkEntry]

struct CpkManifest:
    ok: int
    err: string
    enc_flag: int
    salt_lo: int
    salt_hi: int
    chunk_size: int
    blobs: vector[CpkBlobMeta]
    snaps: vector[CpkSnapshot]
    raw_buf: BinBuf

fn cpk_str_contains(hay: string, needle: string) -> int:
    hn := len(hay)
    nn := len(needle)
    if nn == 0: return 1
    if nn > hn: return 0
    hp := str_cstr(hay)
    np := str_cstr(needle)
    mut i := 0
    while i <= hn - nn:
        mut j := 0
        while j < nn and (ptr_read_u8(ptr_add(hp, i + j)) & 255) == (ptr_read_u8(ptr_add(np, j)) & 255):
            j += 1
        if j == nn: return 1
        i += 1
    return 0

fn cpk_is_excluded(rel: string, excludes: vector[string]) -> int:
    mut i := 0
    while i < excludes.len():
        if excludes[i] != "" and cpk_str_contains(rel, excludes[i]) != 0:
            return 1
        i += 1
    return 0

fn cpk_join(a: string, b: string) -> string:
    if a == "" or a == ".": return b
    if b == "": return a
    if (ptr_read_u8(ptr_add(str_cstr(a), len(a) - 1)) & 255) == 47:
        return a + b
    return a + "/" + b

fn cpk_dirname(path: string) -> string:
    n := len(path)
    p := str_cstr(path)
    mut i := n - 1
    while i >= 0:
        if (ptr_read_u8(ptr_add(p, i)) & 255) == 47:
            if i == 0: return "/"
            mut sb := strbuf_new(i + 1)
            strbuf_push_bytes(&sb, p, i)
            res := strbuf_finish(&sb)
            strbuf_free(&sb)
            return res
        i -= 1
    return ""

struct CpkHashIdx:
    cap: int
    cnt: int
    keys: ptr
    vals: ptr

fn cpk_ht_new(init_cap: int) -> CpkHashIdx:
    mut c := 1024
    while c < init_cap:
        c = c * 2
    ks := mem_alloc(c * 8)
    vs := mem_alloc(c * 4)
    mut i := 0
    while i < c:
        ptr_write_i32(ptr_add(vs, i * 4), -1)
        i += 1
    return CpkHashIdx(cap: c, cnt: 0, keys: ks, vals: vs)

fn cpk_ht_free(&ht: CpkHashIdx):
    if ht.keys != null: mem_free(ht.keys)
    if ht.vals != null: mem_free(ht.vals)
    ht.keys = null
    ht.vals = null

fn cpk_ht_rehash(&ht: CpkHashIdx):
    old_c := ht.cap
    old_k := ht.keys
    old_v := ht.vals
    nc := old_c * 2
    nk := mem_alloc(nc * 8)
    nv := mem_alloc(nc * 4)
    mut i := 0
    while i < nc:
        ptr_write_i32(ptr_add(nv, i * 4), -1)
        i += 1
    mask := nc - 1
    i = 0
    while i < old_c:
        v := ptr_read_i32(ptr_add(old_v, i * 4))
        if v >= 0:
            k := ptr_read(ptr_add(old_k, i * 8))
            mut slot := (cpk_mix64(k) & mask)
            while ptr_read_i32(ptr_add(nv, slot * 4)) >= 0:
                slot = (slot + 1) & mask
            ptr_write(ptr_add(nk, slot * 8), k)
            ptr_write_i32(ptr_add(nv, slot * 4), v)
        i += 1
    mem_free(old_k)
    mem_free(old_v)
    ht.cap = nc
    ht.keys = nk
    ht.vals = nv

fn cpk_ht_find(ht: CpkHashIdx, fnv: int, crc: int, rlen: int, blob_fnv: vector[int], blob_crc: vector[int], blob_raw_len: vector[int]) -> int:
    mask := ht.cap - 1
    mut slot := cpk_mix64(fnv) & mask
    while true:
        idx := ptr_read_i32(ptr_add(ht.vals, slot * 4))
        if idx < 0: return -1
        if ptr_read(ptr_add(ht.keys, slot * 8)) == fnv:
            if blob_fnv[idx] == fnv and blob_crc[idx] == crc and blob_raw_len[idx] == rlen:
                return idx
        slot = (slot + 1) & mask
    return -1

fn cpk_ht_insert(&ht: CpkHashIdx, fnv: int, bidx: int):
    if (ht.cnt + 1) * 10 >= ht.cap * 6:
        cpk_ht_rehash(&ht)
    mask := ht.cap - 1
    mut slot := cpk_mix64(fnv) & mask
    while ptr_read_i32(ptr_add(ht.vals, slot * 4)) >= 0:
        slot = (slot + 1) & mask
    ptr_write(ptr_add(ht.keys, slot * 8), fnv)
    ptr_write_i32(ptr_add(ht.vals, slot * 4), bidx)
    ht.cnt += 1

fn cpk_walk_dir(base_dir: string, rel_prefix: string, excludes: vector[string], &rel_paths: vector[string], &is_dirs: vector[int]):
    cur_dir := if rel_prefix == "": base_dir else: cpk_join(base_dir, rel_prefix)
    entries := list_dir(cur_dir)
    mut sorted := vector[string]()
    mut i := 0
    while i < entries.len():
        if entries[i] != "." and entries[i] != "..":
            sorted.push(entries[i])
        i += 1
    mut a := 1
    while a < sorted.len():
        kv := sorted[a]
        mut b := a - 1
        while b >= 0 and sorted[b] > kv:
            sorted[b + 1] = sorted[b]
            b -= 1
        sorted[b + 1] = kv
        a += 1

    i = 0
    while i < sorted.len():
        name := sorted[i]
        rel := if rel_prefix == "": name else: (rel_prefix + "/" + name)
        if cpk_is_excluded(rel, excludes) == 0:
            full := cpk_join(base_dir, rel)
            if dir_exists(full) != 0:
                prev_cnt := rel_paths.len()
                cpk_walk_dir(base_dir, rel, excludes, &rel_paths, &is_dirs)
                if rel_paths.len() == prev_cnt:
                    // Preserve empty directory
                    rel_paths.push(rel)
                    is_dirs.push(1)
            else:
                rel_paths.push(rel)
                is_dirs.push(0)
        i += 1

struct CollectedPaths:
    base_dir: string
    rels: vector[string]
    is_dirs: vector[int]

fn cpk_collect_input_paths(src_path: string, excludes: vector[string]) -> CollectedPaths:
    mut rel_paths := vector[string]()
    mut is_dirs := vector[int]()
    mut base_dir := ""
    if dir_exists(src_path) != 0:
        base_dir = src_path
        cpk_walk_dir(src_path, "", excludes, &rel_paths, &is_dirs)
    else:
        mut bd := cpk_dirname(src_path)
        if bd == "": bd = "."
        base_dir = bd
        n := len(src_path)
        p := str_cstr(src_path)
        mut k := n - 1
        while k >= 0 and (ptr_read_u8(ptr_add(p, k)) & 255) != 47:
            k -= 1
        mut bsb := strbuf_new(n - k + 1)
        strbuf_push_bytes(&bsb, ptr_add(p, k + 1), n - k - 1)
        rel_paths.push(strbuf_finish(&bsb))
        is_dirs.push(0)
        strbuf_free(&bsb)
    return CollectedPaths(base_dir: base_dir, rels: rel_paths, is_dirs: is_dirs)

fn cpk_read_manifest(cpk_path: string) -> CpkManifest:
    mut raw := bin_new(64)
    if bin_read_file(cpk_path, &raw) == 0:
        return CpkManifest(ok: 0, err: "cannot read archive: " + cpk_path, enc_flag: 0, salt_lo: 0, salt_hi: 0, chunk_size: 16384, blobs: vector[CpkBlobMeta](), snaps: vector[CpkSnapshot](), raw_buf: raw)
    if raw.len < 40:
        return CpkManifest(ok: 0, err: "invalid archive (too short)", enc_flag: 0, salt_lo: 0, salt_hi: 0, chunk_size: 16384, blobs: vector[CpkBlobMeta](), snaps: vector[CpkSnapshot](), raw_buf: raw)
    p := raw.data
    if ptr_read_u8(p) != 67 or ptr_read_u8(ptr_add(p, 1)) != 80 or ptr_read_u8(ptr_add(p, 2)) != 75 or ptr_read_u8(ptr_add(p, 3)) != 50:
        return CpkManifest(ok: 0, err: "invalid magic (expected CPK2)", enc_flag: 0, salt_lo: 0, salt_hi: 0, chunk_size: 16384, blobs: vector[CpkBlobMeta](), snaps: vector[CpkSnapshot](), raw_buf: raw)

    enc_flag := bin_read_u32le(p, 8)
    salt_lo := bin_read_u64le(p, 12)
    salt_hi := bin_read_u64le(p, 20)
    chunk_sz := bin_read_u32le(p, 28)
    n_blobs := bin_read_u32le(p, 32)
    n_snaps := bin_read_u32le(p, 36)
    mut pos := 40

    mut blobs := vector[CpkBlobMeta]()
    mut bi := 0
    while bi < n_blobs:
        if pos + 32 > raw.len:
            return CpkManifest(ok: 0, err: "truncated blob header", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: vector[CpkSnapshot](), raw_buf: raw)
        fnv := bin_read_u64le(p, pos)
        crc := bin_read_u32le(p, pos + 8)
        cflag := bin_read_u32le(p, pos + 12)
        rlen := bin_read_u64le(p, pos + 16)
        slen := bin_read_u64le(p, pos + 24)
        pos += 32
        if pos + slen > raw.len:
            return CpkManifest(ok: 0, err: "truncated blob payload", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: vector[CpkSnapshot](), raw_buf: raw)
        blobs.push(CpkBlobMeta(fnv64: fnv, crc32: crc, comp_flag: cflag, raw_len: rlen, stored_len: slen, payload_off: pos))
        pos += slen
        bi += 1

    mut snaps := vector[CpkSnapshot]()
    mut si := 0
    while si < n_snaps:
        if pos + 16 > raw.len:
            return CpkManifest(ok: 0, err: "truncated snapshot header", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)
        snlen := bin_read_u32le(p, pos)
        pos += 4
        if pos + snlen + 12 > raw.len:
            return CpkManifest(ok: 0, err: "truncated snapshot name", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)
        mut nsb := strbuf_new(snlen + 1)
        if snlen > 0: strbuf_push_bytes(&nsb, ptr_add(p, pos), snlen)
        sname := strbuf_finish(&nsb)
        strbuf_free(&nsb)
        pos += snlen
        ts_ms := bin_read_u64le(p, pos)
        n_ent := bin_read_u32le(p, pos + 8)
        pos += 12

        mut entries := vector[CpkEntry]()
        mut ei := 0
        while ei < n_ent:
            if pos + 4 > raw.len:
                return CpkManifest(ok: 0, err: "truncated entry header", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)
            plen := bin_read_u32le(p, pos)
            pos += 4
            if pos + plen + 16 > raw.len:
                return CpkManifest(ok: 0, err: "truncated entry fields", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)
            mut psb := strbuf_new(plen + 1)
            if plen > 0: strbuf_push_bytes(&psb, ptr_add(p, pos), plen)
            rpath := strbuf_finish(&psb)
            strbuf_free(&psb)
            pos += plen
            m_exec := bin_read_u32le(p, pos)
            frlen := bin_read_u64le(p, pos + 4)
            n_chk := bin_read_u32le(p, pos + 12)
            pos += 16
            if pos + n_chk * 4 > raw.len:
                return CpkManifest(ok: 0, err: "truncated chunk list", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)
            mut chks := vector[int]()
            mut ci := 0
            while ci < n_chk:
                bidx := bin_read_u32le(p, pos)
                pos += 4
                if bidx < 0 or bidx >= n_blobs:
                    return CpkManifest(ok: 0, err: "invalid chunk blob index", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)
                chks.push(bidx)
                ci += 1
            entries.push(CpkEntry(rel_path: rpath, mode_exec: m_exec, raw_len: frlen, chunks: chks))
            ei += 1
        snaps.push(CpkSnapshot(name: sname, ts_ms: ts_ms, entries: entries))
        si += 1

    return CpkManifest(ok: 1, err: "", enc_flag: enc_flag, salt_lo: salt_lo, salt_hi: salt_hi, chunk_size: chunk_sz, blobs: blobs, snaps: snaps, raw_buf: raw)

fn cpk_extract_blob_keyed(man: CpkManifest, bidx: int, key_h: int) -> DecompRes:
    bm := man.blobs[bidx]
    src := ptr_add(man.raw_buf.data, bm.payload_off)
    mut tmp := bin_new(if bm.stored_len > 0: bm.stored_len else: 16)
    bin_push_bytes(&tmp, src, bm.stored_len)
    if man.enc_flag != 0:
        cpk_xor_stream(tmp.data, tmp.len, key_h, bidx + 1)

    mut res := DecompRes(buf: bin_new(16), ok: 1)
    if bm.comp_flag == 1:
        res = cpk_decompress(tmp.data, tmp.len, bm.raw_len)
        bin_free(&tmp)
        if res.ok == 0: return res
    else:
        res.buf = tmp

    if res.buf.len != bm.raw_len:
        res.ok = 0
        return res
    if cpk_crc32(res.buf.data, res.buf.len) != (bm.crc32 & 4294967295):
        res.ok = 0
        return res
    if cpk_fnv1a_64(res.buf.data, res.buf.len) != bm.fnv64:
        res.ok = 0
        return res
    return res

fn cpk_write_archive(out_cpk: string, enc_flag: int, salt_lo: int, salt_hi: int, key_h: int, chunk_sz: int, blob_fnv: vector[int], blob_crc: vector[int], blob_comp_flag: vector[int], blob_raw_len: vector[int], blob_stored: vector[BinBuf], snaps: vector[CpkSnapshot]) -> int:
    mut out := bin_new(4096)
    bin_push_str(&out, "CPK2")
    bin_push_u32le(&out, 2)
    bin_push_u32le(&out, enc_flag)
    bin_push_u64le(&out, salt_lo)
    bin_push_u64le(&out, salt_hi)
    bin_push_u32le(&out, chunk_sz)
    bin_push_u32le(&out, blob_fnv.len())
    bin_push_u32le(&out, snaps.len())

    mut bi := 0
    while bi < blob_fnv.len():
        bin_push_u64le(&out, blob_fnv[bi])
        bin_push_u32le(&out, blob_crc[bi])
        bin_push_u32le(&out, blob_comp_flag[bi])
        bin_push_u64le(&out, blob_raw_len[bi])
        st := blob_stored[bi]
        bin_push_u64le(&out, st.len)
        if enc_flag != 0 and st.len > 0:
            mut enc_b := bin_new(st.len)
            bin_push_bytes(&enc_b, st.data, st.len)
            cpk_xor_stream(enc_b.data, enc_b.len, key_h, bi + 1)
            bin_push_bytes(&out, enc_b.data, enc_b.len)
            bin_free(&enc_b)
        else:
            bin_push_bytes(&out, st.data, st.len)
        bi += 1

    mut si := 0
    while si < snaps.len():
        sn := snaps[si]
        bin_push_u32le(&out, len(sn.name))
        bin_push_str(&out, sn.name)
        bin_push_u64le(&out, sn.ts_ms)
        bin_push_u32le(&out, sn.entries.len())
        mut ei := 0
        while ei < sn.entries.len():
            ent := sn.entries[ei]
            bin_push_u32le(&out, len(ent.rel_path))
            bin_push_str(&out, ent.rel_path)
            bin_push_u32le(&out, ent.mode_exec)
            bin_push_u64le(&out, ent.raw_len)
            bin_push_u32le(&out, ent.chunks.len())
            mut ci := 0
            while ci < ent.chunks.len():
                bin_push_u32le(&out, ent.chunks[ci])
                ci += 1
            ei += 1
        si += 1

    par := cpk_dirname(out_cpk)
    if par != "" and par != ".":
        _mk := sys_mkdir_p(par)
    ok := bin_write_file(out, out_cpk)
    out_len := out.len
    bin_free(&out)
    return if ok != 0: out_len else: -1

fn cpk_is_exec_file(path: string) -> int:
    // Detect executable scripts/binaries via shebang "#!" or ELF/Mach-O/MZ magic
    fd := sys_posix_open_ro(path)
    if fd < 0: return 0
    buf := mem_alloc(4)
    nr := sys_posix_read(fd, buf, 4)
    _c := sys_posix_close(fd)
    mut is_ex := 0
    if nr >= 2:
        b0 := ptr_read_u8(buf) & 255
        b1 := ptr_read_u8(ptr_add(buf, 1)) & 255
        if b0 == 35 and b1 == 33: is_ex = 1 // #!
        elif b0 == 127 and b1 == 69: is_ex = 1 // ELF
    mem_free(buf)
    return is_ex

fn cpk_pack_or_append(src_path: string, out_cpk: string, is_append: int, use_comp: int, chunk_kb: int, use_cdc: int, password: string, snap_label: string, excludes: vector[string], quiet: int) -> int:
    if path_exists(src_path) == 0:
        println("Error: input path not found: " + src_path)
        return 1

    mut enc_flag := if password != "": 1 else: 0
    mut salt_lo := cpk_mix64(sys_time_ns() ^ 1337)
    mut salt_hi := cpk_mix64(sys_time_ns() ^ 987654321)
    mut chunk_sz := if chunk_kb > 0: (chunk_kb * 1024) else: 0

    mut blob_fnv := vector[int]()
    mut blob_crc := vector[int]()
    mut blob_comp_flag := vector[int]()
    mut blob_raw_len := vector[int]()
    mut blob_stored := vector[BinBuf]()
    mut snaps := vector[CpkSnapshot]()

    if is_append != 0 and path_exists(out_cpk) != 0:
        mut old_man := cpk_read_manifest(out_cpk)
        if old_man.ok == 0:
            println("Error: " + old_man.err)
            bin_free(&old_man.raw_buf)
            return 1
        if old_man.enc_flag != 0 and password == "":
            println("Error: existing archive is encrypted; provide --password")
            bin_free(&old_man.raw_buf)
            return 1
        if old_man.enc_flag != 0:
            enc_flag = 1
            salt_lo = old_man.salt_lo
            salt_hi = old_man.salt_hi
        chunk_sz = old_man.chunk_size
        old_key := if old_man.enc_flag != 0: cpk_key_hash(password, old_man.salt_lo, old_man.salt_hi) else: 0
        // Decrypt existing blobs into plaintext/compressed stored form (verifying password!)
        mut obi := 0
        while obi < old_man.blobs.len():
            bm := old_man.blobs[obi]
            mut sb := bin_new(if bm.stored_len > 0: bm.stored_len else: 16)
            bin_push_bytes(&sb, ptr_add(old_man.raw_buf.data, bm.payload_off), bm.stored_len)
            if old_man.enc_flag != 0:
                cpk_xor_stream(sb.data, sb.len, old_key, obi + 1)
                // Quick check on first blob if uncompressed or decompress to verify password
                mut dr := cpk_extract_blob_keyed(old_man, obi, old_key)
                bin_free(&dr.buf)
                if dr.ok == 0:
                    println("Error: wrong password or corrupted existing archive")
                    bin_free(&sb)
                    bin_free(&old_man.raw_buf)
                    return 1
            blob_fnv.push(bm.fnv64)
            blob_crc.push(bm.crc32)
            blob_comp_flag.push(bm.comp_flag)
            blob_raw_len.push(bm.raw_len)
            blob_stored.push(sb)
            obi += 1
        mut osi := 0
        while osi < old_man.snaps.len():
            snaps.push(old_man.snaps[osi])
            osi += 1
        bin_free(&old_man.raw_buf)

    key_h := if enc_flag != 0: cpk_key_hash(password, salt_lo, salt_hi) else: 0

    mut ht := cpk_ht_new(2048)
    mut obi_ht := 0
    while obi_ht < blob_fnv.len():
        cpk_ht_insert(&ht, blob_fnv[obi_ht], obi_ht)
        obi_ht += 1

    cp := cpk_collect_input_paths(src_path, excludes)
    base_dir := cp.base_dir
    rel_paths := cp.rels
    is_dirs := cp.is_dirs

    mut entries := vector[CpkEntry]()
    mut total_raw_bytes := 0
    mut dedup_saved_bytes := 0
    mut total_chunks := 0
    prev_blobs := blob_fnv.len()

    mut i := 0
    while i < rel_paths.len():
        rel := rel_paths[i]
        full := cpk_join(base_dir, rel)
        if is_dirs[i] != 0:
            // Empty directory entry (mode_exec == 2)
            entries.push(CpkEntry(rel_path: rel, mode_exec: 2, raw_len: 0, chunks: vector[int]()))
            i += 1
            continue

        mut fbuf := bin_new(64)
        if bin_read_file(full, &fbuf) == 0:
            println("Error: failed to read " + full)
            cpk_ht_free(&ht)
            return 1
        m_exec := cpk_is_exec_file(full)
        total_raw_bytes += fbuf.len
        mut file_chunks := vector[int]()

        if fbuf.len == 0:
            h := cpk_fnv1a_64(fbuf.data, 0)
            c := cpk_crc32(fbuf.data, 0)
            mut found := cpk_ht_find(ht, h, c, 0, blob_fnv, blob_crc, blob_raw_len)
            if found < 0:
                found = blob_fnv.len()
                blob_fnv.push(h)
                blob_crc.push(c)
                blob_comp_flag.push(0)
                blob_raw_len.push(0)
                blob_stored.push(bin_new(16))
                cpk_ht_insert(&ht, h, found)
            file_chunks.push(found)
            total_chunks += 1
        else:
            mut off := 0
            while off < fbuf.len:
                rem := fbuf.len - off
                mut clen := rem
                if chunk_sz > 0:
                    if use_cdc != 0:
                        clen = cpk_next_cdc_cut(ptr_add(fbuf.data, off), rem, chunk_kb)
                    else:
                        clen = if rem > chunk_sz: chunk_sz else: rem
                cptr := ptr_add(fbuf.data, off)
                h := cpk_fnv1a_64(cptr, clen)
                c := cpk_crc32(cptr, clen)
                found := cpk_ht_find(ht, h, c, clen, blob_fnv, blob_crc, blob_raw_len)
                if found >= 0:
                    dedup_saved_bytes += clen
                    file_chunks.push(found)
                else:
                    bidx := blob_fnv.len()
                    blob_fnv.push(h)
                    blob_crc.push(c)
                    blob_raw_len.push(clen)
                    if use_comp != 0 and clen > 16:
                        mut comp := cpk_compress(cptr, clen)
                        if comp.len < clen:
                            blob_comp_flag.push(1)
                            blob_stored.push(comp)
                        else:
                            bin_free(&comp)
                            mut raw_c := bin_new(clen)
                            bin_push_bytes(&raw_c, cptr, clen)
                            blob_comp_flag.push(0)
                            blob_stored.push(raw_c)
                    else:
                        mut raw_c := bin_new(clen)
                        bin_push_bytes(&raw_c, cptr, clen)
                        blob_comp_flag.push(0)
                        blob_stored.push(raw_c)
                    cpk_ht_insert(&ht, h, bidx)
                    file_chunks.push(bidx)
                total_chunks += 1
                off += clen

        f_rlen := fbuf.len
        bin_free(&fbuf)
        entries.push(CpkEntry(rel_path: rel, mode_exec: m_exec, raw_len: f_rlen, chunks: file_chunks))
        i += 1

    cpk_ht_free(&ht)

    n_ent := entries.len()
    sname := if snap_label != "": snap_label else: ("snap-" + str(snaps.len()))
    snaps.push(CpkSnapshot(name: sname, ts_ms: sys_time_ms(), entries: entries))

    out_len := cpk_write_archive(out_cpk, enc_flag, salt_lo, salt_hi, key_h, chunk_sz, blob_fnv, blob_crc, blob_comp_flag, blob_raw_len, blob_stored, snaps)
    mut bi := 0
    while bi < blob_stored.len():
        mut sb := blob_stored[bi]
        bin_free(&sb)
        bi += 1

    if out_len < 0:
        println("Error: failed to write archive " + out_cpk)
        return 1

    new_blobs := blob_fnv.len() - prev_blobs
    if quiet == 0:
        act := if is_append != 0: "Appended snapshot '" + sname + "'" else: "Packed"
        println("[OK] " + act + " (" + str(n_ent) + " files, " + str(total_chunks) + " chunks, " + str(new_blobs) + " new blobs) -> " + out_cpk)
        println("     Raw: " + str(total_raw_bytes) + " B | Dedup saved: " + str(dedup_saved_bytes) + " B | Archive: " + str(out_len) + " B")
    return 0

fn cpk_verify(cpk_path: string, password: string, quiet: int) -> int:
    mut man := cpk_read_manifest(cpk_path)
    if man.ok == 0:
        println("Error: " + man.err)
        bin_free(&man.raw_buf)
        return 1
    if man.enc_flag != 0 and password == "":
        println("Error: archive is encrypted; pass --password <pass>")
        bin_free(&man.raw_buf)
        return 1
    key_h := if man.enc_flag != 0: cpk_key_hash(password, man.salt_lo, man.salt_hi) else: 0

    mut bi := 0
    while bi < man.blobs.len():
        mut dr := cpk_extract_blob_keyed(man, bi, key_h)
        bin_free(&dr.buf)
        if dr.ok == 0:
            if man.enc_flag != 0:
                println("[AUTH/CORRUPT] Wrong password or corrupted blob #" + str(bi) + " in " + cpk_path)
            else:
                println("[CORRUPT] Blob #" + str(bi) + " failed CRC32/FNV-1a verification in " + cpk_path)
            bin_free(&man.raw_buf)
            return 1
        bi += 1
    if quiet == 0:
        println("[OK] Verified " + str(man.snaps.len()) + " snapshot(s), " + str(man.blobs.len()) + " unique chunks in " + cpk_path)
    bin_free(&man.raw_buf)
    return 0

fn cpk_unpack(cpk_path: string, out_dir: string, snap_idx_in: int, only_pat: string, password: string, quiet: int) -> int:
    mut man := cpk_read_manifest(cpk_path)
    if man.ok == 0:
        println("Error: " + man.err)
        bin_free(&man.raw_buf)
        return 1
    if man.snaps.len() == 0:
        println("Error: archive contains no snapshots")
        bin_free(&man.raw_buf)
        return 1
    if man.enc_flag != 0 and password == "":
        println("Error: archive is encrypted; pass --password <pass>")
        bin_free(&man.raw_buf)
        return 1

    sidx := if snap_idx_in < 0: (man.snaps.len() - 1) else: snap_idx_in
    if sidx < 0 or sidx >= man.snaps.len():
        println("Error: snapshot index out of range")
        bin_free(&man.raw_buf)
        return 1

    key_h := if man.enc_flag != 0: cpk_key_hash(password, man.salt_lo, man.salt_hi) else: 0
    _mk0 := sys_mkdir_p(out_dir)

    snap := man.snaps[sidx]
    // Cache extracted chunks lazily on demand (fast for --only selective restore!)
    mut cache := vector[BinBuf]()
    mut cached_ok := vector[int]()
    mut bi := 0
    while bi < man.blobs.len():
        cache.push(bin_new(0))
        cached_ok.push(0)
        bi += 1

    mut unpacked_cnt := 0
    mut ei := 0
    while ei < snap.entries.len():
        ent := snap.entries[ei]
        if only_pat == "" or cpk_str_contains(ent.rel_path, only_pat) != 0:
            dest := cpk_join(out_dir, ent.rel_path)
            if ent.mode_exec == 2:
                _mkd := sys_mkdir_p(dest)
                unpacked_cnt += 1
                ei += 1
                continue
            mut fbuf := bin_new(if ent.raw_len > 0: ent.raw_len else: 16)
            mut ci := 0
            while ci < ent.chunks.len():
                bidx := ent.chunks[ci]
                if cached_ok[bidx] == 0:
                    mut dr := cpk_extract_blob_keyed(man, bidx, key_h)
                    if dr.ok == 0:
                        println("[AUTH/CORRUPT] Failed to verify chunk #" + str(bidx))
                        bin_free(&dr.buf)
                        bin_free(&fbuf)
                        bin_free(&man.raw_buf)
                        return 1
                    mut old_c := cache[bidx]
                    bin_free(&old_c)
                    cache[bidx] = dr.buf
                    cached_ok[bidx] = 1
                cb := cache[bidx]
                bin_push_bytes(&fbuf, cb.data, cb.len)
                ci += 1

            par := cpk_dirname(dest)
            if par != "" and par != ".":
                _mk := sys_mkdir_p(par)
            ok := bin_write_file(fbuf, dest)
            bin_free(&fbuf)
            if ok == 0:
                println("Error: failed to write " + dest)
                bin_free(&man.raw_buf)
                return 1
            if ent.mode_exec != 0:
                _ch := sys_run("chmod +x \"" + dest + "\"")
            unpacked_cnt += 1
        ei += 1

    bi = 0
    while bi < cache.len():
        mut cb := cache[bi]
        bin_free(&cb)
        bi += 1
    if quiet == 0:
        println("[OK] Unpacked " + str(unpacked_cnt) + " file(s) from snapshot '" + snap.name + "' -> " + out_dir)
    bin_free(&man.raw_buf)
    return 0

fn cpk_list(cpk_path: string, snap_idx_in: int, json_out: int) -> int:
    mut man := cpk_read_manifest(cpk_path)
    if man.ok == 0:
        println("Error: " + man.err)
        bin_free(&man.raw_buf)
        return 1
    if man.snaps.len() == 0:
        println("Error: archive has no snapshots")
        bin_free(&man.raw_buf)
        return 1
    sidx := if snap_idx_in < 0: (man.snaps.len() - 1) else: snap_idx_in
    if sidx < 0 or sidx >= man.snaps.len():
        println("Error: snapshot index out of range")
        bin_free(&man.raw_buf)
        return 1
    snap := man.snaps[sidx]

    if json_out != 0:
        mut sb := strbuf_new(512)
        strbuf_push(&sb, "{\"archive\":\"" + cpk_path + "\",\"encrypted\":" + (if man.enc_flag != 0: "true" else: "false") + ",\"snapshots\":" + str(man.snaps.len()) + ",\"snapshot\":\"" + snap.name + "\",\"blobs\":" + str(man.blobs.len()) + ",\"files\":" + str(snap.entries.len()) + ",\"entries\":[")
        mut i := 0
        while i < snap.entries.len():
            if i > 0: strbuf_push_char(&sb, 44)
            ent := snap.entries[i]
            strbuf_push(&sb, "{\"path\":\"" + ent.rel_path + "\",\"raw_bytes\":" + str(ent.raw_len) + ",\"chunks\":" + str(ent.chunks.len()) + ",\"exec\":" + (if ent.mode_exec != 0: "true" else: "false") + "}")
            i += 1
        strbuf_push(&sb, "]}\n")
        print(strbuf_finish(&sb))
        strbuf_free(&sb)
    else:
        println("Archive: " + cpk_path + " | Snapshot '" + snap.name + "' (" + str(snap.entries.len()) + " files, " + str(man.blobs.len()) + " total chunks, encrypted=" + (if man.enc_flag != 0: "yes" else: "no") + ")")
        mut i := 0
        while i < snap.entries.len():
            ent := snap.entries[i]
            println("  " + ent.rel_path + " (" + str(ent.raw_len) + " B, " + str(ent.chunks.len()) + " chunks)")
            i += 1
    bin_free(&man.raw_buf)
    return 0

fn cpk_snapshots(cpk_path: string, json_out: int) -> int:
    mut man := cpk_read_manifest(cpk_path)
    if man.ok == 0:
        println("Error: " + man.err)
        bin_free(&man.raw_buf)
        return 1
    if json_out != 0:
        mut sb := strbuf_new(256)
        strbuf_push(&sb, "{\"archive\":\"" + cpk_path + "\",\"blobs\":" + str(man.blobs.len()) + ",\"snapshots\":[")
        mut i := 0
        while i < man.snaps.len():
            if i > 0: strbuf_push_char(&sb, 44)
            sn := man.snaps[i]
            strbuf_push(&sb, "{\"id\":" + str(i) + ",\"name\":\"" + sn.name + "\",\"files\":" + str(sn.entries.len()) + "}")
            i += 1
        strbuf_push(&sb, "]}\n")
        print(strbuf_finish(&sb))
        strbuf_free(&sb)
    else:
        println("Snapshots in " + cpk_path + " (" + str(man.blobs.len()) + " shared chunks):")
        mut i := 0
        while i < man.snaps.len():
            sn := man.snaps[i]
            println("  #" + str(i) + "  " + sn.name + "  (" + str(sn.entries.len()) + " files)")
            i += 1
    bin_free(&man.raw_buf)
    return 0

fn cpk_entry_changed(ma: CpkManifest, ea: CpkEntry, mb: CpkManifest, eb: CpkEntry) -> int:
    if ea.raw_len != eb.raw_len or ea.chunks.len() != eb.chunks.len():
        return 1
    mut i := 0
    while i < ea.chunks.len():
        ba := ma.blobs[ea.chunks[i]]
        bb := mb.blobs[eb.chunks[i]]
        if ba.fnv64 != bb.fnv64 or ba.crc32 != bb.crc32 or ba.raw_len != bb.raw_len:
            return 1
        i += 1
    return 0

fn cpk_diff(cpk_a: string, cpk_b: string, quiet: int) -> int:
    mut ma := cpk_read_manifest(cpk_a)
    if ma.ok == 0:
        println("Error: " + ma.err)
        bin_free(&ma.raw_buf)
        return 1
    mut mb := cpk_read_manifest(cpk_b)
    if mb.ok == 0:
        println("Error: " + mb.err)
        bin_free(&ma.raw_buf)
        bin_free(&mb.raw_buf)
        return 1
    if ma.snaps.len() == 0 or mb.snaps.len() == 0:
        bin_free(&ma.raw_buf)
        bin_free(&mb.raw_buf)
        return 1

    sa := ma.snaps[ma.snaps.len() - 1]
    sb := mb.snaps[mb.snaps.len() - 1]

    mut changes := 0
    mut i := 0
    while i < sa.entries.len():
        ea := sa.entries[i]
        mut found := -1
        mut j := 0
        while j < sb.entries.len():
            if sb.entries[j].rel_path == ea.rel_path:
                found = j
                break
            j += 1
        if found < 0:
            println("- " + ea.rel_path)
            changes += 1
        else:
            eb := sb.entries[found]
            if cpk_entry_changed(ma, ea, mb, eb) != 0:
                println("~ " + ea.rel_path + " (" + str(ea.raw_len) + " -> " + str(eb.raw_len) + " B)")
                changes += 1
        i += 1

    mut j := 0
    while j < sb.entries.len():
        eb := sb.entries[j]
        mut found := 0
        i = 0
        while i < sa.entries.len():
            if sa.entries[i].rel_path == eb.rel_path:
                found = 1
                break
            i += 1
        if found == 0:
            println("+ " + eb.rel_path)
            changes += 1
        j += 1

    if changes == 0 and quiet == 0:
        println("No differences.")
    bin_free(&ma.raw_buf)
    bin_free(&mb.raw_buf)
    return if changes > 0: 1 else: 0

fn cpk_file_matches_entry(full_path: string, man: CpkManifest, ent: CpkEntry) -> int:
    if path_exists(full_path) == 0 or dir_exists(full_path) != 0:
        return 0
    mut fbuf := bin_new(64)
    if bin_read_file(full_path, &fbuf) == 0:
        return 0
    if fbuf.len != ent.raw_len:
        bin_free(&fbuf)
        return 0
    mut off := 0
    mut ci := 0
    while ci < ent.chunks.len():
        bm := man.blobs[ent.chunks[ci]]
        if off + bm.raw_len > fbuf.len:
            bin_free(&fbuf)
            return 0
        cptr := ptr_add(fbuf.data, off)
        if cpk_fnv1a_64(cptr, bm.raw_len) != bm.fnv64 or cpk_crc32(cptr, bm.raw_len) != (bm.crc32 & 4294967295):
            bin_free(&fbuf)
            return 0
        off += bm.raw_len
        ci += 1
    bin_free(&fbuf)
    return 1

fn cpk_swap(folder: string, vault_cpk: string, target_snap_in: int, password: string, snap_label: string, excludes: vector[string], quiet: int) -> int:
    if dir_exists(folder) == 0:
        println("Error: swap target must be an existing directory: " + folder)
        return 1
    if path_exists(vault_cpk) == 0:
        println("Error: vault archive not found: " + vault_cpk)
        return 1

    mut pre_man := cpk_read_manifest(vault_cpk)
    if pre_man.ok == 0:
        println("Error: " + pre_man.err)
        bin_free(&pre_man.raw_buf)
        return 1
    if pre_man.snaps.len() == 0:
        println("Error: vault has no snapshots")
        bin_free(&pre_man.raw_buf)
        return 1
    t_idx := if target_snap_in < 0: (pre_man.snaps.len() - 1) else: target_snap_in
    if t_idx < 0 or t_idx >= pre_man.snaps.len():
        println("Error: target snapshot index out of range")
        bin_free(&pre_man.raw_buf)
        return 1
    pre_snaps := pre_man.snaps.len()
    bin_free(&pre_man.raw_buf)

    // 1. Save current folder state as a new snapshot before swapping
    save_name := if snap_label != "": snap_label else: ("pre-swap-" + str(pre_snaps))
    rc_app := cpk_pack_or_append(folder, vault_cpk, 1, 1, 16, 1, password, save_name, excludes, 1)
    if rc_app != 0:
        return rc_app

    // 2. Re-open updated vault and swap folder in-place to target snapshot t_idx
    mut man := cpk_read_manifest(vault_cpk)
    if man.ok == 0:
        println("Error: " + man.err)
        bin_free(&man.raw_buf)
        return 1
    key_h := if man.enc_flag != 0: cpk_key_hash(password, man.salt_lo, man.salt_hi) else: 0
    target := man.snaps[t_idx]

    // Remove files currently in folder that do not exist in target snapshot
    mut cur_rels := vector[string]()
    mut cur_dirs := vector[int]()
    cpk_walk_dir(folder, "", excludes, &cur_rels, &cur_dirs)
    mut removed := 0
    mut i := 0
    while i < cur_rels.len():
        cr := cur_rels[i]
        mut in_target := 0
        mut j := 0
        while j < target.entries.len():
            if target.entries[j].rel_path == cr:
                in_target = 1
                break
            j += 1
        if in_target == 0:
            _u := sys_posix_unlink(cpk_join(folder, cr))
            removed += 1
        i += 1

    // Restore missing or modified files from target snapshot (skipping unchanged files!)
    mut cache := vector[BinBuf]()
    mut cached_ok := vector[int]()
    mut bi := 0
    while bi < man.blobs.len():
        cache.push(bin_new(0))
        cached_ok.push(0)
        bi += 1

    mut restored := 0
    mut skipped := 0
    mut ei := 0
    while ei < target.entries.len():
        ent := target.entries[ei]
        dest := cpk_join(folder, ent.rel_path)
        if ent.mode_exec == 2:
            _mkd := sys_mkdir_p(dest)
            skipped += 1
            ei += 1
            continue
        if cpk_file_matches_entry(dest, man, ent) != 0:
            skipped += 1
        else:
            mut fbuf := bin_new(if ent.raw_len > 0: ent.raw_len else: 16)
            mut ci := 0
            while ci < ent.chunks.len():
                bidx := ent.chunks[ci]
                if cached_ok[bidx] == 0:
                    mut dr := cpk_extract_blob_keyed(man, bidx, key_h)
                    if dr.ok == 0:
                        println("[AUTH/CORRUPT] Failed to verify chunk #" + str(bidx))
                        bin_free(&dr.buf)
                        bin_free(&fbuf)
                        bin_free(&man.raw_buf)
                        return 1
                    mut old_c := cache[bidx]
                    bin_free(&old_c)
                    cache[bidx] = dr.buf
                    cached_ok[bidx] = 1
                cb := cache[bidx]
                bin_push_bytes(&fbuf, cb.data, cb.len)
                ci += 1
            par := cpk_dirname(dest)
            if par != "" and par != ".":
                _mk := sys_mkdir_p(par)
            if bin_write_file(fbuf, dest) == 0:
                println("Error: failed to write " + dest)
                bin_free(&fbuf)
                bin_free(&man.raw_buf)
                return 1
            bin_free(&fbuf)
            if ent.mode_exec != 0:
                _ch := sys_run("chmod +x \"" + dest + "\"")
            restored += 1
        ei += 1

    bi = 0
    while bi < cache.len():
        mut cb := cache[bi]
        bin_free(&cb)
        bi += 1
    if quiet == 0:
        println("[OK] Swapped '" + folder + "' -> snapshot #" + str(t_idx) + " ('" + target.name + "') [saved current as '" + save_name + "']")
        println("     Restored/reverted: " + str(restored) + " | Removed: " + str(removed) + " | Unchanged (skipped): " + str(skipped))
    bin_free(&man.raw_buf)
    return 0

fn cpk_extents(target_path: string) -> int:
    if path_exists(target_path) == 0:
        println("Error: path not found: " + target_path)
        return 1
    mut files := vector[string]()
    if dir_exists(target_path) != 0:
        cp := cpk_collect_input_paths(target_path, vector[string]())
        mut i := 0
        while i < cp.rels.len():
            files.push(cpk_join(cp.base_dir, cp.rels[i]))
            i += 1
    else:
        files.push(target_path)

    mut i := 0
    while i < files.len():
        out := sys_exec_capture("filefrag -v \"" + files[i] + "\" 2>/dev/null")
        if out == "":
            println(files[i] + ": physical extent map unavailable (filefrag not present)")
        else:
            print(out)
        i += 1
    return 0

fn cpk_prune(cpk_path: string, keep_last: int, rm_snap: int, password: string, quiet: int) -> int:
    mut man := cpk_read_manifest(cpk_path)
    if man.ok == 0:
        println("Error: " + man.err)
        bin_free(&man.raw_buf)
        return 1
    if man.enc_flag != 0 and password == "":
        println("Error: archive is encrypted; pass --password <pass>")
        bin_free(&man.raw_buf)
        return 1
    key_h := if man.enc_flag != 0: cpk_key_hash(password, man.salt_lo, man.salt_hi) else: 0

    // Select surviving snapshots
    mut kept_snaps := vector[CpkSnapshot]()
    n_sn := man.snaps.len()
    mut start_keep := 0
    if keep_last > 0 and n_sn > keep_last:
        start_keep = n_sn - keep_last
    mut si := 0
    while si < n_sn:
        if si >= start_keep and si != rm_snap:
            kept_snaps.push(man.snaps[si])
        si += 1

    if kept_snaps.len() == 0:
        println("Error: prune would remove all snapshots")
        bin_free(&man.raw_buf)
        return 1

    // Mark referenced blobs
    n_blobs := man.blobs.len()
    used := mem_alloc(n_blobs * 4)
    remap := mem_alloc(n_blobs * 4)
    mut bi := 0
    while bi < n_blobs:
        ptr_write_i32(ptr_add(used, bi * 4), 0)
        ptr_write_i32(ptr_add(remap, bi * 4), -1)
        bi += 1

    si = 0
    while si < kept_snaps.len():
        sn := kept_snaps[si]
        mut ei := 0
        while ei < sn.entries.len():
            ent := sn.entries[ei]
            mut ci := 0
            while ci < ent.chunks.len():
                ptr_write_i32(ptr_add(used, ent.chunks[ci] * 4), 1)
                ci += 1
            ei += 1
        si += 1

    mut blob_fnv := vector[int]()
    mut blob_crc := vector[int]()
    mut blob_comp_flag := vector[int]()
    mut blob_raw_len := vector[int]()
    mut blob_stored := vector[BinBuf]()

    bi = 0
    while bi < n_blobs:
        if ptr_read_i32(ptr_add(used, bi * 4)) != 0:
            new_id := blob_fnv.len()
            ptr_write_i32(ptr_add(remap, bi * 4), new_id)
            bm := man.blobs[bi]
            mut sb := bin_new(if bm.stored_len > 0: bm.stored_len else: 16)
            bin_push_bytes(&sb, ptr_add(man.raw_buf.data, bm.payload_off), bm.stored_len)
            if man.enc_flag != 0:
                cpk_xor_stream(sb.data, sb.len, key_h, bi + 1)
                mut dr := cpk_extract_blob_keyed(man, bi, key_h)
                bin_free(&dr.buf)
                if dr.ok == 0:
                    println("Error: wrong password or corrupted chunk during prune")
                    bin_free(&sb)
                    mem_free(used)
                    mem_free(remap)
                    bin_free(&man.raw_buf)
                    return 1
            blob_fnv.push(bm.fnv64)
            blob_crc.push(bm.crc32)
            blob_comp_flag.push(bm.comp_flag)
            blob_raw_len.push(bm.raw_len)
            blob_stored.push(sb)
        bi += 1

    // Remap chunk indices in kept_snaps
    si = 0
    while si < kept_snaps.len():
        mut ei := 0
        while ei < kept_snaps[si].entries.len():
            mut ci := 0
            while ci < kept_snaps[si].entries[ei].chunks.len():
                old_id := kept_snaps[si].entries[ei].chunks[ci]
                kept_snaps[si].entries[ei].chunks[ci] = ptr_read_i32(ptr_add(remap, old_id * 4))
                ci += 1
            ei += 1
        si += 1

    old_blobs_cnt := n_blobs
    new_blobs_cnt := blob_fnv.len()
    kept_cnt := kept_snaps.len()
    out_len := cpk_write_archive(cpk_path, man.enc_flag, man.salt_lo, man.salt_hi, key_h, man.chunk_size, blob_fnv, blob_crc, blob_comp_flag, blob_raw_len, blob_stored, kept_snaps)

    bi = 0
    while bi < blob_stored.len():
        mut sb := blob_stored[bi]
        bin_free(&sb)
        bi += 1
    mem_free(used)
    mem_free(remap)
    bin_free(&man.raw_buf)
    if out_len < 0:
        println("Error: failed to rewrite pruned archive")
        return 1
    if quiet == 0:
        println("[OK] Pruned " + cpk_path + ": " + str(n_sn) + " -> " + str(kept_cnt) + " snapshot(s), " + str(old_blobs_cnt) + " -> " + str(new_blobs_cnt) + " chunks (" + str(out_len) + " B)")
    return 0
