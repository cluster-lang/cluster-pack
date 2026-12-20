// Fast pure-Cluster FNV-1a 64-bit hash, IEEE CRC32, and LZ77/LZ4-style compressor/decompressor

fn cpk_fnv1a_64(data: ptr, length: int) -> int:
    // FNV-1a 64-bit: offset basis = 14695981039346656037 (signed i64: -3750763034362895579), prime = 1099511628211
    mut h := -3750763034362895579
    mut i := 0
    while i < length:
        b := ptr_read_u8(ptr_add(data, i)) & 255
        h = (h ^ b) * 1099511628211
        i += 1
    return h

fn cpk_crc32(data: ptr, length: int) -> int:
    mut crc := 4294967295
    mut i := 0
    while i < length:
        crc = crc ^ (ptr_read_u8(ptr_add(data, i)) & 255)
        mut k := 0
        while k < 8:
            if (crc & 1) != 0:
                crc = (crc >> 1) ^ 3988292384
            else:
                crc = crc >> 1
            k += 1
        i += 1
    return crc ^ 4294967295

fn cpk_compress(src: ptr, src_len: int) -> BinBuf:
    mut out := bin_new(if src_len > 64: (src_len / 2 + 64) else: 64)
    if src_len == 0: return out

    head := mem_alloc(32768 * 4)
    mut hi := 0
    while hi < 32768:
        ptr_write_i32(ptr_add(head, hi * 4), -1)
        hi += 1

    mut pos := 0
    mut lit_start := 0
    while pos < src_len:
        mut best_len := 0
        mut best_dist := 0
        if pos + 2 < src_len:
            b0 := ptr_read_u8(ptr_add(src, pos)) & 255
            b1 := ptr_read_u8(ptr_add(src, pos + 1)) & 255
            b2 := ptr_read_u8(ptr_add(src, pos + 2)) & 255
            h := ((b0 << 10) ^ (b1 << 5) ^ b2) & 32767
            cand := ptr_read_i32(ptr_add(head, h * 4))
            ptr_write_i32(ptr_add(head, h * 4), pos)
            if cand >= 0 and (pos - cand) >= 1 and (pos - cand) <= 65535:
                max_l := if (src_len - pos) < 130: (src_len - pos) else: 130
                mut ml := 0
                while ml < max_l and ptr_read_u8(ptr_add(src, cand + ml)) == ptr_read_u8(ptr_add(src, pos + ml)):
                    ml += 1
                if ml >= 3:
                    best_len = ml
                    best_dist = pos - cand

        if best_len >= 3:
            // Flush pending literals in chunks of up to 128
            while lit_start < pos:
                chunk := if (pos - lit_start) > 128: 128 else: (pos - lit_start)
                bin_push(&out, chunk - 1)
                bin_push_bytes(&out, ptr_add(src, lit_start), chunk)
                lit_start += chunk
            // Emit match token: 0x80 | (best_len - 3), followed by 2-byte dist LE
            bin_push(&out, 128 | (best_len - 3))
            bin_push(&out, best_dist & 255)
            bin_push(&out, (best_dist >> 8) & 255)
            pos += best_len
            lit_start = pos
        else:
            pos += 1

    while lit_start < src_len:
        chunk := if (src_len - lit_start) > 128: 128 else: (src_len - lit_start)
        bin_push(&out, chunk - 1)
        bin_push_bytes(&out, ptr_add(src, lit_start), chunk)
        lit_start += chunk

    mem_free(head)
    return out

struct DecompRes:
    buf: BinBuf
    ok: int

fn cpk_decompress(src: ptr, src_len: int, raw_len: int) -> DecompRes:
    mut out := bin_new(if raw_len > 0: raw_len else: 16)
    mut pos := 0
    while pos < src_len:
        tok := ptr_read_u8(ptr_add(src, pos)) & 255
        pos += 1
        if (tok & 128) == 0:
            lit_len := tok + 1
            if pos + lit_len > src_len or out.len + lit_len > raw_len:
                return DecompRes(buf: out, ok: 0)
            bin_push_bytes(&out, ptr_add(src, pos), lit_len)
            pos += lit_len
        else:
            if pos + 2 > src_len:
                return DecompRes(buf: out, ok: 0)
            mlen := (tok & 127) + 3
            d0 := ptr_read_u8(ptr_add(src, pos)) & 255
            d1 := ptr_read_u8(ptr_add(src, pos + 1)) & 255
            dist := d0 | (d1 << 8)
            pos += 2
            if dist <= 0 or dist > out.len or out.len + mlen > raw_len:
                return DecompRes(buf: out, ok: 0)
            bin_ensure(&out, mlen)
            mut k := 0
            while k < mlen:
                b := ptr_read_u8(ptr_add(out.data, out.len - dist))
                ptr_write_u8(ptr_add(out.data, out.len), b)
                out.len += 1
                k += 1
    if out.len != raw_len:
        return DecompRes(buf: out, ok: 0)
    return DecompRes(buf: out, ok: 1)

fn cpk_mix64(x: int) -> int:
    mut z := (x ^ (x >> 30)) * (-4658895280553007687)
    z = (z ^ (z >> 27)) * (-7723592293110705685)
    return z ^ (z >> 31)

fn cpk_key_hash(password: string, salt_lo: int, salt_hi: int) -> int:
    mut h := cpk_fnv1a_64(str_cstr(password), len(password)) ^ salt_lo
    mut r := 0
    while r < 4096:
        h = cpk_mix64(h ^ salt_hi ^ r)
        r += 1
    return h

fn cpk_next_cdc_cut(data: ptr, rem_len: int, avg_kb: int) -> int:
    // Gear-hash FastCDC: min = avg/4 (4KB), max = avg*4 (64KB)
    avg := if avg_kb > 0: (avg_kb * 1024) else: 16384
    mut min_sz := avg >> 2
    if min_sz < 1024: min_sz = 1024
    mut max_sz := avg << 2
    if max_sz < 4096: max_sz = 4096
    if rem_len <= min_sz:
        return rem_len
    limit := if rem_len < max_sz: rem_len else: max_sz

    // Power-of-two mask near avg
    mut mask := 1
    while (mask << 1) <= avg:
        mask = (mask << 1) | 1
    // Fast mask = mask >> 1 for normalized Gear distribution
    if mask > 1: mask = mask >> 1

    mut h := 0
    mut i := min_sz
    while i < limit:
        b := ptr_read_u8(ptr_add(data, i)) & 255
        // Deterministic Gear-like 64-bit mixing step per byte
        g := ((b + 1) * (-7046029254386353131)) ^ ((b + 17) * (-4658895280553007687))
        h = (h << 1) + g
        if (h & mask) == 0:
            return i + 1
        i += 1
    return limit

fn cpk_xor_stream(buf: ptr, length: int, key_h: int, nonce: int):
    mut state := cpk_mix64(key_h ^ nonce)
    mut i := 0
    while i + 8 <= length:
        state = cpk_mix64(state + i + 1)
        mut k := 0
        while k < 8:
            b := ptr_read_u8(ptr_add(buf, i + k)) & 255
            kb := (state >> (k * 8)) & 255
            ptr_write_u8(ptr_add(buf, i + k), b ^ kb)
            k += 1
        i += 8
    if i < length:
        state = cpk_mix64(state + i + 1)
        mut k := 0
        while i + k < length:
            b := ptr_read_u8(ptr_add(buf, i + k)) & 255
            kb := (state >> (k * 8)) & 255
            ptr_write_u8(ptr_add(buf, i + k), b ^ kb)
            k += 1
