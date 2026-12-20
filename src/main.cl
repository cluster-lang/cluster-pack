// cluster-pack v2.0.0 - Pure-Cluster Chunked Deduplicating, Encrypted, Multi-Snapshot Backup CLI

import std.fs
import std.strbuf
import std.sysutil
import src.binbuf
import src.lz77
import src.archive

struct PackOptions:
    mode: string       // pack, append, swap, unpack, list, snapshots, verify, diff, prune, extents
    input_path: string
    input_path2: string
    out_path: string
    password: string
    only_pat: string
    snap_name: string
    snap_idx: int
    chunk_kb: int
    use_cdc: int
    keep_last: int
    rm_snap: int
    use_comp: int
    excludes: vector[string]
    json_out: int
    quiet: int
    show_help: int
    show_version: int
    err: string

fn default_pack_options() -> PackOptions:
    return PackOptions(
        mode: "", input_path: "", input_path2: "", out_path: "",
        password: "", only_pat: "", snap_name: "", snap_idx: -1, chunk_kb: 16,
        use_cdc: 1, keep_last: 0, rm_snap: -1,
        use_comp: 1, excludes: vector[string](), json_out: 0, quiet: 0,
        show_help: 0, show_version: 0, err: ""
    )

fn print_usage():
    println("cluster-pack v3.0.0 - Pure-Cluster FastCDC Deduplicating, Encrypted Backup CLI")
    println("")
    println("Usage:")
    println("  cluster-pack pack <dir_or_file> [-o <out.cpk>] [options]")
    println("  cluster-pack append <dir_or_file> -o <existing.cpk> [options]")
    println("  cluster-pack swap <folder> <vault.cpk> [--to N] [--password <pass>]")
    println("  cluster-pack prune <vault.cpk> [--keep-last N | --rm-snap N] [--password <pass>]")
    println("  cluster-pack unpack <archive.cpk> [-o <out_dir>] [--snapshot N] [--only <pat>]")
    println("  cluster-pack snapshots <archive.cpk> [--json]")
    println("  cluster-pack list <archive.cpk> [--snapshot N] [--json]")
    println("  cluster-pack verify <archive.cpk> [--password <pass>]")
    println("  cluster-pack diff <a.cpk> <b.cpk>")
    println("  cluster-pack extents <folder_or_file>")
    println("  cluster-pack                      (interactive wizard)")
    println("")
    println("Options:")
    println("  -o, --out <path>       Output .cpk file (for pack/append) or folder (for unpack)")
    println("  --password <pass>      Encrypt/decrypt & authenticate (4096-round KDF)")
    println("  --only <pattern>       Selective restore: only unpack paths matching pattern")
    println("  --to, --snapshot <N>   Select snapshot index (default: latest)")
    println("  --keep-last <N>        Keep only the latest N snapshots during 'prune'")
    println("  --rm-snap <N>          Remove specific snapshot index N during 'prune'")
    println("  --name <label>         Snapshot label (e.g. 'daily-2026-12-20')")
    println("  --chunk-kb <N>         Avg FastCDC chunk size KB (default: 16, 0 = whole-file)")
    println("  --fixed-chunks         Use fixed-size chunks instead of rolling FastCDC")
    println("  --no-compress          Store chunks uncompressed (dedup + CRC32 only)")
    println("  --exclude <pattern>    Exclude paths containing pattern (repeatable)")
    println("  --json                 Emit JSON output for 'list' and 'snapshots'")
    println("  --quiet                Minimal output")
    println("  --help, --version      Show help or version")

fn pack_parse_int(s: string) -> int:
    mut v := 0
    p := str_cstr(s)
    mut i := 0
    while i < len(s):
        c := ptr_read_u8(ptr_add(p, i)) & 255
        if c >= 48 and c <= 57:
            v = v * 10 + (c - 48)
        i += 1
    return v

fn pack_trim(s: string) -> string:
    n := len(s)
    p := str_cstr(s)
    mut a := 0
    while a < n:
        c := ptr_read_u8(ptr_add(p, a)) & 255
        if c != 32 and c != 9 and c != 10 and c != 13: break
        a += 1
    mut b := n - 1
    while b >= a:
        c := ptr_read_u8(ptr_add(p, b)) & 255
        if c != 32 and c != 9 and c != 10 and c != 13: break
        b -= 1
    if b < a: return ""
    mut sb := strbuf_new(b - a + 2)
    strbuf_push_bytes(&sb, ptr_add(p, a), b - a + 1)
    res := strbuf_finish(&sb)
    strbuf_free(&sb)
    return res

fn pack_read_line() -> string:
    one := mem_alloc(2)
    mut out := ""
    mut done := 0
    while done == 0:
        n := sys_posix_read(0, one, 1)
        if n <= 0:
            done = 1
        else:
            b := ptr_read_u8(one) & 255
            if b == 10:
                done = 1
            elif b != 13:
                out = out + chr(b)
    mem_free(one)
    return out

fn run_interactive_wizard() -> PackOptions:
    mut opt := default_pack_options()
    println("=== cluster-pack Interactive Wizard ===")
    print("Action [pack / append / unpack / snapshots / list / verify / diff]: ")
    opt.mode = pack_trim(pack_read_line())
    if opt.mode == "": opt.mode = "pack"
    print("Input path (folder or .cpk archive): ")
    opt.input_path = pack_trim(pack_read_line())
    if opt.input_path == "":
        opt.err = "no input path provided"
        return opt
    if opt.mode == "diff":
        print("Second .cpk archive: ")
        opt.input_path2 = pack_trim(pack_read_line())
    elif opt.mode == "pack" or opt.mode == "append" or opt.mode == "unpack":
        print("Output path (leave empty for default): ")
        opt.out_path = pack_trim(pack_read_line())
    return opt

fn parse_cli_options() -> PackOptions:
    mut opt := default_pack_options()
    argc := sys_argc()
    mut pos := vector[string]()
    mut i := 0
    while i < argc:
        a := sys_arg(i)
        if a == "--help" or a == "-h":
            opt.show_help = 1
            return opt
        elif a == "--version" or a == "-v":
            opt.show_version = 1
            return opt
        elif a == "-o" or a == "--out":
            i += 1
            if i >= argc:
                opt.err = "missing value for --out"
                return opt
            opt.out_path = sys_arg(i)
        elif a == "--password" or a == "-p":
            i += 1
            if i >= argc:
                opt.err = "missing value for --password"
                return opt
            opt.password = sys_arg(i)
        elif a == "--only":
            i += 1
            if i >= argc:
                opt.err = "missing value for --only"
                return opt
            opt.only_pat = sys_arg(i)
        elif a == "--snapshot" or a == "--to":
            i += 1
            if i >= argc:
                opt.err = "missing value for --snapshot/--to"
                return opt
            opt.snap_idx = pack_parse_int(sys_arg(i))
        elif a == "--name":
            i += 1
            if i >= argc:
                opt.err = "missing value for --name"
                return opt
            opt.snap_name = sys_arg(i)
        elif a == "--chunk-kb":
            i += 1
            if i >= argc:
                opt.err = "missing value for --chunk-kb"
                return opt
            opt.chunk_kb = pack_parse_int(sys_arg(i))
        elif a == "--fixed-chunks":
            opt.use_cdc = 0
        elif a == "--keep-last":
            i += 1
            if i >= argc:
                opt.err = "missing value for --keep-last"
                return opt
            opt.keep_last = pack_parse_int(sys_arg(i))
        elif a == "--rm-snap":
            i += 1
            if i >= argc:
                opt.err = "missing value for --rm-snap"
                return opt
            opt.rm_snap = pack_parse_int(sys_arg(i))
        elif a == "--no-compress":
            opt.use_comp = 0
        elif a == "--exclude":
            i += 1
            if i >= argc:
                opt.err = "missing value for --exclude"
                return opt
            opt.excludes.push(sys_arg(i))
        elif a == "--json":
            opt.json_out = 1
        elif a == "--quiet":
            opt.quiet = 1
        else:
            pos.push(a)
        i += 1

    if pos.len() == 0:
        opt.err = "missing subcommand (pack, append, unpack, snapshots, list, verify, diff)"
        return opt

    cmd := pos[0]
    if cmd == "pack" or cmd == "append" or cmd == "swap" or cmd == "prune" or cmd == "unpack" or cmd == "snapshots" or cmd == "list" or cmd == "verify" or cmd == "diff" or cmd == "extents":
        opt.mode = cmd
        if pos.len() < 2:
            opt.err = "missing input path for '" + cmd + "'"
            return opt
        opt.input_path = pos[1]
        if cmd == "diff" or cmd == "swap":
            if pos.len() < 3:
                opt.err = cmd + " requires two path arguments"
                return opt
            opt.input_path2 = pos[2]
    else:
        opt.mode = "pack"
        opt.input_path = cmd
    return opt

fn main() -> int:
    mut opt := default_pack_options()
    if sys_argc() == 0:
        opt = run_interactive_wizard()
    else:
        opt = parse_cli_options()

    if opt.show_help != 0:
        print_usage()
        return 0
    if opt.show_version != 0:
        println("cluster-pack 3.0.0 (pure Cluster)")
        return 0
    if opt.err != "":
        println("Error: " + opt.err)
        return 1

    if opt.mode == "pack":
        out_cpk := if opt.out_path != "": opt.out_path else: "bundle.cpk"
        return cpk_pack_or_append(opt.input_path, out_cpk, 0, opt.use_comp, opt.chunk_kb, opt.use_cdc, opt.password, opt.snap_name, opt.excludes, opt.quiet)
    elif opt.mode == "append":
        if opt.out_path == "":
            println("Error: append requires -o <existing.cpk>")
            return 1
        return cpk_pack_or_append(opt.input_path, opt.out_path, 1, opt.use_comp, opt.chunk_kb, opt.use_cdc, opt.password, opt.snap_name, opt.excludes, opt.quiet)
    elif opt.mode == "prune":
        return cpk_prune(opt.input_path, opt.keep_last, opt.rm_snap, opt.password, opt.quiet)
    elif opt.mode == "unpack":
        out_dir := if opt.out_path != "": opt.out_path else: "unpacked"
        return cpk_unpack(opt.input_path, out_dir, opt.snap_idx, opt.only_pat, opt.password, opt.quiet)
    elif opt.mode == "snapshots":
        return cpk_snapshots(opt.input_path, opt.json_out)
    elif opt.mode == "list":
        return cpk_list(opt.input_path, opt.snap_idx, opt.json_out)
    elif opt.mode == "verify":
        return cpk_verify(opt.input_path, opt.password, opt.quiet)
    elif opt.mode == "diff":
        return cpk_diff(opt.input_path, opt.input_path2, opt.quiet)
    elif opt.mode == "swap":
        return cpk_swap(opt.input_path, opt.input_path2, opt.snap_idx, opt.password, opt.snap_name, opt.excludes, opt.quiet)
    elif opt.mode == "extents":
        return cpk_extents(opt.input_path)

    println("Error: unknown mode '" + opt.mode + "'")
    return 1
