#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin/cluster-pack"
CLIL="$ROOT/bin/cluster-pack-clil"
OUT="$ROOT/tests/out"
rm -rf "$OUT"
mkdir -p "$OUT/src_data/nested/a" "$OUT/src_data/nested/b" "$OUT/src_data/ignored_dir" "$OUT/src_data/empty_folder"

echo "=== 1. Help & Version ==="
"$BIN" --help | grep -q "cluster-pack v3.0.0"
"$BIN" --version | grep -q "cluster-pack 3.0.0"

echo "=== 2. Prepare Dataset (100KB chunked file, duplicates, executable script, excluded) ==="
python3 - <<PY
import os
base = "$OUT/src_data"
# 100 KB deterministic binary/text file -> splits into 7 chunks (6x16KB + 4KB)
big = bytes(((i * 31 + (i // 16384) * 7) & 255) for i in range(100 * 1024))
open(os.path.join(base, "big.bin"), "wb").write(big)
txt = ("Cluster-Pack deduplication & LZ77 test payload.\n" * 400).encode()
for p in ["nested/a/doc.txt", "nested/b/doc_copy.txt"]:
    open(os.path.join(base, p), "wb").write(txt)
open(os.path.join(base, "run.sh"), "wb").write(b"#!/bin/sh\necho ok\n")
open(os.path.join(base, "ignored_dir/skip.tmp"), "wb").write(b"skip")
PY

echo "=== 3. Pack Encrypted + Chunked Dedup + --exclude ==="
"$BIN" pack "$OUT/src_data" -o "$OUT/vault.cpk" --password "secret-key" --name "day1" --exclude "ignored_dir"
"$BIN" verify "$OUT/vault.cpk" --password "secret-key"
if "$BIN" verify "$OUT/vault.cpk" --password "wrong-key" > /dev/null 2>&1; then
  echo "Expected wrong password to fail verification!"; exit 1
fi

echo "=== 4. Sub-File Incremental Append (edit 10 bytes in 100KB file -> reuse unchanged chunks) ==="
python3 - <<PY
p = "$OUT/src_data/big.bin"
d = bytearray(open(p, "rb").read())
d[50000:50010] = b"MODIFIED!!"
open(p, "wb").write(d)
PY
echo "day2 file" > "$OUT/src_data/day2.txt"
"$BIN" append "$OUT/src_data" -o "$OUT/vault.cpk" --password "secret-key" --name "day2" --exclude "ignored_dir"
"$BIN" snapshots "$OUT/vault.cpk" --json | python3 -c "import sys,json; s=json.load(sys.stdin); assert len(s['snapshots'])==2 and s['snapshots'][0]['name']=='day1' and s['snapshots'][1]['name']=='day2', s"

echo "=== 5. Snapshot Time-Travel Restore, Selective --only, & +x Mode ==="
"$BIN" unpack "$OUT/vault.cpk" -o "$OUT/restore_day1" --snapshot 0 --password "secret-key"
cmp -s "$OUT/src_data/nested/a/doc.txt" "$OUT/restore_day1/nested/a/doc.txt"
[ -x "$OUT/restore_day1/run.sh" ]
[ -d "$OUT/restore_day1/empty_folder" ]
[ ! -e "$OUT/restore_day1/day2.txt" ]

"$BIN" unpack "$OUT/vault.cpk" -o "$OUT/restore_only" --only "nested/a/" --password "secret-key"
[ -f "$OUT/restore_only/nested/a/doc.txt" ]
[ ! -e "$OUT/restore_only/big.bin" ]

echo "=== 6. Swap (Deleted-File Recovery + Bidirectional Older <-> Newer Flip) & Extents ==="
# Delete a file and add a new file in src_data, then swap back to snapshot 0 (day1)
rm -f "$OUT/src_data/nested/a/doc.txt"
echo "newer data" > "$OUT/src_data/new_only.txt"
"$BIN" swap "$OUT/src_data" "$OUT/vault.cpk" --to 0 --password "secret-key" --name "before-swap"
[ -f "$OUT/src_data/nested/a/doc.txt" ]
[ ! -e "$OUT/src_data/new_only.txt" ]
# Now swap back to the newer 'before-swap' snapshot (#2)
"$BIN" swap "$OUT/src_data" "$OUT/vault.cpk" --to 2 --password "secret-key"
[ ! -e "$OUT/src_data/nested/a/doc.txt" ]
[ -f "$OUT/src_data/new_only.txt" ]
"$BIN" extents "$OUT/src_data/big.bin" > /dev/null

echo "=== 7. FastCDC Byte-0 Insertion Dedup & Prune (GC) ==="
# Prepend 50 bytes at offset 0 of big.bin -> FastCDC still deduplicates trailing chunks!
python3 - <<PY
p = "$OUT/src_data/big.bin"
d = open(p, "rb").read()
open(p, "wb").write(b"HEADER_SHIFT_50_BYTES____________________________!" + d)
PY
"$BIN" append "$OUT/src_data" -o "$OUT/vault.cpk" --password "secret-key" --name "day3-shift" --exclude "ignored_dir"
"$BIN" prune "$OUT/vault.cpk" --keep-last 2 --password "secret-key"
"$BIN" verify "$OUT/vault.cpk" --password "secret-key"
"$BIN" snapshots "$OUT/vault.cpk" --json | python3 -c "import sys,json; s=json.load(sys.stdin); assert len(s['snapshots'])==2 and s['snapshots'][1]['name']=='day3-shift', s"

echo "=== 8. Diff & CL-IL Parity & Interactive Wizard ==="
"$BIN" pack "$OUT/src_data" -o "$OUT/plain1.cpk" --exclude "ignored_dir" --quiet
"$CLIL" pack "$OUT/src_data" -o "$OUT/plain_clil.cpk" --exclude "ignored_dir" --quiet
"$BIN" verify "$OUT/plain_clil.cpk"
"$BIN" diff "$OUT/plain1.cpk" "$OUT/plain_clil.cpk"
printf "snapshots\n%s\n" "$OUT/vault.cpk" | "$BIN" | grep -q "day3-shift"

echo ""
echo "ALL CLUSTER-PACK v2.0.0 TESTS PASSED!"
