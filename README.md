# `cluster-pack` v3.0.0

> **Status:** This project is under active development — new features will be continuously added over time, and it is **ready for testing and real-world use**.

A fast, zero-dependency, pure-Cluster **FastCDC Deduplicating, Encrypted, Multi-Snapshot Backup, Prune & Swap CLI** compiled into a single **163 KB** native binary.

---

## Features

- **FastCDC Rolling-Hash Chunk Deduplication (`--chunk-kb 16`):** Uses a Gear rolling hash so even inserting/deleting bytes at offset 0 of a large file still deduplicates trailing chunks; indexed via an **O(1) open-addressing hash table**.
- **Authenticated Encryption (`--password`):** 4,096-round iterated key derivation + salted stream cipher + per-chunk CRC32 & FNV-1a verification.
- **Multi-Snapshot Vaults & Garbage Collection (`append`, `snapshots`, `prune`):** Append named snapshots (`day1`, `day2`, ...) sharing one chunk pool, and run `prune --keep-last N` or `--rm-snap N` to reclaim unreferenced chunks.
- **Instant Folder Swap & Deleted-File Recovery (`swap`):** Automatically saves the folder's current state into the `.cpk` vault and swaps the folder in-place to any older/newer snapshot (skipping unchanged files on NVMe/HDD).
- **Selective Restore & Filesystem Fidelity (`--only`, `+x`, empty dirs):** Restores matching paths, executable bits (`chmod +x`), and empty directories; inspect physical NVMe/HDD disk extents on Linux with `extents`.

---

## Quick Start

```bash
# Build
cl build src/main.cl --llvm -O2 -o bin/cluster-pack

# Pack with FastCDC dedup + encryption
./bin/cluster-pack pack ./project -o vault.cpk --password "my-secret" --name "day1" --exclude ".git"

# Append an incremental snapshot & prune old snapshots
./bin/cluster-pack append ./project -o vault.cpk --password "my-secret" --name "day2"
./bin/cluster-pack prune vault.cpk --keep-last 5 --password "my-secret"

# Swap folder in-place between older & newer snapshots
./bin/cluster-pack swap ./project vault.cpk --to 0 --password "my-secret"

# List snapshots, verify integrity, selectively restore, or inspect disk extents
./bin/cluster-pack snapshots vault.cpk --json
./bin/cluster-pack verify vault.cpk --password "my-secret"
./bin/cluster-pack unpack vault.cpk -o ./restored --only "src/" --password "my-secret"
./bin/cluster-pack extents ./project/big.bin
```

---

## Tests & Benchmarks

Run the full test suite:
```bash
bash tests/run_all.sh
```

See [benchmark.md](benchmark.md) for speed, archive size, wake-up time, and feature comparisons against `restic`, `BorgBackup`, `zpaq`, GNU `tar + gzip`, and Python `tarfile`.

---

## License

Non-Commercial License — see [LICENSE](LICENSE). For commercial licensing, contact `zk-mohammad@proton.me`.
