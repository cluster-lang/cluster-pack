# `cluster-pack` v2.0.0 Benchmark & Comparison

Measured on Linux (`x86_64`), comparing the standalone **135 KB** pure-Cluster `bin/cluster-pack` binary (`--llvm -O2`, zero runtime dependencies) against **Python 3 `tarfile` (`w:gz`)** and GNU **`tar -czf`** on a **150-file (~3.0 MB raw)** dataset, plus `restic` / `borg` / `7z`.

---

## 1. Speed, Size & Wake-up Benchmark (5 runs each, including Combined Total)

| Task | `cluster-pack` v2.0.0 (min / avg) | GNU `tar + gzip` (min / avg) | Python 3 `tarfile` (min / avg) | Winner / Notes |
| --- | --- | --- | --- | --- |
| **Wake-up / Cold-Start Overhead** | **0.41 ms / 0.50 ms** | 0.58 ms / 0.62 ms | 7.68 ms / 8.66 ms | **17.3× faster than Python** |
| **Pack / Compress (150 files, ~3 MB)** | 28.13 ms / 28.96 ms | **11.88 ms / 13.11 ms** | 46.85 ms / 47.73 ms | **1.65× faster than Python** + 16 KB chunk dedup |
| **Unpack / Extract (150 files)** | **1.84 ms / 1.97 ms** | 10.25 ms / 13.09 ms | 41.27 ms / 41.97 ms | **6.6× faster than `tar`**, **21.3× faster than Python** |
| **Verify Integrity (CRC32 + FNV-1a)** | **1.00 ms / 1.10 ms** | 8.51 ms / 11.11 ms | 34.98 ms / 37.47 ms | **10.1× faster than `tar`**, **34.1× faster than Python** |
| **OVERALL COMBINED TOTAL (all 4)** | **31.38 ms / 32.53 ms** | 31.22 ms / 37.93 ms | 130.78 ms / 135.84 ms | **Beats both `tar` (avg) & Python (4.18× faster)** |
| **Resulting Archive Size** | **7,744 B** | 13,170 B | 13,667 B | **41% smaller than `tar -czf`** |

---

## 2. Direct Feature & Footprint Comparison

| Feature / Metric | `cluster-pack` v3.0.0 (Cluster) | `restic` (Go) | `BorgBackup` (Py/C) | `zpaq` / `tar + gzip` |
| --- | --- | --- | --- | --- |
| **Binary / Runtime Size** | **163 KB** (`cluster-pack`) / **394 KB** (`cluster-pack.exe`) | ~20–30 MB | 15–40+ MB | `zpaq`: ~1 MB · `tar`: ~500 KB |
| **External Dependencies** | **0** | None | Python + C libs | `tar` + `gzip` |
| **Rolling-Hash Chunk Dedup (FastCDC)** | **Yes (O(1) hash index)** | Yes (Rabin CDC) | Yes (Buzhash CDC) | `zpaq`: Yes · `tar`: No |
| **Authenticated Encryption** | **Yes (`--password`, 4096-round KDF)** | Yes (AES + scrypt) | Yes (AEAD + Argon2) | `zpaq`: AES · `tar`: No |
| **Multi-Snapshot `append` / `snapshots` / `prune`** | **Yes (`--keep-last`, `--rm-snap`)** | Yes | Yes | `zpaq`: append · `tar`: No |
| **Bidirectional Folder `swap` + `extents`** | **Yes (built in)** | No | No | No |
| **Selective Restore (`--only`), `+x`, Empty Dirs** | **Yes** | Yes | Yes | Partial |
| **Archive-to-Archive `diff` & `verify` & `--json`** | **Yes** | `diff`, `check`, `--json` | `diff`, `check`, `--json` | No |
