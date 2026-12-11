# sqpack — Deterministic SquashFS Analysis, Extraction & Repacking Toolkit

**Repository:** <https://github.com/BM120395/sqpack_toolkit>
**Companion tool:** `ubipack` (UBI/NAND firmware) — <https://github.com/BM120395/ubi_toolkit>

---

## Introduction

`sqpack` is a Python toolkit for **SquashFS 4.x firmware images**: deep
read-only **analysis**, metadata-exact **extraction**, deterministic
**repacking** (only changed files are recompressed — everything else is
reused byte-for-byte), and structured **comparison** between two images.

It is built for firmware reversing workflows where **round-trip fidelity
matters**: an untouched extract → repack produces an output **byte-identical**
to the original (verified by `--self-test`).

### Applications

- Decode and inspect vendor rootfs images (superblock layout, inode/dir/
  fragment/id tables, compressor options).
- Extract a filesystem with full metadata preservation (mtime/mode/uid/gid,
  hardlinks, device nodes as root).
- Patch a handful of files and rebuild — without recompressing the rest of
  the image (fast, minimal diff, signature workflows).
- Detect bit-rot / interrupted flashing by comparing against a known-good
  reference image.
- Compare two firmware revisions precisely (metadata AND block content).

### Features

| Area | Capability |
|---|---|
| Analysis | Full superblock decode + region/table layout map + integrity findings + anomaly scan on every `--analyze` |
| Extraction | Metadata-exact: mtime/mode/uid/gid/hardlinks/devices preserved; in-house decoder (dead LZMA-framing variants handled) |
| Repack | Deterministic: only changed files recompressed, unchanged data blocks reused verbatim; identity round-trip self-test |
| Directory workflow | Edit an extracted tree however you like (`--source-dir`) and rebuild in place (`--patch` available in parallel) |
| Diagnostics | Anomaly scan incl. bit-rot detection vs `--reference`; documented case studies (`case_studies/`) |
| Safety | Read-only analysis, bounded decoders, clear errors over silent corruption |

---

## Requirements

| Requirement | Version |
|---|---|
| Python | **3.8+** (core runs on the standard library — no mandatory third-party packages) |
| OS | Linux, macOS, Windows (WSL recommended on Windows) |
| For privileged metadata preservation | root (only to materialize device nodes) |

Optional extras (guarded — required only for images compressed with those
algorithms): `lz4`, `zstandard`. Install via `uv tool install --with lz4
--with zstandard ...` or `pip install .[lz4,zstd]`.

---

## Installation

### Option A — Self-install (no pip / uv / venv needed, recommended)

The toolkit installs itself: copies the package under `--prefix` and writes
a `sqpack` shim, tracked by an uninstall manifest. No pip, no uv, no
virtualenv, no sudo (default prefix `~/.local`).

```sh
# 1. Clone the repo (or download a release tarball and extract it)
git clone https://github.com/BM120395/sqpack_toolkit.git
cd sqpack_toolkit

# 2. Install
python3 -m sqfs_repacker.sqpack --install      # or: ./sqpack.py --install
```

Ensure `~/.local/bin` is on your PATH (usually already the case):

```sh
export PATH="$HOME/.local/bin:$PATH"   # add to your shell rc if needed
```

Other self-management commands (run the same way):

```sh
python3 -m sqfs_repacker.sqpack --uninstall    # remove installed copy
python3 -m sqfs_repacker.sqpack --upgrade      # refresh installed copy from this tree
python3 -m sqfs_repacker.sqpack --clean /path/out ...   # clean generated output dirs
```

### Option B — `uv tool install` (isolated environment)

First install `uv` itself (one-time, pick one method):

```sh
# official installer (Linux / macOS) — installs to ~/.local/bin
curl -LsSf https://astral.sh/uv/install.sh | sh

# or via pip / pipx
pip install uv          # or: pipx install uv

# or via package manager
brew install uv         # macOS (Homebrew)
# winget install astral-sh.uv         # Windows (winget)
```

Verify it's on PATH: `uv --version` (add `~/.local/bin` to PATH if needed).

Then install sqpack — from the cloned tree, a local path, or **directly from
GitHub (no clone needed, always the latest version)**:

```sh
# latest iteration straight from GitHub — version-independent
uv tool install git+https://github.com/BM120395/sqpack_toolkit.git

# or from the cloned repo directory
git clone https://github.com/BM120395/sqpack_toolkit.git
uv tool install ./sqpack_toolkit

# or from an arbitrary local checkout
uv tool install /path/to/sqpack_toolkit

# with optional compressor extras
uv tool install --with lz4 --with zstandard git+https://github.com/BM120395/sqpack_toolkit.git
```

After install, `sqpack` is on PATH via `~/.local/bin/sqpack`.

### Option C — `pipx install`

```sh
# latest iteration straight from GitHub
pipx install git+https://github.com/BM120395/sqpack_toolkit.git

# or from the cloned repo directory
pipx install ./sqpack_toolkit

# optional compressor extras afterwards
pipx inject sqpack lz4 zstandard
```

### Option D — `pip` in a virtual environment

```sh
git clone https://github.com/BM120395/sqpack_toolkit.git
cd sqpack_toolkit

python3 -m venv .venv && . .venv/bin/activate

pip install .                 # from inside the repo
# pip install /path/to/sqpack_toolkit   # from anywhere
# pip install -e .                      # editable (live code changes)
# pip install .[lz4,zstd]               # with optional compressor extras

# no-clone alternative (latest version)
pip install git+https://github.com/BM120395/sqpack_toolkit.git
```

### Option E — Install from the prebuilt distribution files

`dist/` (in the repo or release assets) contains both packaging formats:

```sh
uv tool install ./dist/sqfs_repacker-<version>-py3-none-any.whl   # wheel
pip install     ./dist/sqfs_repacker-<version>-py3-none-any.whl   # wheel
pip install     ./dist/sqfs_repacker-<version>.tar.gz             # sdist
```

### No-install quickstart

Run the top-level launcher directly after cloning (no install needed):

```sh
git clone https://github.com/BM120395/sqpack_toolkit.git
cd sqpack_toolkit
python3 sqpack.py --help
```

### Verify the installation

```sh
sqpack --version                        # prints e.g. "sqpack 1.15.0"
sqpack firmware.squashfs --analyze      # real analysis (+ anomaly scan)
sqpack firmware.squashfs --self-test    # identity round-trip: PASS
python3 -m unittest tests.test_lifecycle -v   # test suite (from the repo root)
```

---

## Usage

General form (one operation per invocation):

```sh
sqpack <image-or-dir> [<output>] <operation> [options]
```

### Operation flags

| Flag | Operation | Purpose |
|---|---|---|
| `-a` / `--analyze` | analyze | Superblock + layout + integrity + anomaly scan (read-only) |
| `-R` / `--reconstruct` | reconstruct | Metadata-exact extraction (preserves mtime/mode/uid/gid/hardlinks/devices) |
| `-r` / `--repack` | repack | Directory-based rebuild (`-d/--source-dir`) and/or file patch (`-p/--patch`) |
| `-c` / `--compare` | compare | Structured diff of two images (superblock, tables, blocks) |
| `--verify` | verify | Round-trip / integrity verification |
| `-t` / `--self-test` | self-test | Extract → repack identity round-trip + lifecycle check |
| `-a ... --compare-reference REF` | anomaly | Bit-rot repair/ack vs known-good reference (`--yes` required to proceed) |

Lifecycle: `--install` / `--uninstall` / `--upgrade` / `--clean PATH ...`

### Key options (short + long)

| Short | Long | Meaning |
|---|---|---|
| `-d DIR` | `--source-dir DIR` | Rebuild from an edited directory tree |
| `-p SPEC` | `--patch SPEC` | Patch individual files into an existing image |
| `-s FILE` | `--source FILE` | Source image (explicit form) |
| `-x DIR` | `--extract DIR` | Extract to directory |
| `-o FILE` | `--output FILE` | Output image path |
| `-C NAME` | `--compression NAME` | `gzip` / `lzma` / `xz` / `auto` |
| `-n DIR` | `--analysis-dir DIR` | Analysis directory layout control |
| `-m FILE` / `-j FILE` | `--manifest` / `--json` | Write manifest / JSON report |
| `-l FILE` / `-k` | `--log` / `--keep-temp` | Log file / keep temp artifacts |
| `-V` | `--verbose` | Increase verbosity (repeatable) |
| `-v` / `-q` | `--version` / `--quiet` | Print version / quiet mode |

Run `sqpack --help` for the full annotated reference.

### Examples

```sh
# 1. Analyze an image (read-only, safe) — includes anomaly scan
sqpack firmware.squashfs --analyze -V

# 2. Extract with full metadata preservation
sqpack firmware.squashfs -R -x rootfs/            # sudo if you need device nodes

# 3. Edit files, then rebuild — only changed files recompressed
sqpack firmware.squashfs -r -d rootfs/ -o patched.squashfs
# shorthand: sqpack patched.squashfs -r -d rootfs/

# 4. Compare two images
sqpack a.squashfs -c b.squashfs

# 5. Verify round-trip fidelity of the whole workflow
sqpack firmware.squashfs --self-test

# 6. Bit-rot analysis against a known-good reference
sqpack suspect.squashfs -a --compare-reference known_good.squashfs --yes

# 7. Lifecycle
sqpack --install ; sqpack --uninstall ; sqpack --upgrade
```

---

## Directory-based Workflow (details)

1. Extract: `sqpack image.squashfs -R -x rootfs/`
2. Edit anything under `rootfs/` — new files, deletions, permissions,
   symlinks, hardlink topology.
3. Rebuild: `sqpack image.squashfs -r -d rootfs/ -o new.squashfs`

Everything is auto-detected at rebuild: added/changed/deleted files,
metadata differences, hardlink topology. Only files whose content actually
changed get recompressed. `--patch` (individual file replacement) can be
combined with `--source-dir` in one invocation.

Notes on fidelity (documented limitations of the format/tools):

- Metadata tables (inode/dir/fragment/id) are **always rebuilt** on any
  change — they store absolute offsets, so any size change cascades. This is
  inherent to SquashFS, not a shortcut.
- `EXTENDED_DIR` (very large listings / xattr'd dirs) is not implemented —
  errors clearly instead of emitting malformed data.
- Export/lookup and xattr tables are not rebuilt on repack (written absent).
- `--source-dir`'s fast path trusts size+mtime as proof of unchanged content
  (deliberate performance trade-off, documented).
- In-house LZMA framing variants (dead-squash / vendor images) are handled by
  bounded auto-detection and remembered per image.

---

## Supported Formats

| Item | Status |
|---|---|
| SquashFS | v4.x (LE primary; BE analyzed where core paths allow) |
| Compression: gzip (zlib) | read + write (no extra deps) |
| Compression: LZMA | read + write, incl. variant block framings |
| Compression: XZ | read + write |
| Compression: LZ4 | read (needs `lz4` optional extra) |
| Compression: ZSTD | read (needs `zstandard` optional extra) |
| Optional tables | fragments, compressor options, xattrs, export/id tables parsed |
| Device / FIFO / socket nodes | Preserved as metadata; materialization needs root |

For images on UBI volumes (raw NAND dumps), use the companion toolkit
`ubipack` first, then run `sqpack` on the extracted `.squashfs` volume.

---

## Project Layout

```
sqpack_toolkit/                       # repository root
├── pyproject.toml                    # setuptools; exposes the `sqpack` console script
├── README.md                         # this file
├── LICENSE
├── sqpack.py                         # standalone launcher (no-install usage)
├── tests/                            # unit tests (unittest)
├── dist/                             # prebuilt wheel + sdist
├── case_studies/                     # worked recovery examples
└── sqfs_repacker/                    # installable package
    ├── __init__.py                   # version + exports
    ├── sqpack.py                     # dispatcher: operations → phases
    ├── cli.py                        # legacy per-phase CLI (still usable)
    ├── analyzer.py, superblock.py    # Phase 1: analysis
    ├── constants.py, layout.py, toolcheck.py
    ├── compressor.py                 # gzip/lzma/xz (+ lz4/zstd optional), framing auto-detect
    ├── metadata_reader.py, inode_structs.py
    ├── inode_parser.py, directory_parser.py
    ├── reconstruct.py                # metadata-exact extraction (Phase 2)
    ├── encoder.py, table_builder.py  # Phase 3: rebuild
    ├── repacker.py, surgical.py      # rebuild engine (--patch + --source-dir)
    ├── compare.py, directory_diff.py # Phase 4: comparison
    ├── sqfs_anomaly.py               # anomaly scan (structural + bit-rot vs --reference)
    ├── pseudo.py, tables.py, tree.py # helpers: pseudo-inject, table layouts, tree assembly
    └── lifecycle.py                  # self-install / uninstall / upgrade / clean
```

## Output Layout (typical)

```
rootfs/                    # extracted tree (-R -x): bin/ etc/ lib/ dev/ ...
firmware_repack.squashfs   # rebuilt image (-r -o)
report.json / report.txt   # analysis output (-a)
manifest.json              # extraction/rebuild manifest (-m)
case_studies/              # reference diagnostics (read-only)
```

---

## License

Standard copyright notice, © 2026 Bharatiy — **All Rights Reserved**.
See `LICENSE` for full terms.
