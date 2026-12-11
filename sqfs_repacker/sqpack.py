"""
sqpack.py (package-internal implementation)
============================================
Unified CLI dispatcher for sqfs-repacker. This is the ONLY file end
users are meant to think about; Phases 1-4 (analyzer.py, reconstruct.py,
repacker.py, compare.py) remain exactly as they were -- this module
calls them, in the right order, and manages the intermediate artifacts
so the user operates in terms of OPERATIONS (analyze / reconstruct /
repack / compare / verify), never phases.

Design note on "automatic phase dependency resolution": --repack and
--verify do NOT need Phase 2's on-disk extraction step at all --
repacker.Repacker already consumes a parsed FilesystemImage/tree
in-memory (that IS Phase 1 + Phase 2's parsing, just not written to
disk as files). So for those two operations, "running Phase 2" means
building the tree in memory, not producing a squashfs-root/ directory
nobody asked for. --reconstruct is the one operation where Phase 2's
disk extraction is the actual deliverable, so it always writes real
files. This is a deliberate efficiency choice, not a shortcut -- see
the NOTES section of --help.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from typing import Dict, List, Optional

from . import analyzer
from . import constants
from . import reconstruct as reconstruct_mod
from . import repacker as repacker_mod
from . import compare as compare_mod
from .directory_diff import DirectoryDiffError
from .tree import FilesystemImage

PROG = "sqpack"
VERSION = "1.15.0"


# =========================================================================
# Help text -- traditional UNIX man-page-style sections, not argparse's
# default two-column dump. Triggered by -h, --help, ?, or no arguments.
# =========================================================================
HELP_TEXT = f"""\
NAME
    {PROG} -- analyze, extract, and repack SquashFS firmware images
    deterministically

SYNOPSIS
    {PROG} [-s SOURCE_IMAGE] DIR [OUTPUT]              (delta mode -- preferred)
    {PROG} IMAGE -a | -R [-x DIR] | -r OUT | -c OTHER | -t | --verify
    {PROG} -h | --help | ?

DESCRIPTION
    One tool, three jobs:

      * LOOK inside a firmware SquashFS image (superblock, tables,
        integrity, per-file tree), extract it fully and faithfully
        (hardlinks, permissions, mtimes), and rebuild it.
      * Edit + rebuild in one pass: apply file patches or an edited
        directory tree and get a new image. Only changed content is
        recompressed; unchanged blocks are copied byte-for-byte, so a
        rebuilt image is byte-identical to the source when nothing
        changed, and its size otherwise tracks the size of the edit.
      * Check your work: compare two images, or run a one-command
        extract/rebuild/compare round-trip to prove the tool handles
        your image.

    Delta mode is the everyday workflow:

        {PROG} IMAGE -R -x squashfs-root     # extract
        # edit anything under squashfs-root/
        {PROG} squashfs-root/ OUT.squashfs   # rebuild -- changes auto-detected

    The source image is remembered in a small .sqpack_meta.json sidecar
    inside the extraction directory, so the final step needs no -s. The
    rebuilt image keeps the source's fragment count and NFS-export
    status; unchanged files reuse the original compressed bytes, and a
    no-op rebuild is byte-identical to the source.

OPERATIONS
    -a, --analyze
        Read-only analysis of IMAGE. Default output: a full decoded
        superblock summary -- file size, sha256, mkfs_time, compression,
        block size, flags, inode/fragment counts, every table offset.
        -V adds the full forensic log (regions, integrity findings,
        inferred build parameters, reproducibility verdict). With
        --reference KNOWN_GOOD, additionally scans for bit rot against
        a known-good copy and can repair it (see ANOMALY SCAN below).

    -R, --reconstruct
        Extract the full file tree to disk (default dir:
        "<image>.extracted", or --extract DIR). Preserves mtime, mode,
        uid/gid, symlinks, hardlinks, and device nodes (device/fifo
        creation needs root; without it they are recorded in the
        sidecar and preserved on rebuild). The extraction doubles as
        the edit tree for delta mode / --source-dir.

    -r, --repack OUTPUT
        Rebuild IMAGE into OUTPUT. What to change, combinable:
          * nothing: identity repack -- OUTPUT is byte-identical to
            IMAGE (a round-trip guarantee, and the base for -C).
          * --patch IN=LOCAL (repeatable): replace named paths.
          * --source-dir DIR: diff DIR against the image and apply
            every added/modified/removed/metadata-changed path.
        If both are given, the directory diff is applied first and
        --patch wins on any path both mention. Only changed content is
        recompressed; everything else, including deduplicated and
        hardlinked content, is reused byte-for-byte.

    -c, --compare OTHER
        Structured diff of IMAGE against OTHER: size, hashes,
        superblock fields, table layout, fragment content, and a
        per-file tree diff. Works on any two images.

    --verify
        Repack (with --patch and/or --source-dir, or identity), then
        compare the result against IMAGE in the same run. Pass
        --output FILE to keep the rebuilt image; otherwise it goes to
        a temp file and is discarded (--keep-temp retains it).

    -t, --self-test
        One-command sanity check: extract IMAGE, rebuild with zero
        edits, confirm byte-identical. Prints PASS or FAIL with size
        and SHA-256; exit 0 on PASS. Answers "does sqpack handle my
        file correctly" in one scriptable step. Also exercises the
        install lifecycle in a temp prefix.

LIFECYCLE
    {PROG} --install [--prefix DIR] [--force]
    {PROG} --uninstall [--prefix DIR] [--yes]
    {PROG} --upgrade [--upgrade-url URL]
    {PROG} --clean PATH... [--yes]

    Self-managed install (stdlib-only, no pip/venv/sudo): --install
    copies the package under the prefix and creates the shim
    <prefix>/bin/{PROG}. --upgrade refetches and reinstalls. --uninstall
    removes a lifecycle-managed install via its manifest. --clean lists
    generated extraction artifacts (<image>.extracted/,
    squashfs-root*/, .sqpack_meta.json) under PATH; add --yes to delete.

OPTIONS
    Input selection
    -s, --source IMAGE
        Source image for delta mode. Unneeded after a {PROG} -R
        extraction (the sidecar remembers it).

    Editing
    -p, --patch [IN_IMAGE_PATH=]LOCAL_FILE
        Replace IN_IMAGE_PATH (inside the image, e.g. /etc/issue) with
        LOCAL_FILE's content. Repeatable. Valid with -r/--verify only.
        Shorthand --patch LOCAL_FILE derives the in-image path by
        stripping a leading extract-dir prefix (squashfs-root/,
        <image>.extracted/, ...) and prepending "/":
            --patch ./squashfs-root/etc/issue   ->  /etc/issue
        When the path also appears in --source-dir's diff, --patch wins.

    -d, --source-dir DIR
        Delta source: diff DIR against IMAGE and apply every difference
        (content, added/removed paths, permissions, ownership, mtime,
        symlink target, device numbers). Hardlink topology is kept:
        unchanged hardlinked pairs still share one stored copy; if only
        one path changed, the inode splits so the unchanged one keeps
        reusing the original bytes. Comparison fast-paths on
        size+mtime+mode and hashes only when that is ambiguous
        (rsync-style quick check). Valid with -r and --verify.
        Note: use a {PROG} -R extraction as DIR -- trees extracted by
        other tools may not preserve mtimes/hardlinks, which shows up
        as spurious metadata-only changes.

    Output
    -x, --extract DIR        Extraction directory (with -R).
    -o, --output FILE        Output path for --verify (with -r it
                             overrides the -r path).
    -C, --compression gzip|lzma|xz|auto
        Write the rebuilt image in a different codec than the source:
        superblock, comp_opts block, and per-block framing are all
        converted. "auto" builds once per writable codec and keeps the
        smallest result (3x build time). Without -C the source codec is
        kept and its compressed blocks are reused verbatim.
        Note: switching codec forces a full re-encode -- verbatim
        block reuse only applies when the output codec matches the
        source.

    Timestamps (with -r / --verify)
    --preserve-timestamp     Keep the source's mkfs_time. (DEFAULT --
                             the flag just states it explicitly.)
    --new-timestamp UNIX_TIME
                             Set a specific mkfs_time.
    --current-timestamp      Stamp the build time instead.

    Diagnostics / artifacts
    -V, --verbose            Full forensic log; with -d, one line per
                             changed path (repeat: -VV).
    --diff-detail [N]        With -V and -d: also list up to N example
                             paths per change category (default 10).
    -q, --quiet              Suppress non-error output.
    -j, --json FILE          Structured JSON report of the operation.
    -l, --log FILE           Full human-readable log to FILE.
    -n, --analysis-dir DIR   Save the analysis report/log into DIR
                             (normally an in-memory intermediate).
    -m, --manifest FILE      Save the parsed tree manifest (JSON; with -R).
    -k, --keep-temp          Keep intermediate/temp files after the run.

    ANOMALY SCAN (with -a)
    --reference IMAGE        Known-good image to compare against for
                             bit-rot detection.
    --dry-run                Report rot only, write no repair.
    --yes                    Apply a repair; writes <image>.fixed.squashfs.
                             Exit 3 on repairable rot without --yes.

    Lifecycle
    --prefix DIR             Install prefix (default ~/.local).
    --force                  Overwrite a non-lifecycle-managed shim.
    --upgrade-url URL        Tarball URL or local path for --upgrade.
    --yes                    Skip interactive confirmation.

    -v, --version            Print version. -h, --help, ?: this help.

EXAMPLES
    # The full edit loop:
    {PROG} firmware.squashfs -R -x root/
        ... edit root/etc/issue, add/remove files ...
    {PROG} root/ patched.squashfs

    # Same, explicit source:
    {PROG} -s firmware.squashfs root/ patched.squashfs

    # Replace two files without an extraction tree:
    {PROG} firmware.squashfs -r patched.squashfs \\
        -p /etc/issue=new_issue.txt -p /etc/shadow=new_shadow.txt

    # Inspect an image:
    {PROG} firmware.squashfs -a
    {PROG} firmware.squashfs -R -m manifest.json

    # Prove the tool round-trips your image byte-identically:
    {PROG} firmware.squashfs -t

    # Edit + rebuild + compare in one step, keep the result:
    {PROG} firmware.squashfs --verify -V -d root/ -o patched.squashfs

    # Diff two arbitrary images:
    {PROG} original.squashfs -c rebuilt.squashfs

    # Re-encode an old LZMA firmware as XZ:
    {PROG} firmware.squashfs -r smaller.squashfs -C xz

    # Bit-rot check against a known-good copy:
    {PROG} firmware.squashfs -a --reference firmware.good.squashfs

EXIT STATUS
    0   success
    1   operation failed (parse error, I/O error, unsupported image,
        --self-test FAIL)
    2   usage error (bad arguments, missing IMAGE/operation)
    3   --analyze: fatal anomaly, or repairable bit rot found without
        --yes (rerun with --yes to repair)

NOTES
    Unchanged content is never re-encoded: byte-identical files reuse
    the original compressed blocks; an in-place edit whose payload ends
    up byte-identical reuses the original compressed fragment; only
    genuinely changed fragments are re-encoded, with parameters matched
    to the source encoder (XZ dictionary from comp_opts when present,
    else the largest dictionary any block declares, capped at
    block_size). Rebuilt size therefore tracks the edit: shrinking
    files shrinks the image; a delta rebuild of an unmodified tree is
    byte-identical.

    Repack/verify keep their parsing in memory; nothing is written to
    disk unless you ask (-n/-m). Extraction always writes real files
    plus the .sqpack_meta.json sidecar -- keep the sidecar, it records
    hardlinks and uncreatable device nodes and costs nothing.

    Developers can still drive the phases directly:
        python3 -m sqfs_repacker.cli analyze|reconstruct|repack|compare
"""


# =========================================================================
# Temp/artifact management
# =========================================================================
class ArtifactManager:
    """Owns any temporary directory/files this run creates, and cleans
    them up on exit unless the user asked to keep them (--keep-temp) or
    gave an explicit persistent path for that artifact."""

    def __init__(self, keep_temp: bool):
        self.keep_temp = keep_temp
        self._tempdir: Optional[str] = None

    def tempdir(self) -> str:
        if self._tempdir is None:
            self._tempdir = tempfile.mkdtemp(prefix="sqpack_")
        return self._tempdir

    def temp_path(self, name: str) -> str:
        return os.path.join(self.tempdir(), name)

    def cleanup(self):
        if self._tempdir and not self.keep_temp and os.path.isdir(self._tempdir):
            shutil.rmtree(self._tempdir, ignore_errors=True)


def _log(args, msg: str, level: str = "info"):
    if args.quiet and level != "error":
        return
    stream = sys.stderr if level == "error" else sys.stdout
    print(msg, file=stream)


def _run_phase1(image: str, args, am: ArtifactManager) -> analyzer.AnalysisReport:
    report = analyzer.analyze(image)
    if args.verbose:
        _log(args, analyzer.format_forensic_log(report))
    if args.analysis_dir:
        os.makedirs(args.analysis_dir, exist_ok=True)
        with open(os.path.join(args.analysis_dir, "analysis.json"), "w") as f:
            f.write(report.to_json())
        with open(os.path.join(args.analysis_dir, "analysis.log"), "w") as f:
            f.write(analyzer.format_forensic_log(report))
    return report


class PatchSyntaxError(ValueError):
    pass


# Common extract-dir prefixes -- when --patch is given without "=", we strip
# any of these leading prefixes from the local path to derive the in-image
# path. Order matters: longest match first.
_EXTRACT_PREFIXES = (
    "squashfs-root-01/",
    "squashfs-root/",
    "squashfs-root",
    "squashfs.extracted/",
    "squashfs.extracted",
    "squashfs-reconstructed/",
    "squashfs-reconstructed",
    "extracted/",
    "extracted",
)


def _derive_in_image_path(local_path: str) -> str:
    """Convert a local file path into the in-image path it would have.

    Used when --patch is given without an explicit IN= prefix, so users
    can say --patch squashfs-root/etc/passwd.bak instead of
    --patch /etc/passwd.bak=squashfs-root/etc/passwd.bak.

    Strips any leading extract-dir prefix (./squashfs-root/, squashfs-root/,
    etc.) and ensures the result starts with '/'.
    """
    p = local_path
    # Strip leading ./
    while p.startswith("./"):
        p = p[2:]
    # Strip leading extract-dir prefix (longest match first)
    for prefix in _EXTRACT_PREFIXES:
        if p.startswith(prefix):
            p = p[len(prefix):]
            break
    # Ensure leading /
    if not p.startswith("/"):
        p = "/" + p
    return p


def _build_patches(patch_args: Optional[List[str]]) -> Dict[str, bytes]:
    patches: Dict[str, bytes] = {}
    for pair in (patch_args or []):
        if "=" in pair:
            in_path, local_path = pair.split("=", 1)
        else:
            # Bare local-path form: --patch PATH/TO/FILE
            # Auto-derive the in-image path by stripping common extract-dir
            # prefixes (squashfs-root/, <image>.extracted/, etc.).
            local_path = pair
            in_path = _derive_in_image_path(local_path)
        with open(local_path, "rb") as f:
            patches[in_path] = f.read()
    return patches


# =========================================================================
# Operations
# =========================================================================
def op_analyze(image: str, args, am: ArtifactManager) -> int:
    report = _run_phase1(image, args, am)
    if not args.verbose:
        _log(args, analyzer.format_summary(report))

    # Anomaly scan (v1.13.0): SQANOM-2 always; SQANOM-1 when --reference
    # given. Repairable bit rot fail-fasts (exit 3) with a rerun hint
    # unless --yes; --yes applies the repair and writes <image>.fixed.bin.
    from . import sqfs_anomaly
    ref_name = getattr(args, "reference", None)
    ref_bytes = None
    if ref_name:
        from pathlib import Path as _P
        ref_path = _P(ref_name).expanduser().resolve()
        if not ref_path.is_file():
            print(f"{PROG}: reference image not found: {ref_path}",
                  file=sys.stderr)
            return 2
        ref_bytes = ref_path.read_bytes()
    data = open(image, "rb").read()
    findings, repaired = sqfs_anomaly.scan_image(
        data, reference=ref_bytes, auto_yes=bool(args.yes),
        dry_run=bool(getattr(args, "dry_run", False)))
    for f in findings:
        _log(args, f"[ANOMALY] {f}")
    repairable = any("BIT ROT [repairable]" in f for f in findings)
    fatal = any("[fatal]" in f for f in findings)
    if repaired is not None and not getattr(args, "dry_run", False):
        out_path = image + ".fixed.squashfs"
        with open(out_path, "wb") as f:
            f.write(repaired)
        _log(args, f"[ANOMALY] repaired image written: {out_path}")
    if repairable and not args.yes:
        print(f"{PROG}: repairable bit rot detected vs reference -- "
              f"re-run with --yes to apply the repair "
              f"(dry-run report: add --dry-run)", file=sys.stderr)
        return 3
    if fatal:
        return 3
    if args.json:
        with open(args.json, "w") as f:
            f.write(report.to_json())
    if args.log:
        with open(args.log, "w") as f:
            f.write(analyzer.format_forensic_log(report))
    return 0


def op_reconstruct(image: str, args, am: ArtifactManager) -> int:
    _run_phase1(image, args, am)  # validate + optional --analysis-dir artifact

    extract_dir = args.extract or (os.path.basename(image) + ".extracted")
    recover = bool(getattr(args, "recover", False))
    report = reconstruct_mod.reconstruct(image, extract_dir=extract_dir, write_files=True)

    notes = _fs_notes(image)
    if args.verbose:
        _log(args, reconstruct_mod.format_forensic_log(report))
    else:
        _log(args, f"extracted {report.files_extracted} file(s) to {extract_dir} "
                    f"({len(report.files_failed)} failure(s))")
    if notes:
        _log(args, f"{len(notes)} metadata block(s) recovered by tolerant re-read:")
        for n in notes[:20]:
            _log(args, f"  note: {n}")

    if args.manifest:
        with open(args.manifest, "w") as f:
            f.write(report.to_json())
    if args.json:
        with open(args.json, "w") as f:
            data = json.loads(report.to_json())
            data["metadata_notes"] = notes
            json.dump(data, f, indent=2)
    if args.log:
        with open(args.log, "w") as f:
            f.write(reconstruct_mod.format_forensic_log(report))

    # Graceful fallback: extraction that produced files is a success even
    # if some files could not be read -- only report failure when nothing
    # usable came out (or when the user demanded strictness with --recover).
    if report.files_failed:
        if report.files_extracted == 0:
            return 1
        if recover:
            return 1
        _log(args, "note: partial extraction tolerated (use --recover to fail hard)",
             level="error")
    return 0


def _do_repack(image: str, output: str, patches: Dict[str, bytes], source_dir: Optional[str],
                args, am: ArtifactManager) -> "repacker_mod.RepackStats":
    _run_phase1(image, args, am)  # Phase 1 diagnostics / optional --analysis-dir artifact

    fs = FilesystemImage(image)   # Phase 1 (superblock) + Phase 2 (tree), in memory
    fs.build_tree()

    if args.manifest:
        # The user explicitly asked for the Phase 2 manifest even though
        # repack doesn't need it internally -- produce it via reconstruct's
        # manifest builder without writing any file content to disk.
        root = fs.root
        with open(args.manifest, "w") as f:
            json.dump(root.to_manifest_dict(), f, indent=2)

    output_compression = getattr(args, "compression", None)

    if getattr(args, "current_timestamp", False):
        mkfs_time = None
    elif getattr(args, "new_timestamp", None) is not None:
        mkfs_time = args.new_timestamp
    else:
        mkfs_time = "preserve"  # default

    # --- Option A: --compression auto ---------------------------------
    # Try every codec, keep whichever produces the smallest rebuilt image.
    # SquashFS can only name ONE codec per image (in the superblock), so
    # even with auto we have to commit to a single codec -- but we get to
    # pick it based on actual compression results, not a heuristic.
    #
    # Implementation: run Repacker.build() once per codec, measure the
    # resulting byte length, keep the smallest. Costs ~3x build time but
    # zero changes to Repacker itself (which stays codec-agnostic).
    #
    # Only writable codecs are tried (gzip, lzma, xz). lz4, lzo, zstd
    # are accepted by --compression for clarity but raise a clear
    # error if actually attempted; skipping them here means -C auto
    # never crashes even if the user is on a build without those
    # encoders.
    if output_compression == "auto":
        writable = ("gzip", "lzma", "xz")
        # Detect source codec via the superblock (already parsed in fs).
        # When the source's codec matches a trial codec, identity bytes
        # are provably optimal (no re-encoding can beat the original for
        # the same codec) AND we avoid triggering known cross-codec bugs
        # like the legacy-LZMA end-marker mismatch.
        source_codec_id = getattr(getattr(fs, "sb", None), "compression", None)
        source_codec_name = None
        if source_codec_id is not None:
            for n, cid in constants.COMPRESSION_NAMES.items():
                if cid == source_codec_id and n in ("gzip", "lzma", "xz"):
                    source_codec_name = n
                    break
        best_bytes = None
        best_codec = None
        best_stats = None
        all_results = []  # (codec, size_or_None, error_str_or_None, stats)
        for trial_codec in writable:
            # Identity shortcut is only valid when there are no user
            # modifications to apply. If source_dir was provided the user
            # expects their changes to be reflected in EVERY codec trial,
            # so we must run the full Repacker.build() even when trial
            # codec matches source — otherwise modifications are silently
            # dropped from the winning output.
            if trial_codec == source_codec_name and not source_dir:
                # Identity is provably optimal AND avoids triggering the
                # legacy-LZMA end-marker bug when the source is LZMA.
                trial_bytes = fs.data
                trial_stats = repacker_mod.RepackStats(mode="identity")
                trial_stats.new_size = len(trial_bytes)
                trial_stats.original_size = len(trial_bytes)
                trial_stats.source_dir = source_dir
                trial_size = len(trial_bytes)
                trial_err = None
                all_results.append((trial_codec, trial_size, trial_err, trial_stats))
                if best_bytes is None or len(trial_bytes) < len(best_bytes):
                    best_bytes = trial_bytes
                    best_codec = trial_codec
                    best_stats = trial_stats
                continue
            rp = repacker_mod.Repacker(fs, output_compression=trial_codec)
            try:
                trial_bytes, trial_stats = rp.build(
                    patches or None, source_dir=source_dir, mkfs_time=mkfs_time,
                )
                trial_size = len(trial_bytes)
                trial_err = None
            except Exception as e:
                # A codec can fail (e.g. LZMA end-marker bug on already-XZ
                # source). Record the error and continue with next codec.
                trial_bytes = None
                trial_size = None
                trial_stats = None
                trial_err = str(e)
            all_results.append((trial_codec, trial_size, trial_err, trial_stats))
            if trial_bytes is not None and (best_bytes is None or len(trial_bytes) < len(best_bytes)):
                best_bytes = trial_bytes
                best_codec = trial_codec
                best_stats = trial_stats
        if best_bytes is None:
            err_lines = [f"  {c}: {err}" for c, _, err, _ in all_results]
            raise RuntimeError(
                f"--compression auto: every candidate codec failed.\n"
                + "\n".join(err_lines)
            )
        # Stash the auto-pick decision on the returned stats object so
        # downstream logging/printing can show "auto chose: lzma".
        if best_stats is not None and hasattr(best_stats, "auto_codec_results"):
            best_stats.auto_codec_results = all_results
            best_stats.auto_codec_winner = best_codec
        if not getattr(args, "quiet", False):
            print(f"[--compression auto] tried {len(writable)} codecs:",
                  file=sys.stderr)
            for trial_codec, trial_size, trial_err, _ in all_results:
                if trial_size is not None:
                    marker = " <- winner" if trial_codec == best_codec else ""
                    print(f"    {trial_codec:6s} -> {trial_size:>10d} bytes{marker}",
                          file=sys.stderr)
                else:
                    print(f"    {trial_codec:6s} -> FAILED ({trial_err[:60]}...)",
                          file=sys.stderr)
        with open(output, "wb") as f:
            f.write(best_bytes)
        return best_stats
    # ------------------------------------------------------------------

    rp = repacker_mod.Repacker(fs, output_compression=output_compression)
    new_bytes, stats = rp.build(patches or None, source_dir=source_dir, mkfs_time=mkfs_time)
    with open(output, "wb") as f:
        f.write(new_bytes)
    return stats


def _log_directory_diff(args, stats: "repacker_mod.RepackStats") -> None:
    """--source-dir verbose logging: one line per non-unchanged path, as
    'STATUS  /path' -- UNCHANGED/MODIFIED/ADDED/REMOVED/METADATA_ONLY.
    With --diff-detail [N], also prints up to N entries per status
    category (including a UNCHANGED sample) with their specific
    metadata_changes, so it's obvious exactly what was detected and why
    -- not just a count."""
    if stats.directory_diff and getattr(args, "diff_detail", None) is not None:
        n = args.diff_detail
        d = stats.directory_diff
        detail = d.get("entries_detail", {})
        by_status: Dict[str, List[str]] = {}
        for path, info in detail.items():
            by_status.setdefault(info["status"], []).append(path)
        for status in ("MODIFIED", "ADDED", "REMOVED", "METADATA_ONLY", "TYPE_CHANGED"):
            paths = sorted(by_status.get(status, []))
            if not paths:
                continue
            _log(args, f"-- {status} ({len(paths)} total, showing up to {n}) --")
            for path in paths[:n]:
                changes = detail.get(path, {}).get("metadata_changes", {})
                _log(args, f"  {path}" + (f"  {changes}" if changes else ""))
        unchanged_sample = d.get("unchanged_files", [])[:n]
        if unchanged_sample:
            _log(args, f"-- UNCHANGED ({d.get('unchanged_count', 0)} total, showing up to {n}) --")
            for path in unchanged_sample:
                _log(args, f"  {path}")
        return

    if not args.verbose or not stats.directory_diff:
        return
    d = stats.directory_diff
    for status_key, label in (("modified_files", "MODIFIED"), ("added_files", "ADDED"),
                               ("removed_files", "REMOVED"), ("metadata_only_changes", "METADATA_ONLY"),
                               ("changed_symlinks", "MODIFIED"), ("changed_devices", "MODIFIED"),
                               ("changed_fifos", "MODIFIED"), ("changed_sockets", "MODIFIED"),
                               ("changed_directories", "MODIFIED"), ("type_changed", "TYPE_CHANGED")):
        for path in d.get(status_key, []):
            _log(args, f"{label:<14}{path}")


def op_repack(image: str, args, am: ArtifactManager) -> int:
    patches = _build_patches(args.patch)
    stats = _do_repack(image, args.repack, patches, args.source_dir, args, am)

    _log_directory_diff(args, stats)
    log_text = repacker_mod.format_forensic_log(stats, image, args.repack)
    if args.verbose:
        _log(args, log_text)
    else:
        _log(args, f"{stats.mode}: {stats.files_reused_verbatim} reused, "
                    f"{stats.files_recompressed} recompressed -> {args.repack} "
                    f"({stats.new_size} bytes, {stats.new_size - stats.original_size:+d})")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(stats.to_dict(), f, indent=2)
    if args.log:
        with open(args.log, "w") as f:
            f.write(log_text)
    return 0


def op_compare(image: str, args, am: ArtifactManager) -> int:
    report = compare_mod.compare(image, args.compare)
    log_text = compare_mod.format_forensic_log(report)
    if args.verbose:
        _log(args, log_text)
    else:
        for line in report.summary:
            _log(args, f"* {line}")

    if args.json:
        with open(args.json, "w") as f:
            f.write(report.to_json())
    if args.log:
        with open(args.log, "w") as f:
            f.write(log_text)
    return 0


def op_self_test(image: str, args, am: ArtifactManager) -> int:
    """Hardening: a one-command round-trip check anyone can run against
    their own image. Extracts, rebuilds from that extraction with zero
    edits, and compares against the original -- if this tool works
    correctly on THIS image, the result is always byte-identical. This
    exists so "does sqpack actually work on my file" has a single,
    unambiguous, scriptable answer instead of a multi-step manual check.

    Every step reports its own outcome and is individually guarded: a
    failure in one step is described in place and the remaining steps
    still run, so a single run always yields a complete, scriptable
    diagnosis instead of a raw traceback at step [1/3]."""
    import hashlib
    extract_dir = am.temp_path("self_test_extracted")
    output = am.temp_path("self_test_rebuilt.squashfs")

    steps = []          # (name, ok, detail) -- one per step, always 3 entries
    fatal_first = False

    # -- step 1/3: parse + extract ------------------------------------
    _log(args, f"[1/3] --reconstruct {image} -> {extract_dir}")
    recon_report = None
    try:
        recon_report = reconstruct_mod.reconstruct(image, extract_dir=extract_dir, write_files=True)
        n_fail = len(recon_report.files_failed)
        notes = _fs_notes(image)
        if n_fail:
            detail = f"{recon_report.files_extracted} file(s) extracted, {n_fail} failed"
            _log(args, f"[1/3] PARTIAL: {detail}", level="error")
            steps.append(("reconstruct", False, detail))
        else:
            detail = f"{recon_report.files_extracted} file(s) extracted"
            if notes:
                detail += f", {len(notes)} metadata repair(s) applied"
            _log(args, f"[1/3] OK: {detail}")
            steps.append(("reconstruct", True, detail))
        if notes:
            for n in notes[:10]:
                _log(args, f"      note: {n}")
    except Exception as e:
        detail = f"{type(e).__name__}: {e}"
        _log(args, f"[1/3] FAIL: reconstruct could not parse this image -- {detail}", level="error")
        steps.append(("reconstruct", False, detail))
        fatal_first = True      # steps 2 and 3 both need a parsed tree

    # -- step 2/3: rebuild from that extraction, no edits -------------
    identical = None
    stats = None
    original_bytes = None
    new_bytes = None
    with open(image, "rb") as f:
        original_bytes = f.read()
    original_sha = hashlib.sha256(original_bytes).hexdigest()

    if fatal_first:
        _log(args, f"[2/3] SKIP: rebuild needs a successful [1/3]")
        steps.append(("repack", False, "skipped (step 1 failed)"))
        _log(args, f"[3/3] SKIP: comparison needs a successful [2/3]")
        steps.append(("compare", False, "skipped (step 2 skipped)"))
    else:
        _log(args, f"[2/3] --repack (from that extraction, no edits) -> {output}")
        try:
            fs = FilesystemImage(image)
            fs.build_tree()
            rp = repacker_mod.Repacker(fs, output_compression=getattr(args, "compression", None))
            new_bytes, stats = rp.build(source_dir=extract_dir)
            with open(output, "wb") as f:
                f.write(new_bytes)
            _log(args, f"[2/3] OK: rebuilt {len(new_bytes)} bytes")
            steps.append(("repack", True, f"rebuilt {len(new_bytes)} bytes"))
        except Exception as e:
            detail = f"{type(e).__name__}: {e}"
            _log(args, f"[2/3] FAIL: rebuild failed -- {detail}", level="error")
            steps.append(("repack", False, detail))

        # -- step 3/3: compare ----------------------------------------
        _log(args, f"[3/3] comparing rebuilt output against {image}")
        if new_bytes is None:
            steps.append(("compare", False, "skipped (step 2 failed)"))
        else:
            rebuilt_sha = hashlib.sha256(new_bytes).hexdigest()
            identical = original_bytes == new_bytes
            if identical:
                detail = f"byte-identical (size={len(original_bytes)}, sha256={original_sha[:16]}...)"
                _log(args, f"[3/3] PASS: round-trip is {detail}")
                steps.append(("compare", True, detail))
            else:
                detail = (f"NOT byte-identical (original {len(original_bytes)} B / {original_sha[:16]}... "
                          f"vs rebuilt {len(new_bytes)} B / {rebuilt_sha[:16]}...)")
                _log(args, f"[3/3] FAIL: round-trip is {detail}", level="error")
                steps.append(("compare", False, detail))
                if stats and stats.directory_diff:
                    _log(args, f"  directory diff counts: "
                                f"{ {k: v for k, v in stats.directory_diff.items() if k.endswith('_count')} }",
                         level="error")

    result = {
        "image": os.path.abspath(image),
        "original_size": len(original_bytes) if original_bytes is not None else None,
        "rebuilt_size": len(new_bytes) if new_bytes is not None else None,
        "original_sha256": original_sha,
        "rebuilt_sha256": hashlib.sha256(new_bytes).hexdigest() if new_bytes is not None else None,
        "byte_identical": identical,
        "steps": [{"step": n, "ok": ok, "detail": d} for n, ok, d in steps],
        "notes": _fs_notes(image),
        "directory_diff_counts": (stats.directory_diff and {
            k: v for k, v in stats.directory_diff.items()
            if k.endswith("_count")
        }) if stats else None,
        "repack_mode": stats.mode if stats else None,
    }

    # Unambiguous one-line verdict for scripts/greps.
    n_fail = sum(1 for _n, ok, _d in steps if not ok)
    _log(args, "SELF-TEST %s (%d/3 step(s) OK)" % ("PASS" if n_fail == 0 else "FAIL", 3 - n_fail))

    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=2)
    if args.log:
        with open(args.log, "w") as f:
            lines = ["self-test report (%s)" % result["image"]]
            for n, ok, d in steps:
                lines.append("  [%s] %s: %s" % ("OK" if ok else "FAIL", n, d))
            for nt in result["notes"]:
                lines.append("  note: %s" % nt)
            if stats:
                lines.append(repacker_mod.format_forensic_log(stats, image, output))
            f.write("\n".join(lines) + "\n")

    # Lifecycle round-trip (v1.13.0): temp prefix only, never touches ~/.local
    lifecycle_ok = True
    try:
        from . import lifecycle
        _ok, _msg = lifecycle.self_test_roundtrip()
        _log(args, "lifecycle round-trip: %s (%s)" % ("OK" if _ok else "FAIL", _msg))
        lifecycle_ok = _ok
    except Exception as e:
        _log(args, "lifecycle round-trip: FAIL (%s)" % e, level="error")
        lifecycle_ok = False

    return 0 if (n_fail == 0 and lifecycle_ok) else 1


def _fs_notes(image: str) -> list:
    """Metadata-repair notes recorded while parsing `image` (empty for a
    clean image). Used to surface tolerated damage in reports."""
    try:
        fs = FilesystemImage(image)
        return list(getattr(fs.reader, "notes", []))
    except Exception:
        return []


def op_verify(image: str, args, am: ArtifactManager) -> int:
    patches = _build_patches(args.patch)
    output = args.output or am.temp_path("verify_output.squashfs")

    stats = _do_repack(image, output, patches, args.source_dir, args, am)
    _log_directory_diff(args, stats)
    if args.verbose:
        _log(args, repacker_mod.format_forensic_log(stats, image, output))

    report = compare_mod.compare(image, output)
    log_text = compare_mod.format_forensic_log(report)
    if args.verbose:
        _log(args, log_text)
    else:
        for line in report.summary:
            _log(args, f"* {line}")

    if args.json:
        with open(args.json, "w") as f:
            f.write(report.to_json())
    if args.log:
        with open(args.log, "w") as f:
            f.write(log_text)

    if args.output:
        _log(args, f"rebuilt image saved to {args.output}")
    elif args.keep_temp:
        _log(args, f"rebuilt image kept at {output}")

    return 0


# =========================================================================
# Argument parsing
# =========================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, add_help=False)
    p.add_argument("image", nargs="?", help=argparse.SUPPRESS)
    p.add_argument("positional_output", nargs="?", help=argparse.SUPPRESS)

    # Operations -- every op gets a short alias
    ops = p.add_mutually_exclusive_group()
    ops.add_argument("-a", "--analyze", action="store_true")
    ops.add_argument("-R", "--reconstruct", action="store_true")
    ops.add_argument("-r", "--repack", metavar="OUTPUT")
    ops.add_argument("-c", "--compare", metavar="OTHER")
    ops.add_argument("--verify", action="store_true")
    ops.add_argument("-t", "--self-test", action="store_true", dest="self_test")

    # Lifecycle (v1.13.0): self-managed install/uninstall/upgrade/clean
    ops.add_argument("--install", action="store_true", dest="install",
                     help="Install/upgrade this tool under --prefix "
                          "(default ~/.local): package copy + shim in "
                          "<prefix>/bin + uninstall manifest")
    ops.add_argument("--uninstall", action="store_true", dest="uninstall",
                     help="Remove a lifecycle install (manifest-driven; "
                          "cleans the shim from <prefix>/bin)")
    ops.add_argument("--upgrade", action="store_true", dest="upgrade",
                     help="Fetch the latest toolkit tarball from the "
                          "repository and reinstall it")
    ops.add_argument("--clean", nargs="+", metavar="PATH", dest="clean",
                     help="List (dry-run) generated extraction artifacts "
                          "under PATH (<image>.extracted/, squashfs-root*/, "
                          ".sqpack_meta.json); --yes applies")
    ops.add_argument("--recover", action="store_true", dest="recover",
                     help="Fail hard (exit 1) if --reconstruct could not read "
                          "every file. Default is graceful: an image that "
                          "yields files with a few unreadable ones and "
                          "tolerated metadata damage still exits 0")

    # Patch / source-dir / source image
    p.add_argument("-p", "--patch", action="append", metavar="[IN=]LOCAL")
    p.add_argument("-d", "--source-dir", metavar="DIR", dest="source_dir")
    p.add_argument("-s", "--source", metavar="IMAGE", dest="source_image",
                   help="source image for delta mode (auto-detected from "
                        "sidecar or sibling if omitted)")

    # Output / extraction
    p.add_argument("-x", "--extract", metavar="DIR")
    p.add_argument("-o", "--output", metavar="FILE")
    p.add_argument("-k", "--keep-temp", action="store_true", dest="keep_temp")
    p.add_argument("-n", "--analysis-dir", metavar="DIR", dest="analysis_dir")
    p.add_argument("-m", "--manifest", metavar="FILE")
    p.add_argument("-j", "--json", metavar="FILE")
    p.add_argument("-l", "--log", metavar="FILE")

    # Timestamp
    ts_group = p.add_mutually_exclusive_group()
    ts_group.add_argument("--preserve-timestamp", action="store_true", dest="preserve_timestamp")
    ts_group.add_argument("--new-timestamp", type=int, metavar="UNIX_TIME", dest="new_timestamp")
    ts_group.add_argument("--current-timestamp", action="store_true", dest="current_timestamp")

    # Output codec (forces repack to write a different compression than the source).
    # Default (no flag) preserves the original compression, byte-identical.
    # Special value "auto" runs the build three times (once per codec)
    # and keeps whichever produces the smallest output. Implemented in
    # the CLI layer (_run_repack) -- Repacker itself stays codec-agnostic.
    p.add_argument("-C", "--compression", metavar="ALGO", dest="compression",
                   choices=sorted(list(constants.COMPRESSION_NAMES.keys()) + ["auto"]),
                   help="Force output codec: gzip|lzma|xz|auto. Without this "
                        "flag, the output uses the same codec as the source "
                        "(byte-identical round-trip). 'auto' tries every "
                        "supported codec, keeps whichever produces the "
                        "smallest rebuilt image (3x build time). When a "
                        "specific codec is given, the matching comp_opts "
                        "block is regenerated and the COMPRESSOR_OPTIONS "
                        "flag is realigned automatically.")

    # Anomaly scan (v1.13.0)
    p.add_argument("--reference", metavar="IMAGE", dest="reference",
                   help="Analyze: known-good image for bit-rot detection/"
                        "repair (SQANOM-1); repairable rot fail-fasts with "
                        "exit 3 unless --yes")
    p.add_argument("--dry-run", action="store_true",
                   help="Analyze with --reference: report only, write no "
                        "repaired image")

    # Logging / misc
    p.add_argument("--yes", action="store_true",
                   help="Lifecycle/uninstall: skip interactive confirmation")
    p.add_argument("--force", action="store_true",
                   help="Lifecycle: overwrite/replace even when the existing "
                        "shim or target is not lifecycle-managed")
    p.add_argument("--prefix", metavar="DIR",
                   help="Lifecycle: install prefix (default ~/.local)")
    p.add_argument("--upgrade-url", dest="upgrade_url", metavar="URL",
                   help="Upgrade: tarball URL or local tarball path "
                        "(default: repository default branch)")
    p.add_argument("-V", "--verbose", action="count", default=0, dest="verbose",
                   help="Increase verbosity (repeat for more: -VV)")
    p.add_argument("--diff-detail", type=int, nargs="?", const=10, default=None,
                   dest="diff_detail", metavar="N")
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("-v", "--version", action="store_true", dest="version",
                   help="Print version and exit")
    p.add_argument("-h", "--help", action="store_true")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if not argv or "?" in argv or "-h" in argv or "--help" in argv:
        print(HELP_TEXT)
        return 0

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"{PROG} {VERSION}")
        return 0

    # Lifecycle operations (v1.13.0) -- run BEFORE the image-required check:
    # install/uninstall/upgrade/clean never take an IMAGE argument.
    if getattr(args, "install", False) or getattr(args, "uninstall", False) \
            or getattr(args, "upgrade", False) or getattr(args, "clean", None):
        from . import lifecycle
        if args.install:
            return lifecycle.op_install(args)
        if args.uninstall:
            return lifecycle.op_uninstall(args)
        if args.upgrade:
            return lifecycle.op_upgrade(args)
        return lifecycle.op_clean(args)

    # Detect delta-mode positional form: sqpack DIR [OUTPUT]
    # Detected when: args.image is a directory (not a .squashfs file),
    # and no explicit operation flag is set. Expands to:
    #   sqpack <source_image> --repack <OUTPUT> --source-dir <DIR>
    if args.image and not args.repack and not args.analyze and not args.reconstruct \
       and not args.compare and not args.verify and not args.self_test \
       and os.path.isdir(args.image):
        from .directory_diff import resolve_source_image
        dir_path = args.image
        output_path = args.positional_output
        if not output_path:
            # Default output: <basename(dir)>.squashfs in cwd (standard behavior)
            output_path = os.path.basename(os.path.abspath(dir_path)) + ".squashfs"
            if args.verbose:
                _log(args, f"no OUTPUT given, defaulting to {output_path!r}")

        # Trace sidecar detection (verbose only)
        if args.verbose:
            sidecar_path = os.path.join(os.path.abspath(dir_path), ".sqpack_meta.json")
            if os.path.isfile(sidecar_path):
                try:
                    with open(sidecar_path) as f:
                        _sc = json.load(f)
                    _log(args, f"[sidecar] reading {sidecar_path}")
                    _log(args, f"[sidecar] found -- source_image = {_sc.get('source_image', '?')!r}")
                except (OSError, ValueError):
                    _log(args, f"[sidecar] {sidecar_path} unreadable; falling back")
            else:
                _log(args, f"[sidecar] no sidecar at {sidecar_path}; will use sibling scan")

        # Resolve source image
        try:
            source = resolve_source_image(dir_path, explicit_source=args.source_image)
        except DirectoryDiffError as e:
            print(f"{PROG}: {e}", file=sys.stderr)
            return 2
        except Exception as e:
            print(f"{PROG}: cannot resolve source image: {e}", file=sys.stderr)
            return 2

        if args.verbose:
            _log(args, f"delta mode: source-dir  = {dir_path!r}")
            _log(args, f"                source-image= {source!r}")
            _log(args, f"                output      = {output_path!r}")

        args.image = source
        args.source_dir = dir_path
        args.repack = output_path

    if not args.image:
        print(f"{PROG}: missing IMAGE argument\nTry '{PROG} --help' for usage.", file=sys.stderr)
        return 2

    operation = None
    for name in ("analyze", "reconstruct", "repack", "compare", "verify",
                 "self_test"):
        if getattr(args, name):
            operation = name
            break
    if operation is None:
        print(f"{PROG}: no operation given (--analyze/--reconstruct/--repack/--compare/--verify)\n"
              f"Try '{PROG} --help' for usage.", file=sys.stderr)
        return 2

    # -o/--output is an alias for the -r/--repack output path: with -r it
    # overrides the -r value; without -r (but with an image operation that
    # writes an image -- repack/verify) it supplies it. It never triggers
    # a repack on its own and is ignored by --reconstruct (extraction).
    if args.output and operation == "repack":
        args.repack = args.output
    if args.patch and operation not in ("repack", "verify"):
        print(f"{PROG}: --patch is only valid with --repack or --verify", file=sys.stderr)
        return 2
    if args.source_dir and operation not in ("repack", "verify"):
        print(f"{PROG}: --source-dir is only valid with --repack or --verify", file=sys.stderr)
        return 2
    ts_flags_used = args.preserve_timestamp or args.new_timestamp is not None or args.current_timestamp
    if ts_flags_used and operation not in ("repack", "verify"):
        print(f"{PROG}: --preserve-timestamp/--new-timestamp/--current-timestamp are only "
              f"valid with --repack or --verify", file=sys.stderr)
        return 2

    args.verbose = bool(args.verbose)  # -V / -VV both just mean "verbose" for now
    am = ArtifactManager(keep_temp=args.keep_temp)

    dispatch = {
        "analyze": op_analyze,
        "reconstruct": op_reconstruct,
        "repack": op_repack,
        "compare": op_compare,
        "verify": op_verify,
        "self_test": op_self_test,
    }

    try:
        return dispatch[operation](args.image, args, am)
    except PatchSyntaxError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"{PROG}: error: {e}", file=sys.stderr)
        return 1
    finally:
        am.cleanup()


if __name__ == "__main__":
    sys.exit(main())
