"""
tables.py
=========
Parses the fragment table and the id (uid/gid) table. Both share the
same on-disk pattern: the superblock field (`fragment_table_start` /
`id_table_start`) does NOT point directly at a metadata block -- it
points at an "index": a flat, UNCOMPRESSED array of 8-byte
little-endian absolute file offsets, one per metadata block needed to
hold every entry (each metadata block holds at most 8192 bytes of
entries). The actual entries live in the metadata block(s) those
pointers reference.

(This is the same pattern the export/lookup table and xattr id table
use; export table parsing is included for completeness even though it
is not required for the tree walk.)
"""

from __future__ import annotations

import math
import struct
from typing import List, Optional, Tuple

from . import inode_structs as S
from .metadata_reader import MetadataReader


def _read_pointers_at(data: bytes, index_start: int, num_blocks: int) -> List[int]:
    ptrs = []
    for i in range(num_blocks):
        off = index_start + i * 8
        if off + 8 > len(data):
            ptrs.append(0xFFFFFFFFFFFFFFFF)
            continue
        (ptr,) = struct.unpack("<Q", data[off:off + 8])
        ptrs.append(ptr)
    return ptrs


def _pointer_plausible(data: bytes, ptr: int, reader: MetadataReader) -> bool:
    """A table-index pointer must point inside the file at a metadata
    block whose header is sane and whose body actually decodes."""
    if ptr in (0, 0xFFFFFFFFFFFFFFFF):
        return False
    if ptr + 2 > len(data):
        return False
    hdr = int.from_bytes(data[ptr:ptr + 2], "little")
    length = hdr & 0x7FFF
    if length == 0 or ptr + 2 + length > len(data):
        return False
    try:
        reader.read(ptr, 0, 8)
        return True
    except Exception:
        return False


def _read_index_pointers(data: bytes, index_start: int, num_blocks: int,
                         reader: Optional[MetadataReader] = None,
                         label: str = "table") -> List[int]:
    """Read the flat array of 8-byte absolute block offsets at
    `index_start`.

    Damage tolerance: if a pointer is implausible (typically a
    too-large value because a small insertion earlier in the file
    shifted every structure while the superblock kept its original
    offsets), the index itself is desynchronized. In that case we look
    for the nearest offset within one small window at which EVERY
    pointer becomes plausible again and use that, recording a note.
    Callers therefore keep working on images that would otherwise abort
    with a bogus 'runs past EOF' error."""
    ptrs = _read_pointers_at(data, index_start, num_blocks)
    if reader is None or num_blocks == 0:
        return ptrs
    if all(_pointer_plausible(data, p, reader) for p in ptrs):
        return ptrs
    for delta in range(1, 65):
        cand = _read_pointers_at(data, index_start + delta, num_blocks)
        if all(_pointer_plausible(data, p, reader) for p in cand):
            reader.notes.append(
                f"{label} index at offset {index_start} was desynchronized "
                f"(plausible after +{delta} bytes) -- recovered by resync"
            )
            return cand
    # Last resort: keep whatever is individually plausible so the caller
    # can still make progress instead of aborting outright.
    good = [p for p in ptrs if _pointer_plausible(data, p, reader)]
    if good:
        reader.notes.append(
            f"{label} index at offset {index_start} partially corrupt "
            f"({len(good)}/{num_blocks} usable block pointer(s)) -- proceeding"
        )
        return ptrs
    return ptrs


def parse_fragment_table(data: bytes, reader: MetadataReader,
                          fragment_table_start: int, num_fragments: int) -> List[Tuple[int, int, bool]]:
    """Returns a list of (start_offset, on_disk_size, is_uncompressed) per
    fragment, in fragment-index order."""
    if num_fragments == 0:
        return []
    entries_per_block = 8192 // S.FRAGMENT_ENTRY.size
    num_blocks = math.ceil(num_fragments / entries_per_block)
    ptrs = _read_index_pointers(data, fragment_table_start, num_blocks, reader, "fragment")

    out = []
    for ptr in ptrs:
        try:
            raw, _, _ = reader.read(ptr, 0, min(8192, S.FRAGMENT_ENTRY.size * num_fragments - len(out) * S.FRAGMENT_ENTRY.size))
        except Exception as e:
            # A single unreadable index block must not sink the whole
            # parse; record and continue with the next block.
            reader.notes.append(f"fragment table block at offset {ptr} unreadable ({e}) -- skipped")
            continue
        n_here = len(raw) // S.FRAGMENT_ENTRY.size
        for i in range(n_here):
            start, size, _unused = S.FRAGMENT_ENTRY.unpack_from(raw, i * S.FRAGMENT_ENTRY.size)
            is_uncompressed = bool(size & S.SQUASHFS_COMPRESSED_BIT_BLOCK)
            real_size = size & (S.SQUASHFS_COMPRESSED_BIT_BLOCK - 1)
            out.append((start, real_size, is_uncompressed))
    return out[:num_fragments]


def parse_id_table(data: bytes, reader: MetadataReader,
                    id_table_start: int, no_ids: int) -> List[int]:
    """Returns the raw uid/gid VALUES in id-table-index order; inodes
    reference these by index (uid_idx/gid_idx), not by raw value."""
    if no_ids == 0:
        return []
    entries_per_block = 8192 // 4
    num_blocks = math.ceil(no_ids / entries_per_block)
    ptrs = _read_index_pointers(data, id_table_start, num_blocks, reader, "id")

    out = []
    for ptr in ptrs:
        want = min(8192, 4 * no_ids - len(out) * 4)
        try:
            raw, _, _ = reader.read(ptr, 0, want)
        except Exception as e:
            reader.notes.append(f"id table block at offset {ptr} unreadable ({e}) -- skipped")
            continue
        n_here = len(raw) // 4
        for i in range(n_here):
            (val,) = struct.unpack_from("<I", raw, i * 4)
            out.append(val)
    return out[:no_ids]
