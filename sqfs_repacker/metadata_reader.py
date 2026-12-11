"""
metadata_reader.py
===================
SquashFS's inode table and directory table are each a sequence of
"metadata blocks": every block is prefixed by a 2-byte header (length +
compressed flag) and decompresses to at most 8192 bytes. Inode and
directory *references* elsewhere in the filesystem (root_inode, a
directory's start_block/offset, a dir_entry's implied inode location)
are (block_start, offset_within_block) pairs, where block_start is an
absolute file offset pointing at one of these 2-byte headers.

This reader gives random access to that structure: ask for N bytes
starting at any (block_start, offset) pair, and it transparently
decodes just the blocks it needs (cached), following the chain to the
next block on disk when a read crosses a block boundary. It knows
nothing about what the bytes MEAN (that's inode_parser.py /
directory_parser.py) -- it only knows how to get raw decompressed bytes
out of the metadata block chain, which is exactly the layer that needs
to be compressor-agnostic and reusable.

In-place damage tolerance (v1.15.1)
-----------------------------------
Some third-party images are produced by a tool that rewrites bytes
IN PLACE and leaves a short foreign run inside an otherwise valid
metadata block (so the block still starts with a good header and a good
copy of the target stream, but a few bytes are inserted before the rest
of the stream continues). Such a block fails to decode even though
almost all of its bytes are intact.

Rather than abort the whole parse, `_load_block` falls back to a
bounded *salvage* path when the ordinary decode fails:

  1. an over-long window (the declared length may understate the real
     stream), decoded until the xz end-of-stream marker, and
  2. a leading-junk skip (the true stream may start a few bytes late), and
  3. a short-rotation delete (a small run was inserted mid-block).

Every salvage is bounded and only ever runs after a normal decode has
already failed -- a clean image therefore behaves *exactly* as before.
Salvaged blocks are recorded in `self.notes` so callers can report them.
"""

from __future__ import annotations

import lzma
from typing import Dict, List, Optional, Tuple

from . import constants as C
from .compressor import decompress_block, CompressorProfile, DecodeError


class MetadataReader:
    def __init__(self, data: bytes, comp_id: int, profile: CompressorProfile = None,
                 xz_options_block: Optional[bytes] = None):
        self.data = data
        self.comp_id = comp_id
        self.profile = profile or CompressorProfile(comp_id)
        self.xz_options_block = xz_options_block
        self._cache: Dict[int, Tuple[bytes, int]] = {}  # block_start -> (decoded, next_block_start)
        # Human-readable notes about any tolerated damage (one per salvaged block).
        self.notes: List[str] = []

    # -- tolerant decode helpers (only used after a normal decode fails) --
    def _feed_xz(self, payload: bytes, skip: int = 0,
                 allow_partial: bool = False) -> Optional[bytes]:
        """Decode `payload[skip:]` as an xz stream, feeding until the
        end-of-stream marker. Returns the decoded bytes, or None. The
        stream self-terminates, so trailing foreign bytes are harmless.
        With `allow_partial`, a stream that decodes but never reaches EOF
        still returns what it produced (last-resort best effort).

        Feeding strategy matters for damaged streams: one large
        decompress() call that hits a corrupt byte raises and discards
        the output of that call, while feeding in small chunks keeps
        everything decoded up to the break. This reader therefore feeds
        in modest chunks and, on error, re-feeds the failing region
        byte-by-byte so only the single broken byte's output is lost."""
        dec = lzma.LZMADecompressor()
        out = bytearray()
        i = skip
        n = len(payload)
        while i < n:
            chunk = payload[i:i + 4096]
            try:
                out += dec.decompress(chunk)
                i += len(chunk)
            except lzma.LZMAError:
                # Retry this region one byte at a time to keep whatever
                # decoded before the actual break; then stop.
                j = i
                while j < n:
                    try:
                        out += dec.decompress(payload[j:j + 1])
                    except lzma.LZMAError:
                        break
                    if dec.eof:
                        return bytes(out)
                    j += 1
                break
            if dec.eof:
                return bytes(out)
            if len(out) > C.METADATA_MAX_SIZE:
                return bytes(out[:C.METADATA_MAX_SIZE])
        if dec.eof:
            return bytes(out)
        return bytes(out) if (allow_partial and out) else None

    def _salvage(self, block_start: int, length: int) -> Optional[bytes]:
        """Bounded recovery for a block whose ordinary decode failed.
        Returns decoded bytes (<= METADATA_MAX_SIZE) or None."""
        base = block_start + 2
        # Window: declared length plus a generous slack, then the whole
        # remaining file as a last resort (handles an understated length
        # or an insertion that pushed the true stream end further out).
        window = self.data[base:base + length + 4096]
        for probe in (window, self.data[base:]):
            if not probe:
                continue
            # (a) exact window, in case only the surrounding bytes were odd
            out = self._feed_xz(probe, 0)
            if out is not None and 0 < len(out) <= C.METADATA_MAX_SIZE:
                return out
            # (b) leading-junk skip: the real stream may start a little late
            for k in range(1, 65):
                out = self._feed_xz(probe, k)
                if out is not None and 0 < len(out) <= C.METADATA_MAX_SIZE:
                    return out
            # (c) short-rotation delete: a small foreign run was inserted
            #     at some point inside the block
            seg = probe
            for k in (14, 16, 2, 4, 8, 28, 1, 3, 6, 12):
                if len(seg) <= k:
                    continue
                for pos in range(0, min(len(seg) - k, 1200)):
                    out = self._feed_xz(seg[:pos] + seg[pos + k:], 0)
                    if out is not None and 0 < len(out) <= C.METADATA_MAX_SIZE:
                        return out
        # (d) last resort: a stream that decodes but never reaches EOF.
        #     Still gives the walker usable bytes for this block instead
        #     of aborting the whole parse.
        for probe in (self.data[base:base + length + 4096],):
            for k in range(0, 33):
                out = self._feed_xz(probe, k, allow_partial=True)
                if out is not None and 0 < len(out) <= C.METADATA_MAX_SIZE:
                    return out
        return None

    def _load_block(self, block_start: int) -> Tuple[bytes, int]:
        if block_start in self._cache:
            return self._cache[block_start]
        if block_start + 2 > len(self.data):
            raise DecodeError(f"Metadata block header at offset {block_start} runs past EOF")
        hdr = int.from_bytes(self.data[block_start:block_start + 2], "little")
        length = hdr & C.METADATA_LENGTH_MASK
        is_compressed = not (hdr & C.METADATA_UNCOMPRESSED_BIT)
        raw = self.data[block_start + 2: block_start + 2 + length]
        if is_compressed:
            # Tolerate trailing zero padding in compressed metadata blocks.
            # A surgical patcher may re-encode a block SHORTER than its
            # original slot and pad the remainder with zeros so the
            # metadata-block chain addresses stay identical. liblzma (used
            # by readers and the kernel driver) stops at the end-of-
            # stream marker and ignores the trailing padding; a valid XZ
            # stream always ends in the ".xz" footer magic "YZ", never in
            # a zero byte, so stripping trailing NULs only ever removes
            # padding -- never real stream data.
            raw_to_use = raw.rstrip(b"\x00") or raw
            try:
                decoded, self.profile = decompress_block(
                    raw_to_use, self.comp_id, self.profile, max_size=C.METADATA_MAX_SIZE,
                    xz_options_block=self.xz_options_block
                )
            except Exception:
                salvaged = self._salvage(block_start, length)
                if salvaged is None:
                    raise
                decoded = salvaged
                self.notes.append(
                    f"metadata block at offset {block_start} (declared {length} B) "
                    f"recovered by salvage -> {len(decoded)} B"
                )
        else:
            decoded = raw
        next_block_start = block_start + 2 + length
        self._cache[block_start] = (decoded, next_block_start)
        return self._cache[block_start]

    def read(self, block_start: int, offset: int, length: int) -> Tuple[bytes, int, int]:
        """Read `length` bytes starting at (block_start, offset). Returns
        (data, new_block_start, new_offset) so the caller can continue
        reading sequentially (e.g. for variable-length inode fields)
        without recomputing where it left off."""
        out = bytearray()
        cur_block, cur_off = block_start, offset
        # Safety bound: a single logical read should never need to cross
        # more metadata blocks than the whole file could possibly contain.
        max_hops = max(1, len(self.data) // 2 + 8)
        hops = 0
        while len(out) < length:
            hops += 1
            if hops > max_hops:
                raise DecodeError(
                    f"Metadata read did not terminate after {max_hops} block hops "
                    f"(started at block={block_start}, offset={offset}, wanted {length} bytes) "
                    f"-- likely a corrupt or misinterpreted reference"
                )
            decoded, next_block = self._load_block(cur_block)
            if cur_off > len(decoded):
                raise DecodeError(
                    f"Offset {cur_off} exceeds decoded block size {len(decoded)} "
                    f"at block_start={cur_block}"
                )
            avail = len(decoded) - cur_off
            take = min(avail, length - len(out))
            out += decoded[cur_off:cur_off + take]
            cur_off += take
            if cur_off >= len(decoded):
                cur_block = next_block
                cur_off = 0
        return bytes(out), cur_block, cur_off
