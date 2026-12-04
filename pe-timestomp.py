#!/usr/bin/env python3
"""
Patch PE build timestamps across the NT file header, export directory, resource
directory tree, debug directory entries, and CodeView/NB10 records.

Usage
-----
    python pe-timestomp.py <exe_or_dll> "YYYY-MM-DD HH:MM:SS" [--dry-run]

The time is read as UTC (a PE TimeDateStamp is a UTC Unix epoch). The file is
patched in place, so its NTFS created/modified/accessed times are left as they
were and only the PE bytes change. The Optional Header CheckSum is recomputed
automatically, so the image stays loadable (drivers in particular require it).
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

__version__ = "3.0.0"

UINT32_MAX = 0xFFFFFFFF

IMAGE_DIR_EXPORT = 0
IMAGE_DIR_RESOURCE = 2
IMAGE_DIR_SECURITY = 4
IMAGE_DIR_DEBUG = 6

DEBUG_TYPE_CODEVIEW = 2
DEBUG_ENTRY_SIZE = 28
CODEVIEW_NB10 = b"NB10"

EXIT_OK = 0
EXIT_IO = 1
EXIT_USAGE = 2
EXIT_FORMAT = 3

MACHINE_NAMES = {
    0x014C: "i386",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0x8664: "x64",
    0xAA64: "ARM64",
}


class ToolError(Exception):
    """A failure we report without a traceback."""

    exit_code = EXIT_IO


class UsageError(ToolError):
    exit_code = EXIT_USAGE


class FormatError(ToolError):
    exit_code = EXIT_FORMAT


class Log:
    """Progress to stdout, warnings to stderr."""

    def info(self, message):
        print(f"[INFO] {message}")

    def warn(self, message):
        print(f"[WARN] {message}", file=sys.stderr)

    def updated(self, message):
        print(f"[UPDATED] {message}")


class Patch:
    """A single 4-byte field replacement, planned before anything is written."""

    __slots__ = ("offset", "old", "new", "label")

    def __init__(self, offset, old, new, label):
        self.offset = offset
        self.old = old
        self.new = new
        self.label = label


class PEImage:
    """Parsed view of a PE32/PE32+ image held in memory as a bytearray."""

    def __init__(self, data):
        self.data = data
        self.size = len(data)
        self.directories = []
        self.sections = []
        self._parse()

    # -- bounds-checked primitive reads ------------------------------
    def require(self, offset, length, what="structure"):
        if offset < 0 or length < 0 or offset + length > self.size:
            raise FormatError(
                f"{what} at 0x{offset:X} (+0x{length:X} bytes) lies outside the "
                f"file (0x{self.size:X} bytes)"
            )

    def u16(self, offset):
        self.require(offset, 2)
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        self.require(offset, 4)
        return struct.unpack_from("<I", self.data, offset)[0]

    def dir_entry(self, index):
        """Return (rva, size) for a data directory, or (0, 0) when absent."""
        if index < len(self.directories):
            return self.directories[index]
        return (0, 0)

    def rva_to_offset(self, rva):
        """Map an RVA to a file offset, or None when it has no file backing."""
        if rva == 0:
            return None
        for virtual_address, virtual_size, raw_pointer, raw_size in self.sections:
            span = max(virtual_size, raw_size)
            if virtual_address <= rva < virtual_address + span:
                delta = rva - virtual_address
                if raw_size == 0 or delta >= raw_size:
                    return None
                return raw_pointer + delta
        return None

    # -- header parsing ---------------------------------------------
    def _parse(self):
        if self.size < 64:
            raise FormatError("file is smaller than a DOS header")
        if bytes(self.data[0:2]) != b"MZ":
            raise FormatError("missing MZ signature; not a PE image")

        e_lfanew = self.u32(0x3C)
        self.require(e_lfanew, 24, "NT headers")
        if bytes(self.data[e_lfanew:e_lfanew + 4]) != b"PE\x00\x00":
            raise FormatError("missing PE signature; not a PE image")

        (
            self.machine,
            self.num_sections,
            self.header_timestamp,
            _symbol_table_pointer,
            _symbol_count,
            size_optional,
            _characteristics,
        ) = struct.unpack_from("<HHIIIHH", self.data, e_lfanew + 4)
        self.timestamp_offset = e_lfanew + 8

        optional_offset = e_lfanew + 24
        if size_optional < 2:
            raise FormatError("optional header is empty (object file, not an image)")
        self.require(optional_offset, size_optional, "optional header")
        self.optional_offset = optional_offset

        magic = self.u16(optional_offset)
        if magic == 0x10B:
            self.is_64 = False
            directories_base = 0x60
        elif magic == 0x20B:
            self.is_64 = True
            directories_base = 0x70
        else:
            raise FormatError(f"unknown optional header magic 0x{magic:04X}")
        if size_optional < directories_base:
            raise FormatError("optional header is too small to hold data directories")

        self.checksum_offset = optional_offset + 64
        if self.checksum_offset + 4 > optional_offset + size_optional:
            raise FormatError("optional header is too small to hold the CheckSum field")

        # Honour NumberOfRvaAndSizes instead of assuming a full 16-entry table.
        declared = self.u32(optional_offset + directories_base - 4)
        available = (size_optional - directories_base) // 8
        count = max(0, min(declared, available, 16))
        self.directories = [
            struct.unpack_from("<II", self.data, optional_offset + directories_base + index * 8)
            for index in range(count)
        ]

        section_offset = optional_offset + size_optional
        for index in range(self.num_sections):
            base = section_offset + index * 40
            self.require(base, 40, f"section header {index}")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", self.data, base + 8
            )
            self.sections.append((virtual_address, virtual_size, raw_pointer, raw_size))


def plan_field(pe, patches, offset, epoch, *, log, label):
    """Queue one TimeDateStamp rewrite."""
    pe.require(offset, 4, label)
    current = pe.u32(offset)
    if current == epoch:
        log.info(f"{label}: already 0x{epoch:08X}")
        return
    patches.append(Patch(offset, current, epoch, label))
    log.info(f"{label}: 0x{current:08X} -> 0x{epoch:08X}")


def plan_export_directory(pe, patches, epoch, *, log):
    rva, _size = pe.dir_entry(IMAGE_DIR_EXPORT)
    if rva == 0:
        log.info("export directory: none present")
        return
    offset = pe.rva_to_offset(rva)
    if offset is None:
        log.warn(f"export directory RVA 0x{rva:08X} has no file backing; skipped")
        return
    if offset + 40 > pe.size:
        log.warn("export directory header runs past end of file; skipped")
        return
    plan_field(pe, patches, offset + 4, epoch, log=log, label="Export Directory TimeDateStamp")


def plan_resource_tree(pe, patches, epoch, *, log):
    """Walk the whole resource tree, patching every directory node."""
    root_rva, _size = pe.dir_entry(IMAGE_DIR_RESOURCE)
    if root_rva == 0:
        log.info("resource directory: none present")
        return

    visited = set()
    stack = [(root_rva, 0)]
    while stack:
        node_rva, depth = stack.pop()
        if node_rva in visited:
            continue
        visited.add(node_rva)

        offset = pe.rva_to_offset(node_rva)
        if offset is None:
            log.warn(f"resource directory depth {depth} (RVA 0x{node_rva:08X}) has no file backing; skipped")
            continue
        if offset + 16 > pe.size:
            log.warn(f"resource directory depth {depth} header runs past end of file; skipped")
            continue

        named = pe.u16(offset + 12)
        identified = pe.u16(offset + 14)
        count = named + identified
        plan_field(
            pe, patches, offset + 4, epoch, log=log,
            label=f"Resource Directory depth {depth} TimeDateStamp",
        )

        entries_offset = offset + 16
        if entries_offset + count * 8 > pe.size:
            log.warn(
                f"resource directory depth {depth} lists {count} entries that do not fit "
                "in the file; subtree not descended"
            )
            continue
        for index in range(count):
            _name_or_id, target = struct.unpack_from("<II", pe.data, entries_offset + index * 8)
            if target & 0x80000000:
                stack.append((root_rva + (target & 0x7FFFFFFF), depth + 1))


def plan_debug_directory(pe, patches, epoch, *, log):
    rva, size = pe.dir_entry(IMAGE_DIR_DEBUG)
    if rva == 0:
        log.info("debug directory: none present")
        return
    offset = pe.rva_to_offset(rva)
    if offset is None:
        log.warn(f"debug directory RVA 0x{rva:08X} has no file backing; skipped")
        return
    if size == 0:
        log.warn("debug directory has zero size; skipped")
        return

    index = 0
    while (index + 1) * DEBUG_ENTRY_SIZE <= size:
        entry = offset + index * DEBUG_ENTRY_SIZE
        if entry + DEBUG_ENTRY_SIZE > pe.size:
            log.warn(f"debug directory entry {index} runs past end of file; stopped")
            break

        plan_field(
            pe, patches, entry + 4, epoch, log=log,
            label=f"Debug Directory entry {index} TimeDateStamp",
        )

        kind = pe.u32(entry + 12)
        data_size = pe.u32(entry + 16)
        raw_pointer = pe.u32(entry + 24)
        if kind == DEBUG_TYPE_CODEVIEW and raw_pointer and data_size >= 16:
            if raw_pointer + 16 > pe.size:
                log.warn(f"debug entry {index} CodeView data runs past end of file; skipped")
            elif bytes(pe.data[raw_pointer:raw_pointer + 4]) == CODEVIEW_NB10:
                # NB10 carries its own build time at +8. RSDS carries only a
                # GUID and age, which must not be rewritten: doing so would
                # orphan the PDB and break symbol resolution.
                plan_field(
                    pe, patches, raw_pointer + 8, epoch, log=log,
                    label=f"CodeView NB10 entry {index} Timestamp",
                )
        index += 1


def compute_checksum(data, checksum_offset):
    """Reimplement CheckSumMappedFile(): fold 16-bit words with the CheckSum
    field treated as zero, then add the file length."""
    data[checksum_offset:checksum_offset + 4] = b"\x00\x00\x00\x00"
    total = 0
    length = len(data)
    view = memoryview(data)
    pairs = length - (length & 1)
    for offset in range(0, pairs, 2):
        total += view[offset] | (view[offset + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += view[length - 1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & UINT32_MAX


def write_in_place(path, data, *, log):
    """Overwrite the file's bytes, then restore its access/modify times so the
    only change visible on disk is the patched content."""
    stat = path.stat()
    with open(path, "r+b") as handle:
        handle.seek(0)
        handle.write(data)
        handle.truncate()
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    except OSError as error:
        log.warn(f"could not restore access/modify times: {error}")


def parse_timestamp(text):
    """Parse a date/time (read as UTC) into a 32-bit Unix epoch."""
    raw = text.strip()
    if not raw:
        raise UsageError("empty date/time value")

    moment = None
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                moment = datetime.strptime(raw, pattern)
                break
            except ValueError:
                continue
    if moment is None:
        raise UsageError(f"cannot parse date/time {raw!r}; use 'YYYY-MM-DD HH:MM:SS'")

    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    epoch = int(moment.timestamp())

    if not 0 <= epoch <= UINT32_MAX:
        raise UsageError(
            f"{raw!r} is outside the range a 32-bit PE timestamp can hold "
            f"(1970-01-01 .. 2106-02-07 UTC); it resolves to {epoch}"
        )
    return epoch, moment


def run(args):
    log = Log()
    path = Path(args.path)
    if not path.exists():
        raise UsageError(f"file not found: {path}")
    if not path.is_file():
        raise UsageError(f"not a regular file: {path}")

    epoch, moment = parse_timestamp(args.datetime)

    try:
        data = bytearray(path.read_bytes())
    except OSError as error:
        raise ToolError(f"cannot read {path}: {error}")

    pe = PEImage(data)
    machine = MACHINE_NAMES.get(pe.machine, f"0x{pe.machine:04X}")
    kind = "PE32+" if pe.is_64 else "PE32"
    log.info(f"{path.name}: {kind} {machine}, {pe.num_sections} section(s), {pe.size} bytes")
    log.info(f"storing {moment.isoformat()} as epoch {epoch} (0x{epoch:08X})")

    if pe.dir_entry(IMAGE_DIR_SECURITY)[0]:
        log.warn("image carries an Authenticode signature; any byte change invalidates it")

    patches = []
    plan_field(pe, patches, pe.timestamp_offset, epoch, log=log, label="NT File Header TimeDateStamp")
    plan_export_directory(pe, patches, epoch, log=log)
    plan_resource_tree(pe, patches, epoch, log=log)
    plan_debug_directory(pe, patches, epoch, log=log)

    if not patches:
        log.info("nothing to change; file left untouched")
        return EXIT_OK

    for patch in patches:
        struct.pack_into("<I", data, patch.offset, patch.new)
        log.updated(f"{patch.label} @0x{patch.offset:X}: 0x{patch.old:08X} -> 0x{patch.new:08X}")

    old_checksum = pe.u32(pe.checksum_offset)
    new_checksum = compute_checksum(data, pe.checksum_offset)
    struct.pack_into("<I", data, pe.checksum_offset, new_checksum)
    log.updated(f"Optional Header CheckSum: 0x{old_checksum:08X} -> 0x{new_checksum:08X}")

    if args.dry_run:
        log.info(f"dry run: {len(patches)} field(s) would be rewritten; nothing saved")
        return EXIT_OK

    write_in_place(path, data, log=log)
    log.info(f"done: {len(patches)} field(s) rewritten in {path.name}")
    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pe-timestomp.py",
        description=(
            "Normalize PE build timestamps in the NT file header, export directory,\n"
            "resource directory tree, debug directory entries, and CodeView/NB10 records.\n"
            "The time is read as UTC; the file is patched in place and its checksum fixed."
        ),
        usage='python pe-timestomp.py <path_to_exe_or_dll> "YYYY-MM-DD HH:MM:SS" [--dry-run]',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "example:\n"
            '  python pe-timestomp.py openscap.dll "2023-10-27 06:49:01"\n'
            "\n"
            "exit codes: 0 success, 1 I/O error, 2 bad usage, 3 not a patchable PE"
        ),
    )
    parser.add_argument("path", help="path to the DLL or EXE to patch")
    parser.add_argument("datetime", help='timestamp to store (UTC), e.g. "2023-10-27 06:49:01"')
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report what would change without writing anything",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except ToolError as error:
        print(f"[ERR] {error}", file=sys.stderr)
        return error.exit_code
    except OSError as error:
        print(f"[ERR] {error}", file=sys.stderr)
        return EXIT_IO


if __name__ == "__main__":
    sys.exit(main())
