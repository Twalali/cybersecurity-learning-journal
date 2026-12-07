#!/usr/bin/env python3
"""Recover the ELF executable hidden in the trailing MP4 free box.

Usage:
    python3 recover_elf.py challenge-1794812965658.mp4

The script decodes the 128-character hexadecimal ELF header (64 bytes),
then replaces only the first 64 bytes of the MP4. All remaining original
bytes are preserved because the ELF program-header offsets refer to them.
"""

import os
import re
import struct
import sys
from pathlib import Path


def top_level_boxes(data):
    """Yield (offset, size, box_type, header_size) for MP4 top-level boxes."""
    offset = 0

    while offset + 8 <= len(data):
        size = struct.unpack_from(">I", data, offset)[0]
        box_type = data[offset + 4:offset + 8]
        header_size = 8

        if size == 1:
            if offset + 16 > len(data):
                raise ValueError("Truncated extended-size MP4 box")
            size = struct.unpack_from(">Q", data, offset + 8)[0]
            header_size = 16
        elif size == 0:
            size = len(data) - offset

        if size < header_size or offset + size > len(data):
            raise ValueError(f"Invalid MP4 box at offset {offset}: {size}")

        yield offset, size, box_type, header_size
        offset += size


def recover(source: Path) -> Path:
    original = source.read_bytes()
    header_hex = None

    for offset, size, box_type, header_size in top_level_boxes(original):
        if box_type != b"free":
            continue

        payload = original[offset + header_size:offset + size]
        match = re.search(
            rb"(?<![0-9a-fA-F])([0-9a-fA-F]{128})(?![0-9a-fA-F])",
            payload,
        )

        if match:
            header_hex = match.group(1).decode("ascii")
            print(f"[+] Found header in free box at offset {offset}")
            break

    if header_hex is None:
        raise ValueError("No 128-character hexadecimal header found")

    header = bytes.fromhex(header_hex)

    if len(header) != 64 or not header.startswith(b"\x7fELF"):
        raise ValueError("Decoded data is not a valid 64-byte ELF header")

    # Preserve the original file from byte 64 onward.
    recovered = header + original[64:]

    output = source.with_name("yeti_recovered_elf")
    output.write_bytes(recovered)
    os.chmod(output, 0o755)

    print(f"[+] Wrote: {output}")
    print(f"[+] Size: {len(recovered)} bytes")
    print(f"[+] ELF magic: {recovered[:4].hex()}")
    return output


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {Path(sys.argv[0]).name} <input.mp4>")
        raise SystemExit(1)

    source = Path(sys.argv[1])
    if not source.is_file():
        print(f"[-] Input file not found: {source}")
        raise SystemExit(1)

    try:
        recover(source)
    except (OSError, ValueError, struct.error) as error:
        print(f"[-] Recovery failed: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
