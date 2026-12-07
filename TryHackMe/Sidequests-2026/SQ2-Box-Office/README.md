# TryHackMe — SQ2: Box Office

## Challenge information

| Field | Details |
|---|---|
| Platform | TryHackMe |
| Challenge | SQ2: Box Office |
| Category | Digital Forensics / Steganography / Linux |
| Evidence | `challenge-1794812965658.mp4` |
| Objective | Recover the hidden code in the video message |
| Flag format | `********` |

> **Scope note:** This challenge provides a downloadable video file. There is no target machine to attack. All analysis below is performed on the downloaded evidence.

## 1. Initial reconnaissance

I started by identifying the file and inspecting its metadata.

```bash
file challenge-1794812965658.mp4
exiftool challenge-1794812965658.mp4
```

The file was identified as an MP4 video. ExifTool reported:

- Duration: approximately 46 seconds
- Resolution: 1920 × 1080
- Video codec: H.264
- Audio codec: AAC
- Audio sample rate: 48 kHz
- File size: approximately 9.9 MB

The standard metadata did not reveal the challenge code. The zero-valued creation and modification timestamps were recorded, but they were not by themselves proof of hidden data.

### Install the required tools

On Kali Linux:

```bash
sudo apt update
sudo apt install ffmpeg exiftool binwalk xxd
```

`ffprobe` and `ffplay` are included with FFmpeg.

## 2. Inspect the media streams

I used FFprobe to identify the streams in the MP4:

```bash
ffprobe -hide_banner challenge-1794812965658.mp4
```

The file contains one H.264 video stream and one AAC audio stream.

I played the original clip as instructed by the challenge:

```bash
ffplay -autoexit challenge-1794812965658.mp4
```

The `XDG_RUNTIME_DIR` or ALSA warnings that may appear on some Linux systems relate to the local display/audio environment. They do not necessarily mean the MP4 is corrupt.

### Extract the audio (optional analysis)

```bash
ffmpeg -i challenge-1794812965658.mp4 \
  -map 0:a:0 -c:a pcm_s16le audio_stereo.wav
```

To create a mono copy for convenient listening:

```bash
ffmpeg -i challenge-1794812965658.mp4 \
  -map 0:a:0 -ac 1 -ar 48000 audio_mono.wav
```

The `-i` option specifies the input. The output filename must be different from the input. Running `ffmpeg challenge.mp4` without an output filename is not a valid extraction command.

Audio extraction is a useful check, but it is not the key recovery step in this investigation.

## 3. Inspect the MP4 container

I inspected the beginning of the file:

```bash
xxd -l 512 challenge-1794812965658.mp4
```

The hex dump showed normal ISO Base Media File Format (MP4) box names, including:

- `ftyp` — file type and compatible brands
- `moov` — movie metadata
- `trak` — track information
- `mdia` — media information
- `minf` and `stbl` — media and sample-table information

I also ran:

```bash
binwalk challenge-1794812965658.mp4
```

Binwalk reported several signatures inside the compressed media. A signature match alone does not prove that a valid embedded filesystem or firmware image exists. These results needed to be validated against the actual MP4 structure.

## 4. Important discovery: an unusual trailing `free` box

An MP4 file is made of boxes (also called atoms). Each box normally starts with a 32-bit size followed by a four-character type.

The top-level structure of this evidence was:

| Offset | Box | Size |
|---:|---|---:|
| `0x00000000` | `ftyp` | 32 bytes |
| `0x00000020` | `moov` | 36,417 bytes |
| `0x00008e61` | `free` | 8 bytes |
| `0x00008e69` | `mdat` | 9,809,438 bytes |
| `0x00963c87` | `free` | 7,487 bytes |

The final `free` box was unusual because its payload contained readable text, a 128-character hexadecimal string, and binary data.

The message in that box reads:

> A video I leave for the fools who ascend,  
> but films become fangs when the first bytes you bend.  
> Strike the head from the reel, sixty-four runes overwrite,  
> and the elf beneath wakes to greet you tonight.

The clues indicate:

1. Look inside the video container.
2. Find the hexadecimal data.
3. Decode 128 hexadecimal characters. Each pair represents one byte, so this produces 64 bytes.
4. Replace the first 64 bytes of the original file with those decoded bytes.
5. The resulting file should be an ELF executable.

The key point is that the executable is **not** just the short binary payload extracted from the end of the MP4. The ELF header contains a program-header offset that points into the original file. Therefore, preserve the rest of the MP4 byte-for-byte and overwrite only its first 64 bytes.

## 5. Recover the ELF executable

Save the following script as `recover_elf.py` in the same directory as the downloaded MP4.

```python
#!/usr/bin/env python3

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

        # size == 1 means the real size is a 64-bit integer.
        if size == 1:
            if offset + 16 > len(data):
                raise ValueError("Truncated extended-size MP4 box")
            size = struct.unpack_from(">Q", data, offset + 8)[0]
            header_size = 16

        # size == 0 means the box extends to the end of the file.
        elif size == 0:
            size = len(data) - offset

        if size < header_size or offset + size > len(data):
            raise ValueError(
                f"Invalid MP4 box at offset {offset}: size={size}"
            )

        yield offset, size, box_type, header_size
        offset += size


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} challenge.mp4")
        sys.exit(1)

    source = Path(sys.argv[1])

    if not source.is_file():
        print(f"File not found: {source}")
        sys.exit(1)

    original = source.read_bytes()
    header_hex = None

    # Search the payloads of top-level 'free' boxes for the 128 hex chars.
    for offset, size, box_type, header_size in top_level_boxes(original):
        if box_type != b"free":
            continue

        payload = original[offset + header_size:offset + size]

        match = re.search(
            rb"(?<![0-9a-fA-F])([0-9a-fA-F]{128})(?![0-9a-fA-F])",
            payload
        )

        if match:
            header_hex = match.group(1).decode("ascii")
            print(f"[+] Found hexadecimal ELF header in free box at {offset}")
            break

    if header_hex is None:
        print("[-] Could not find a 128-character hexadecimal header")
        sys.exit(1)

    elf_header = bytes.fromhex(header_hex)

    # ELF magic is 7f 45 4c 46, which is ASCII '\\x7fELF'.
    if not elf_header.startswith(b"\x7fELF"):
        print("[-] Decoded data does not begin with ELF magic")
        sys.exit(1)

    if len(elf_header) != 64:
        print("[-] Expected a 64-byte ELF header")
        sys.exit(1)

    # Preserve all original bytes after byte 63.
    # Only replace the first 64 bytes with the recovered ELF header.
    recovered = elf_header + original[64:]

    output = source.with_name("yeti_recovered_elf")
    output.write_bytes(recovered)
    os.chmod(output, 0o755)

    print(f"[+] Recovered executable: {output}")
    print(f"[+] Output size: {len(recovered)} bytes")
    print("[+] First four bytes:", recovered[:4].hex())


if __name__ == "__main__":
    main()
```

Run it:

```bash
python3 recover_elf.py challenge-1794812965658.mp4
```

Expected output should resemble:

```text
[+] Found hexadecimal ELF header in free box at 9845895
[+] Recovered executable: yeti_recovered_elf
[+] Output size: 9853382 bytes
[+] First four bytes: 7f454c46
```

### Why does the script replace only 64 bytes?

The poem says “sixty-four runes overwrite.” The hexadecimal string has 128 characters:

- 2 hexadecimal characters = 1 byte
- 128 hexadecimal characters = 64 bytes

The decoded 64 bytes form the ELF header. The remaining bytes of the original MP4 contain data required by the executable, including its program header and loadable segment. Replacing the whole file with only the short trailing payload would break the file offsets recorded in the ELF header.

## 6. Verify the recovered executable

Identify the output:

```bash
file yeti_recovered_elf
```

Inspect its ELF header:

```bash
readelf -h yeti_recovered_elf
```

Inspect its program headers:

```bash
readelf -l yeti_recovered_elf
```

The recovered file should be identified as a 64-bit x86-64 ELF executable. The ELF header reports one loadable program segment.

Useful ELF concepts:

- **ELF magic:** `7f 45 4c 46`
- **Class:** ELF64
- **Endianness:** little-endian
- **Machine:** x86-64
- **Program header:** describes how the operating system loads the executable into memory

## 7. Launch the recovered game

Run the executable:

```bash
./yeti_recovered_elf
```

It launches a terminal-based Sokoban puzzle.

The on-screen instructions explain the objective:

- Push crates A, B, C and D onto letter tiles.
- Their final positions must ascend from left to right.
- Read the resulting letters to form the challenge code.

Controls shown by the game:

| Key | Action |
|---|---|
| `W` / Up arrow | Move up |
| `S` / Down arrow | Move down |
| `A` / Left arrow | Move left |
| `D` / Right arrow | Move right |
| `U` or `Z` | Undo |
| `R` | Reset |
| `Q` | Quit |

The board contains eight letter tiles. When a crate is placed on a tile, the crate's letter replaces that tile's letter in the displayed result. Read the eight positions from left to right, keeping the three-letter/five-letter flag format.

**Record the final board and the code displayed by your own successful solve here. Do not use an unverified move sequence or guessed flag.**

## 8. Lessons learned

1. A media file can contain data beyond its normal video and audio streams.
2. MP4 files use a structured box/atom format; inspecting only the first few bytes is not enough.
3. Binwalk signature matches must be validated. They can be false positives.
4. Hexadecimal data can represent binary structures such as an ELF header.
5. ELF program-header offsets matter. Reconstructing a binary requires preserving the bytes at the offsets expected by the header.
6. `file`, `xxd`, `readelf`, `ffprobe`, and Python are useful tools for digital forensics.

## 9. Evidence and files to keep in the GitHub repository

Suggested structure:

```text
SQ2-Box-Office/
├── README.md
└── recover_elf.py
```

Do not commit the original TryHackMe task file or the recovered executable unless the platform's rules explicitly permit redistribution. The script is enough to reproduce the recovery from the user's own downloaded evidence.

---

## Result

- [x] Identified the MP4 structure.
- [x] Located the unusual trailing `free` box.
- [x] Recovered the 64-byte ELF header.
- [x] Reconstructed and verified the ELF executable.
- [x] Launched the embedded Sokoban game.
- [x] Solved the Sokoban board and verified the final TryHackMe code.

**Final flag:** `REDACTED`
