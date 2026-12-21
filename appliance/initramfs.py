"""Read a regular file from the pinned witness initramfs."""
# Copyright 2026 Protocol-X. See LICENSE.
import gzip
import hashlib
import io
import stat
import zlib


def read_entry(path, expected_sha256, filename, max_bytes):
    limit = 128 << 20
    with path.open("rb") as stream:
        compressed = stream.read(limit + 1)
    if len(compressed) > limit or hashlib.sha256(compressed).hexdigest() != expected_sha256:
        raise ValueError("referenced initramfs digest mismatch or size limit exceeded")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            archive = stream.read(limit + 1)
    except (EOFError, gzip.BadGzipFile, zlib.error) as error:
        raise ValueError("malformed measured initramfs compression") from error
    if len(archive) > limit:
        raise ValueError("measured initramfs exceeds the archive limit")

    wanted = filename.encode("ascii") + b"\0"
    index = 0
    result = None
    while index + 110 <= len(archive):
        header = archive[index:index + 110]
        if header[:6] != b"070701":
            break
        mode = int(header[14:22], 16)
        size = int(header[54:62], 16)
        name_size = int(header[94:102], 16)
        start = index + 110
        name = archive[start:start + name_size]
        start = (start + name_size + 3) & ~3
        end = start + size
        index = (end + 3) & ~3
        if end > len(archive) or not name or name[-1] != 0:
            break
        if name == wanted:
            if result is not None or size > max_bytes or not stat.S_ISREG(mode):
                raise ValueError(f"invalid measured initramfs entry {filename}")
            result = archive[start:end]
        if name == b"TRAILER!!!\0" and result is not None and size == 0 and not any(archive[index:]):
            return result
    raise ValueError(f"missing or malformed measured initramfs entry {filename}")
