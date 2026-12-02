"""Verify an archive against an independently trusted SHA-256 before extraction."""

import argparse
from hashlib import sha256
from pathlib import Path
import re
from stat import S_IFLNK, S_IFMT
from zipfile import ZipFile


def verify(path: Path, expected: str) -> int:
    if (not re.fullmatch(r"[0-9a-fA-F]{64}", expected)
            or path.stat().st_size > 8_000_000 or sha256(path.read_bytes()).hexdigest() != expected.lower()):
        raise ValueError("archive SHA-256 mismatch or size exceeds the acceptance limit")
    with ZipFile(path) as archive:
        entries = archive.infolist()
        names = {entry.filename for entry in entries}
        if (len({name.casefold() for name in names}) != len(entries)
                or sum(entry.file_size for entry in entries) > 20_000_000
                or any(entry.orig_filename != entry.filename
                       or S_IFMT(entry.external_attr >> 16) == S_IFLNK
                       or any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part)
                              or part.endswith(".")
                              or re.fullmatch(r"(?i:con|prn|aux|nul|com[0-9]|lpt[0-9])", part.split(".")[0])
                              for part in entry.filename.split("/"))
                       for entry in entries)
                or "SHA256SUMS" not in names):
            raise ValueError("unsafe archive inventory")
        files = {}
        for line in archive.read("SHA256SUMS").decode("ascii").splitlines():
            digest, separator, name = line.partition("  ")
            if not separator or not re.fullmatch(r"[0-9a-f]{64}", digest) or name in files:
                raise ValueError("invalid file digest manifest")
            files[name] = digest
        if files.keys() != names - {"SHA256SUMS"}:
            raise ValueError("manifest inventory mismatch")
        for name, digest in files.items():
            if sha256(archive.read(name)).hexdigest() != digest:
                raise ValueError("file SHA-256 mismatch")
        return len(files)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("sha256")
    args = cli.parse_args()
    try:
        print(f"Archive and {verify(args.archive, args.sha256)} payload file digests verified")
    except (OSError, ValueError) as error:
        cli.exit(1, f"{error}\n")
