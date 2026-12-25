"""ZIP validation and safe extraction for Step 0's upload path.

Every check here exists because the input is untrusted by definition: a zip-slip entry
could write outside the destination folder, a symlink could point anywhere on disk, and
an encrypted zip can't be scanned at all. Rejecting all of these is the only option at
this stage - the uploaded code is never run until Step 1, inside a sandbox.
"""
from __future__ import annotations

import stat
import zipfile
from pathlib import Path

from ..errors import FoolProofError

MAX_COMPRESSED_BYTES = 20 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_FILE_COUNT = 5000

_SYMLINK_MODE = stat.S_IFLNK


def validate_source(file, git_url) -> str:
    if bool(file) == bool(git_url):
        raise FoolProofError("one_source_needed", "Provide exactly one of: a ZIP file, or a Git URL.")
    return "zip" if file else "git"


def extract_zip_safely(zip_path: str | Path, dest_dir: str | Path) -> None:
    zip_path = Path(zip_path)
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    if zip_path.stat().st_size > MAX_COMPRESSED_BYTES:
        raise FoolProofError(
            "file_too_large",
            f"The ZIP is over the {MAX_COMPRESSED_BYTES // (1024 * 1024)} MB limit.",
            max_size_mb=MAX_COMPRESSED_BYTES // (1024 * 1024),
        )

    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as exc:
        raise FoolProofError("invalid_archive", "The file is not a valid ZIP archive.") from exc

    with zf:
        infos = zf.infolist()
        if not infos:
            raise FoolProofError("invalid_archive", "The ZIP archive is empty.")

        if any(info.flag_bits & 0x1 for info in infos):
            raise FoolProofError("archive_locked", "The ZIP is password-protected. Please provide one without a password.")

        if len(infos) > MAX_FILE_COUNT:
            raise FoolProofError("file_too_large", f"The ZIP unpacks to over {MAX_FILE_COUNT} files.")

        total_uncompressed = sum(info.file_size for info in infos)
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
            raise FoolProofError(
                "file_too_large",
                f"The ZIP unpacks to over {MAX_UNCOMPRESSED_BYTES // (1024 * 1024)} MB.",
            )

        for info in infos:
            if _is_unsafe_entry(info, dest_dir):
                raise FoolProofError("unsafe_archive", f"Unsafe path or symlink in the archive: {info.filename}")

        zf.extractall(dest_dir)

    if not any(dest_dir.rglob("*.py")):
        raise FoolProofError("no_python_code", "The archive contains no .py files.")


def _is_unsafe_entry(info: zipfile.ZipInfo, dest_dir: Path) -> bool:
    if info.filename.startswith("/") or ".." in Path(info.filename).parts:
        return True
    resolved = (dest_dir / info.filename).resolve()
    if dest_dir.resolve() not in resolved.parents and resolved != dest_dir.resolve():
        return True
    is_symlink = ((info.external_attr >> 16) & 0o170000) == _SYMLINK_MODE
    return is_symlink
