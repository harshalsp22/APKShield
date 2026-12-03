"""Uploaded files are NEVER executed or installed. Only parsed as data, with limits."""
import zipfile
from fastapi import HTTPException
from ..config import settings

MAX_ENTRIES = 20000
MAX_RATIO = 200          # uncompressed / compressed, zip-bomb guard
MAX_UNCOMPRESSED = 600 * 1024 * 1024


def check_apk(path: str, size: int) -> None:
    if size > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, "File too large")
    with open(path, "rb") as f:
        if f.read(4) != b"PK\x03\x04":
            raise HTTPException(400, "Not an APK (zip) file")
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES:
                raise HTTPException(400, "Too many entries")
            total = sum(i.file_size for i in infos)
            comp = sum(i.compress_size for i in infos) or 1
            if total > MAX_UNCOMPRESSED or total / comp > MAX_RATIO:
                raise HTTPException(400, "Archive rejected (possible zip bomb)")
            if any(".." in i.filename or i.filename.startswith("/") for i in infos):
                raise HTTPException(400, "Unsafe path in archive")
    except zipfile.BadZipFile:
        raise HTTPException(400, "Corrupt archive")
