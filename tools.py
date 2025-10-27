# tools.py
import os
import shutil
import time
import json
from pathlib import Path
from datetime import datetime

LOG_DIR = Path("logs")
BACKUP_DIR = Path("backups")
SANDBOX_DIR = Path("sandbox")

LOG_DIR.mkdir(exist_ok=True)
BACKUP_DIR.mkdir(exist_ok=True)
SANDBOX_DIR.mkdir(exist_ok=True)

def now_ts():
    return datetime.utcnow().isoformat() + "Z"

def safe_write_text(path: Path, text: str, *, encoding="utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding=encoding) as f:
        f.write(text)

def backup_file(src: Path):
    """
    Copy src to backups/<relative_path>-<timestamp>.bak
    Returns backup path.
    """
    if not src.exists():
        return None
    rel = src.relative_to(SANDBOX_DIR) if SANDBOX_DIR in src.parents else src.name
    timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
    dest = BACKUP_DIR / f"{rel}.{timestamp}.bak"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    return dest

def list_backups_for(path: Path):
    prefix = f"{path.name}."
    out = []
    for p in BACKUP_DIR.glob(f"{path.name}.*.bak"):
        out.append(p)
    return sorted(out)

def restore_backup(backup_path: Path, restore_to: Path):
    restore_to.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(backup_path, restore_to)
    return restore_to

def append_log(entry: dict):
    logfile = LOG_DIR / (datetime.utcnow().strftime("%Y-%m-%d") + ".log.jsonl")
    logfile.parent.mkdir(parents=True, exist_ok=True)
    entry_with_ts = {"ts": now_ts(), **entry}
    with logfile.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry_with_ts) + "\n")

def safe_read_text(path: Path, *, encoding="utf-8"):
    if not path.exists():
        return None
    with path.open("r", encoding=encoding, errors="replace") as f:
        return f.read()
