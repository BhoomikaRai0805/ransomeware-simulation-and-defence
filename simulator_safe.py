# simulator_safe.py
import argparse
import time
import random
from pathlib import Path
from tools import SANDBOX_DIR, backup_file, append_log, safe_write_text, safe_read_text

SIM_MARKER = "=== SIMULATED ENCRYPTION - NON-DESTRUCTIVE (BACKED UP) ===\n"

def get_target_files(sandbox: Path):
    # return regular files recursively
    return [p for p in sandbox.rglob("*") if p.is_file()]

def simulate_one_file(path: Path):
    # backup original
    b = backup_file(path)
    try:
        orig = safe_read_text(path)
    except Exception:
        orig = None
    # write marker content
    safe_write_text(path, SIM_MARKER + f"(original backed up to {b.name if b else 'N/A'})\n")
    # rename to .locked if not already
    locked = path.with_name(path.name + ".locked")
    try:
        path.rename(locked)
        append_log({"action": "simulated_lock", "target": str(locked), "backup": str(b)})
        return locked
    except Exception as e:
        append_log({"action": "error_lock", "target": str(path), "error": str(e)})
        return None

def run_simulator(rate_per_sec: float, sandbox: Path):
    files = get_target_files(sandbox)
    if not files:
        print("No files found in sandbox. Place some sample files under sandbox/ (e.g., sandbox/test_docs/).")
        return
    print(f"Simulator will touch {len(files)} files at rate {rate_per_sec} files/sec (in round-robin)")
    idx = 0
    try:
        while True:
            path = files[idx % len(files)]
            simulate_one_file(path)
            idx += 1
            sleep = 1.0 / rate_per_sec if rate_per_sec > 0 else 1.0
            time.sleep(sleep)
    except KeyboardInterrupt:
        print("Simulator stopped by user.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe ransomware simulator (sandboxed, non-destructive).")
    parser.add_argument("--sandbox", default="sandbox", help="sandbox folder (relative)")
    parser.add_argument("--rate", type=float, default=1.0, help="files per second to simulate")
    args = parser.parse_args()
    sb = Path(args.sandbox)
    if not sb.exists():
        print(f"Sandbox {sb} does not exist. Create it and add some files (e.g., sandbox/test_docs/).")
    else:
        run_simulator(args.rate, sb)
