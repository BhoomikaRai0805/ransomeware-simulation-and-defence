# defender.py
import time
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import threading
import psutil
from tools import SANDBOX_DIR, append_log, list_backups_for, restore_backup, safe_read_text, safe_write_text
from rich import print as rprint

# Configurable thresholds
WINDOW_SECONDS = 5
MODIFICATION_THRESHOLD = 5    # if >5 modifications in WINDOW_SECONDS -> alert
LOCKED_EXTENSION = ".locked"
SIMULATOR_IDENT = "simulator_safe.py"  # we will look for this in process cmdline

class SuspiciousMonitor(FileSystemEventHandler):
    def __init__(self):
        self.mod_events = []
        self.locked_events = []
        self.lock = threading.Lock()

    def on_modified(self, event):
        if event.is_directory:
            return
        with self.lock:
            self.mod_events.append(time.time())
        append_log({"event": "modified", "path": event.src_path})
    
    def on_moved(self, event):
        # file renamed or moved
        if event.is_directory:
            return
        with self.lock:
            self.mod_events.append(time.time())
            if event.dest_path.endswith(LOCKED_EXTENSION):
                self.locked_events.append(time.time())
        append_log({"event": "moved", "src": event.src_path, "dest": event.dest_path})

    def on_created(self, event):
        if event.is_directory:
            return
        with self.lock:
            self.mod_events.append(time.time())
        append_log({"event": "created", "path": event.src_path})

    def check_window(self):
        now = time.time()
        cutoff = now - WINDOW_SECONDS
        with self.lock:
            # keep only recent
            self.mod_events = [t for t in self.mod_events if t >= cutoff]
            self.locked_events = [t for t in self.locked_events if t >= cutoff]
            mod_count = len(self.mod_events)
            locked_count = len(self.locked_events)
        return mod_count, locked_count

def find_simulator_process():
    """
    Search running processes for one that references SIMULATOR_IDENT in cmdline.
    Returns psutil.Process or None.
    """
    for p in psutil.process_iter(attrs=["pid","name","cmdline"]):
        try:
            cmdline = " ".join(p.info.get("cmdline") or [])
            if SIMULATOR_IDENT in cmdline:
                return psutil.Process(p.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return None

def attempt_stop_process(proc: psutil.Process, timeout=3):
    try:
        rprint(f"[yellow]Attempting graceful termination of process PID {proc.pid}[/yellow]")
        proc.terminate()
        try:
            proc.wait(timeout=timeout)
            append_log({"action": "proc_terminated", "pid": proc.pid})
            rprint(f"[green]Terminated PID {proc.pid}[/green]")
            return True
        except psutil.TimeoutExpired:
            append_log({"action": "proc_terminate_timeout", "pid": proc.pid})
            rprint(f"[red]Timeout waiting for PID {proc.pid} to terminate[/red]")
            # Do NOT kill forcefully by default for safety; return False
            return False
    except Exception as e:
        append_log({"action": "proc_terminate_error", "error": str(e)})
        return False

def restore_recent_backups(paths):
    restored = []
    for p in paths:
        p = Path(p)
        backups = list_backups_for(p)
        if backups:
            latest = backups[-1]
            try:
                restore_backup(latest, p)
                restored.append(str(p))
                append_log({"action": "restored", "target": str(p), "from_backup": str(latest)})
            except Exception as e:
                append_log({"action": "restore_failed", "target": str(p), "error": str(e)})
    return restored

def run_defender(sandbox: Path):
    event_handler = SuspiciousMonitor()
    observer = Observer()
    observer.schedule(event_handler, str(sandbox), recursive=True)
    observer.start()
    rprint("[bold green]Defender started — monitoring sandbox for suspicious activity[/bold green]")
    try:
        while True:
            time.sleep(1)
            mod_count, locked_count = event_handler.check_window()
            if mod_count >= MODIFICATION_THRESHOLD or locked_count >= 3:
                rprint(f"[red]Alert: High modification activity detected ({mod_count} mods, {locked_count} 'locked')[/red]")
                append_log({"alert": "high_activity", "mod_count": mod_count, "locked_count": locked_count})
                # attempt to find simulator process
                proc = find_simulator_process()
                if proc:
                    rprint(f"[yellow]Simulator process found: PID {proc.pid}. Attempting stop...[/yellow]")
                    stopped = attempt_stop_process(proc)
                    if not stopped:
                        rprint("[yellow]Could not gracefully stop simulator; manual intervention required.[/yellow]")
                else:
                    rprint("[yellow]No simulator process found by name; will proceed to restore backups for recent targets.[/yellow]")
                # Attempt to restore files that have .locked extension in sandbox
                locked_files = list(Path(sandbox).rglob(f"*{LOCKED_EXTENSION}"))
                locked_paths = [str(p.with_suffix('')) for p in locked_files]  # original name without .locked; careful
                # attempt restore
                restored = restore_recent_backups(locked_paths)
                rprint(f"[green]Restored {len(restored)} files from backups (if available).[/green]")
                # reset counters
                with event_handler.lock:
                    event_handler.mod_events.clear()
                    event_handler.locked_events.clear()
    except KeyboardInterrupt:
        observer.stop()
        rprint("[bold]Defender stopped by user[/bold]")
    observer.join()

if __name__ == "__main__":
    sb = SANDBOX_DIR
    if not sb.exists():
        rprint(f"[red]Sandbox folder '{sb}' does not exist. Create it and add sample files under sandbox/test_docs/[/red]")
    else:
        run_defender(sb)
