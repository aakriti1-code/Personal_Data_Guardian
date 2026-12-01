"""Phase IV: Real-time Folder Monitoring CLI Daemon (using watchdog with polling fallback)."""

import argparse
import json
import os
import sys
import time
from typing import Set

sys.path.insert(0, os.path.dirname(__file__))
from analyzer import analyze_single_file


def emit_event(event_type: str, filepath: str):
    if not os.path.isfile(filepath):
        return
    result = analyze_single_file(filepath)
    print(json.dumps({"event": event_type, "analysis": result}), flush=True)


def run_polling_monitor(folder: str, interval: float = 2.0):
    known: dict[str, float] = {}
    for root, _, files in os.walk(folder):
        for fname in files:
            p = os.path.join(root, fname)
            try:
                known[p] = os.path.getmtime(p)
            except OSError:
                pass
    print(json.dumps({"status": "watching", "mode": "polling", "folder": folder}), flush=True)
    while True:
        time.sleep(interval)
        current: Set[str] = set()
        for root, _, files in os.walk(folder):
            for fname in files:
                p = os.path.join(root, fname)
                current.add(p)
                try:
                    mtime = os.path.getmtime(p)
                except OSError:
                    continue
                if p not in known:
                    known[p] = mtime
                    emit_event("created", p)
                elif mtime > known[p]:
                    known[p] = mtime
                    emit_event("modified", p)


def main():
    parser = argparse.ArgumentParser(description="Real-time Folder Monitor for Personal Data Guardian")
    parser.add_argument("folder", help="Folder path to watch")
    args = parser.parse_args()

    folder = os.path.abspath(args.folder)
    if not os.path.isdir(folder):
        print(json.dumps({"error": f"Folder not found: {folder}"}), file=sys.stderr)
        sys.exit(1)

    try:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                if not event.is_directory:
                    time.sleep(0.2)
                    emit_event("created", event.src_path)

            def on_modified(self, event):
                if not event.is_directory:
                    time.sleep(0.2)
                    emit_event("modified", event.src_path)

        observer = Observer()
        observer.schedule(Handler(), folder, recursive=True)
        observer.start()
        print(json.dumps({"status": "watching", "mode": "watchdog", "folder": folder}), flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            observer.stop()
        observer.join()
    except ImportError:
        run_polling_monitor(folder)


if __name__ == "__main__":
    main()
