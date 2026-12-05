"""Shared state and bounded asynchronous persistence.

The state lock protects in-memory data only. Never acquire it recursively or
hold it across I/O; the database worker owns all database operations.
"""
import queue
import threading
import time
from datetime import datetime


class AppState:
    def __init__(self):
        self.lock = threading.Lock()
        self.discovered_aps = {}
        self.hidden_ssids = {}
        self.security_alerts = []
        self.mode = 'LIVE'
        self.errors = []
        self.database_failed = False
        self._queue = queue.Queue(maxsize=1000)
        self._worker = None
        self._stopping = threading.Event()
        self._shutdown_deadline = None

    def report_error(self, message):
        with self.lock:
            self.errors.append(str(message))
            self.errors = self.errors[-10:]

    def report_database_error(self, message):
        with self.lock:
            self.database_failed = True
        self.report_error(message)

    def log_alert(self, alert_type, message, db_write=True):
        timestamp = datetime.now().timestamp()
        with self.lock:
            self.security_alerts.insert(0, f"[{datetime.now():%H:%M:%S}] {alert_type}: {message}")
            self.security_alerts = self.security_alerts[:15]
        if db_write:
            self.enqueue('log_security_event', alert_type, message, timestamp)

    def enqueue(self, method, *args):
        if self._worker is None or self._stopping.is_set():
            return
        try:
            self._queue.put_nowait((method, args))
        except queue.Full:
            self.report_database_error('Database queue full; observations dropped.')

    def start_database(self, path='homesync.db'):
        from database import DatabaseLogger
        if self._worker and self._worker.is_alive():
            self.report_database_error('Database worker is already running; cannot start another session.')
            return
        self._queue = queue.Queue(maxsize=1000)
        self._stopping.clear()
        self._shutdown_deadline = None
        self._worker = None
        try:
            db = DatabaseLogger(path)
        except Exception as exc:
            self.report_database_error(f'Database unavailable; persistence disabled: {exc}')
            return
        def run():
            while True:
                if self._stopping.is_set() and (self._queue.empty() or time.monotonic() >= self._shutdown_deadline):
                    break
                try:
                    method, args = self._queue.get(timeout=0.1)
                except queue.Empty:
                    continue
                try:
                    getattr(db, method)(*args)
                except Exception as exc:
                    self.report_database_error(f'Database write failed: {exc}')
                finally:
                    self._queue.task_done()
        self._worker = threading.Thread(target=run, name='database', daemon=True)
        try:
            self._worker.start()
        except RuntimeError as exc:
            self._worker = None
            self.report_database_error(f'Database worker could not start; persistence disabled: {exc}')

    def stop_database(self):
        self._shutdown_deadline = time.monotonic() + 2
        self._stopping.set()
        if self._worker:
            self._worker.join(timeout=3)
            if not self._queue.empty():
                self.report_database_error('Database stopped with queued observations not saved.')
            if self._worker.is_alive():
                self.report_database_error('Database worker did not stop; queued observations may be lost.')


state = AppState()
