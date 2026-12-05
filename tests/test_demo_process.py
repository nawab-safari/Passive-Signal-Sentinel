"""Exercise the actual TUI in a pseudo-terminal; no radio or elevated privileges."""
import json
import os
import select
import signal
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='pseudo-terminal test requires POSIX')


def test_demo_tui_interrupt_and_export(tmp_path):
    import fcntl
    import pty
    import struct
    import termios

    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
    output = tmp_path / 'demo.json'
    proc = subprocess.Popen([sys.executable, 'main.py', '--demo-mode', '--export', str(output)],
                            stdin=slave, stdout=slave, stderr=slave,
                            env={**os.environ, 'TERM': 'xterm-256color'})
    os.close(slave)
    data = b''
    try:
        deadline = time.monotonic() + 10
        while b'SIMULATION' not in data and time.monotonic() < deadline and proc.poll() is None:
            if select.select([master], [], [], .1)[0]:
                data += os.read(master, 65536)
        assert b'SIMULATION' in data, f'demo display did not appear: {data!r}'
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=5) == 0
        assert json.loads(output.read_text())['mode'] == 'SIMULATION'
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)
