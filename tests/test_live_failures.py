"""Offline failure-path tests: no real interface, capture, or iw invocation."""
import json
import subprocess
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import main
import scanner

BSSID = '02:00:00:00:00:01'
LIVE_ARGS = ['-i', 'radio0', '--bssid', BSSID]


@pytest.fixture
def live_env(app, monkeypatch):
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    original_exists = main.Path.exists
    monkeypatch.setattr(main.Path, 'exists', lambda p: True if str(p) == '/sys/class/net/radio0' else original_exists(p))
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', Mock())
    monkeypatch.setattr(scanner, 'set_channel', Mock())
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    sniff = Mock(side_effect=AssertionError('unexpected capture'))
    monkeypatch.setattr(scapy.all, 'sniff', sniff)
    return sniff


def install_live(monkeypatch, enter):
    import rich.live
    class FakeLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self):
            enter()
            return self
        def __exit__(self, *args): pass
        def update(self, value): pass
    monkeypatch.setattr(rich.live, 'Live', FakeLive)


@pytest.mark.parametrize('case,expected', [
    ('os', 'requires Linux'), ('missing_iw', 'iw command is required'),
    ('not_monitor', 'not in monitor mode'), ('initial_channel', 'unsupported channel'),
])
def test_startup_failure_never_starts_workers(app, live_env, monkeypatch, capsys, case, expected):
    start_database = Mock()
    monkeypatch.setattr(app, 'start_database', start_database)
    thread_start = Mock()
    monkeypatch.setattr(threading.Thread, 'start', thread_start)
    if case == 'os':
        monkeypatch.setattr(main.sys, 'platform', 'darwin')
    elif case == 'missing_iw':
        monkeypatch.setattr(main.shutil, 'which', lambda name: None)
    elif case == 'not_monitor':
        scanner.validate_monitor_mode.side_effect = RuntimeError('not in monitor mode')
    else:
        scanner.set_channel.side_effect = RuntimeError('unsupported channel')
    assert main.main(LIVE_ARGS + ['--database', 'unused.sqlite']) == 2
    assert expected in capsys.readouterr().err
    start_database.assert_not_called()
    thread_start.assert_not_called()
    live_env.assert_not_called()


@pytest.mark.parametrize('function', [scanner.validate_monitor_mode, scanner.set_channel])
@pytest.mark.parametrize('exception', [OSError('synthetic OS failure'), subprocess.TimeoutExpired('iw', 3)])
def test_iw_os_error_or_timeout_is_actionable(monkeypatch, function, exception):
    monkeypatch.setattr(scanner.subprocess, 'run', Mock(side_effect=exception))
    args = ('radio0', 1) if function is scanner.set_channel else ('radio0',)
    with pytest.raises(RuntimeError, match='Cannot (inspect interface|set channel)'):
        function(*args)


def test_actual_iw_info_rejects_non_monitor_mode(monkeypatch):
    monkeypatch.setattr(scanner.subprocess, 'run', Mock(return_value=SimpleNamespace(returncode=0, stdout='type managed\n', stderr='')))
    with pytest.raises(RuntimeError, match='not in monitor mode'):
        scanner.validate_monitor_mode('radio0')


def test_capture_failure_after_observation_exports_and_cleans_up(app, live_env, packet_factory, monkeypatch, tmp_path, capsys):
    import scapy.all
    def sniff(*, prn, **kwargs):
        prn(packet_factory())
        raise OSError('synthetic capture failure')
    monkeypatch.setattr(scapy.all, 'sniff', sniff)
    install_live(monkeypatch, lambda: None)
    out = tmp_path / 'snapshot.json'
    db = tmp_path / 'history.sqlite'
    assert main.main(LIVE_ARGS + ['--channel', '1', '--database', str(db), '--export', str(out)]) == 1
    data = json.loads(out.read_text())
    assert data['mode'] == 'LIVE CAPTURE'
    assert [row['ssid'] for row in data['observations']] == ['SYNTHETIC_SSID']
    assert app._worker and not app._worker.is_alive()
    assert 'synthetic capture failure' in capsys.readouterr().err


def test_capture_failure_before_ctrl_c_still_fails(app, live_env, monkeypatch, capsys):
    import scapy.all
    reported = threading.Event()
    original_report = app.report_error
    def report(message):
        original_report(message)
        reported.set()
    monkeypatch.setattr(app, 'report_error', report)
    monkeypatch.setattr(scapy.all, 'sniff', Mock(side_effect=OSError('synthetic capture failure')))
    def interrupt_after_failure():
        assert reported.wait(2)
        raise KeyboardInterrupt
    install_live(monkeypatch, interrupt_after_failure)
    assert main.main(LIVE_ARGS + ['--channel', '1']) == 1
    assert 'synthetic capture failure' in capsys.readouterr().err


def test_later_unexpected_hopper_failure_stops_live_capture(app, live_env, monkeypatch, capsys):
    import scapy.all
    import ui
    hop_failed = threading.Event()
    def tune(interface, channel):
        if channel != 1:
            hop_failed.set()
            raise ValueError('synthetic unexpected channel error')
    monkeypatch.setattr(scanner, 'set_channel', tune)
    monkeypatch.setattr(scapy.all, 'sniff', lambda **kwargs: hop_failed.wait(.02))
    install_live(monkeypatch, lambda: None)
    # Avoid waiting for the one-second dwell while preserving thread coordination.
    original_hopper = scanner.channel_hopper
    def hopper(interface, channels, stop, failed):
        class FastStop:
            def wait(self, timeout): return stop.wait(.001)
            def is_set(self): return stop.is_set()
            def set(self): stop.set()
        original_hopper(interface, channels, FastStop(), failed)
    monkeypatch.setattr(scanner, 'channel_hopper', hopper)
    assert main.main(LIVE_ARGS + ['-b', '2.4G']) == 1
    assert 'synthetic unexpected channel error' in capsys.readouterr().err


def test_capture_join_timeout_is_reported(app, live_env, monkeypatch, capsys):
    # Fake the thread rather than creating a genuinely stuck worker.
    class StuckThread:
        def __init__(self, *args, **kwargs): self.name = kwargs['name']
        def start(self): pass
        def join(self, timeout): assert timeout == 5
        def is_alive(self): return True
    monkeypatch.setattr(main, 'threading', SimpleNamespace(Event=threading.Event, Thread=StuckThread))
    def interrupt(): raise KeyboardInterrupt
    install_live(monkeypatch, interrupt)
    assert main.main(LIVE_ARGS + ['--channel', '1']) == 1
    assert 'capture did not stop' in capsys.readouterr().err


def test_packet_handler_exception_is_reported_and_next_frame_processed(app, packet_factory):
    broken = Mock()
    broken.haslayer.side_effect = ValueError('synthetic packet failure')
    scanner.packet_handler(broken, {BSSID})
    scanner.packet_handler(packet_factory(), {BSSID})
    assert 'synthetic packet failure' in app.errors[0]
    assert app.discovered_aps[BSSID]['ssid'] == 'SYNTHETIC_SSID'


def test_empty_capture_is_responsive_and_never_simulates(app, live_env, monkeypatch):
    import scapy.all
    called = threading.Event()
    count = 0
    def sniff(**kwargs):
        nonlocal count
        count += 1
        if count >= 3:
            called.set()
        called.wait(.01)
    monkeypatch.setattr(scapy.all, 'sniff', sniff)
    def interrupt():
        assert called.wait(2)
        raise KeyboardInterrupt
    install_live(monkeypatch, interrupt)
    assert main.main(LIVE_ARGS + ['--channel', '1']) == 0
    assert count >= 3 and app.mode == 'LIVE CAPTURE' and not app.discovered_aps


def test_hopper_failure_before_ctrl_c_still_fails(app, live_env, monkeypatch, capsys):
    import scapy.all
    reported = threading.Event()
    original_report = app.report_error
    def report(message):
        original_report(message)
        reported.set()
    monkeypatch.setattr(app, 'report_error', report)
    def tune(interface, channel):
        if channel != 1:
            raise ValueError('synthetic hopper failure')
    monkeypatch.setattr(scanner, 'set_channel', tune)
    monkeypatch.setattr(scapy.all, 'sniff', lambda **kwargs: reported.wait(.01))
    original_hopper = scanner.channel_hopper
    def hopper(interface, channels, stop, failed):
        class FastStop:
            def wait(self, timeout): return stop.wait(.001)
            def is_set(self): return stop.is_set()
            def set(self): stop.set()
        original_hopper(interface, channels, FastStop(), failed)
    monkeypatch.setattr(scanner, 'channel_hopper', hopper)
    def interrupt():
        assert reported.wait(2)
        raise KeyboardInterrupt
    install_live(monkeypatch, interrupt)
    assert main.main(LIVE_ARGS + ['-b', '2.4G']) == 1
    assert 'synthetic hopper failure' in capsys.readouterr().err
