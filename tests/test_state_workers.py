import threading
from unittest.mock import Mock

import pytest

import main
import scanner
from state import AppState


def test_alert_creation_does_not_hold_state_lock_during_enqueue(app, monkeypatch):
    calls = []
    def enqueue(*args):
        assert app.lock.acquire(blocking=False), 'enqueue called under state lock'
        app.lock.release()
        calls.append(args)
    monkeypatch.setattr(app, 'enqueue', enqueue)
    worker = threading.Thread(target=app.log_alert, args=('OBSERVATION', 'synthetic'), daemon=True)
    worker.start()
    worker.join(1)
    assert not worker.is_alive(), 'alert creation deadlocked'
    assert 'OBSERVATION' in app.security_alerts[0]
    assert calls[0][0:3] == ('log_security_event', 'OBSERVATION', 'synthetic')


def test_alert_list_is_bounded(app):
    for n in range(20):
        app.log_alert('OBSERVATION', str(n), db_write=False)
    assert len(app.security_alerts) == 15
    assert '19' in app.security_alerts[0]


def test_db_worker_error_is_reported_and_stops(app, tmp_path, monkeypatch):
    reported = threading.Event()
    original = app.report_error
    def report(message):
        original(message)
        reported.set()
    monkeypatch.setattr(app, 'report_error', report)
    app.start_database(str(tmp_path / 'db.sqlite'))
    app.enqueue('missing_method')
    assert reported.wait(2)
    app.stop_database()
    assert not app._worker.is_alive()
    assert any('Database write failed' in e for e in app.errors)


def test_no_database_created_by_state_constructor(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    AppState()
    assert not list(tmp_path.iterdir())


def test_database_initialization_failure(app, tmp_path):
    app.start_database(str(tmp_path / 'missing' / 'db.sqlite'))
    assert app._worker is None
    assert 'persistence disabled' in app.errors[0]


def test_channel_command_preserves_selected_channel(monkeypatch):
    run = Mock(return_value=Mock(returncode=0, stderr=''))
    monkeypatch.setattr(scanner.subprocess, 'run', run)
    scanner.set_channel('radio0', 149)
    assert run.call_args.args[0] == ['iw', 'dev', 'radio0', 'set', 'channel', '149']


def test_channel_failure_is_clear(monkeypatch):
    monkeypatch.setattr(scanner.subprocess, 'run', Mock(return_value=Mock(returncode=1, stderr='unsupported')))
    with pytest.raises(RuntimeError, match='unsupported'):
        scanner.set_channel('radio0', 149)


def test_hopper_stops_without_tuning_if_signalled(app, monkeypatch):
    stop = threading.Event()
    stop.set()
    tune = Mock()
    monkeypatch.setattr(scanner, 'set_channel', tune)
    worker = threading.Thread(target=scanner.channel_hopper, args=('radio0', [1, 6], stop))
    worker.start()
    worker.join(1)
    assert not worker.is_alive()
    tune.assert_not_called()


def test_hopper_error_signals_stop(app, monkeypatch):
    class ImmediateStop:
        def __init__(self): self.stopped = False
        def wait(self, timeout): return self.stopped
        def is_set(self): return self.stopped
        def set(self): self.stopped = True
    stop = ImmediateStop()
    monkeypatch.setattr(scanner, 'set_channel', Mock(side_effect=RuntimeError('unsupported')))
    scanner.channel_hopper('radio0', [1, 6], stop)
    assert stop.is_set() and 'unsupported' in app.errors[0]


def test_capture_failure_stops_workers(app, monkeypatch):
    import rich.live
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    monkeypatch.setattr(scanner, 'set_channel', lambda interface, channel: None)
    monkeypatch.setattr(scapy.all, 'sniff', Mock(side_effect=OSError('permission denied')))
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    class FakeLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def update(self, value): pass
    monkeypatch.setattr(rich.live, 'Live', FakeLive)
    assert main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01']) == 1
    assert any('permission denied' in e for e in app.errors)


def test_demo_keyboard_interrupt_exports_and_stops(app, tmp_path, monkeypatch):
    import rich.live
    class InterruptedLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): raise KeyboardInterrupt
        def __exit__(self, *args): pass
    monkeypatch.setattr(rich.live, 'Live', InterruptedLive)
    path = tmp_path / 'demo.json'
    assert main.main(['--demo-mode', '--export', str(path)]) == 0
    assert 'SIMULATION' in path.read_text()
    assert app._stopping.is_set()


def test_live_capture_passes_allowlist_to_packet_handler(app, packet_factory, monkeypatch):
    import rich.live
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    monkeypatch.setattr(scanner, 'set_channel', lambda interface, channel: None)
    def fake_sniff(*, iface, prn, store, timeout):
        assert store is False
        prn(packet_factory(address='02:00:00:00:00:02'))
        prn(packet_factory(address='02:00:00:00:00:01'))
        raise OSError('end synthetic capture')
    monkeypatch.setattr(scapy.all, 'sniff', fake_sniff)
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    class FakeLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def update(self, value): pass
    monkeypatch.setattr(rich.live, 'Live', FakeLive)
    assert main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01']) == 1
    assert list(app.discovered_aps) == ['02:00:00:00:00:01']


def test_live_start_does_not_relabel_previous_demo_data(app, monkeypatch):
    import rich.live
    import scapy.all
    import ui
    main.mock_data()
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    monkeypatch.setattr(scanner, 'set_channel', lambda interface, channel: None)
    monkeypatch.setattr(scapy.all, 'sniff', Mock(side_effect=OSError('synthetic stop')))
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    class FakeLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def update(self, value): pass
    monkeypatch.setattr(rich.live, 'Live', FakeLive)
    assert main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01']) == 1
    assert app.mode == 'LIVE CAPTURE' and not app.discovered_aps


def test_database_shutdown_drains_queue_and_can_restart(app, tmp_path):
    import sqlite3
    first = tmp_path / 'first.sqlite'
    app.start_database(str(first))
    for i in range(20):
        app.enqueue('update_network', f'02:00:00:00:00:{i:02x}', 'SYNTHETIC', 1,
                    'Unknown', ['Unknown'], False, i)
    app.stop_database()
    with sqlite3.connect(first) as db:
        assert db.execute('select count(*) from networks').fetchone()[0] == 20
    assert not any('not saved' in message for message in app.errors)
    second = tmp_path / 'second.sqlite'
    app.start_database(str(second))
    app.enqueue('update_network', '02:00:00:00:00:01', 'SYNTHETIC', 1, 'Unknown', ['Unknown'], False, 1)
    app.stop_database()
    with sqlite3.connect(second) as db:
        assert db.execute('select count(*) from networks').fetchone()[0] == 1


def test_fixed_channel_never_starts_hopper(app, monkeypatch):
    import rich.live
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    tune = Mock()
    hopper = Mock()
    monkeypatch.setattr(scanner, 'set_channel', tune)
    monkeypatch.setattr(scanner, 'channel_hopper', hopper)
    monkeypatch.setattr(scapy.all, 'sniff', Mock(side_effect=OSError('synthetic stop')))
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    class FakeLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def update(self, value): pass
    monkeypatch.setattr(rich.live, 'Live', FakeLive)
    assert main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01', '-b', '2.4G', '--channel', '6']) == 1
    tune.assert_called_once_with('radio0', 6)
    hopper.assert_not_called()


def test_ui_failure_is_reported_and_shutdown_runs(app, monkeypatch, capsys):
    import ui
    monkeypatch.setattr(ui, 'generate_ui', Mock(side_effect=RuntimeError('synthetic display error')))
    assert main.main(['--demo-mode']) == 1
    assert app._stopping.is_set()
    assert 'synthetic display error' in capsys.readouterr().err


def test_worker_start_failure_stops_already_started_capture(app, monkeypatch, capsys):
    import rich.live
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    monkeypatch.setattr(scanner, 'set_channel', lambda interface, channel: None)
    monkeypatch.setattr(scapy.all, 'sniff', lambda **kwargs: threading.Event().wait(.01))
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    original_start = threading.Thread.start
    captures = []
    def fail_hopper_start(thread):
        if thread.name == 'channel hopper':
            raise RuntimeError('synthetic thread failure')
        captures.append(thread)
        return original_start(thread)
    monkeypatch.setattr(threading.Thread, 'start', fail_hopper_start)
    assert main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01']) == 1
    assert captures and not captures[0].is_alive()
    assert 'synthetic thread failure' in capsys.readouterr().err


def test_database_worker_start_failure_reported_without_traceback(app, tmp_path, monkeypatch):
    original = threading.Thread.start
    def fail_database(thread):
        if thread.name == 'database':
            raise RuntimeError('synthetic start failure')
        return original(thread)
    monkeypatch.setattr(threading.Thread, 'start', fail_database)
    app.start_database(str(tmp_path / 'db.sqlite'))
    assert app._worker is None and app.database_failed
    assert any('synthetic start failure' in message for message in app.errors)
    app.stop_database()


def test_queue_overflow_sets_failure(app):
    import queue
    app._queue = queue.Queue(maxsize=1)
    app._worker = object()
    app.enqueue('update_network', 'first')
    app.enqueue('update_network', 'second')
    assert app.database_failed
    assert any('queue full' in message for message in app.errors)
    app._worker = None


def test_database_failure_produces_nonzero_exit(app, tmp_path, monkeypatch, capsys):
    import rich.live
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    monkeypatch.setattr(scanner, 'set_channel', lambda interface, channel: None)
    monkeypatch.setattr(scapy.all, 'sniff', lambda **kwargs: threading.Event().wait(.01))
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    original_start = threading.Thread.start
    def fail_database(thread):
        if thread.name == 'database':
            raise RuntimeError('synthetic start failure')
        return original_start(thread)
    monkeypatch.setattr(threading.Thread, 'start', fail_database)
    class InterruptLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): raise KeyboardInterrupt
        def __exit__(self, *args): pass
    monkeypatch.setattr(rich.live, 'Live', InterruptLive)
    result = main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01', '--channel', '1', '--database', str(tmp_path / 'db.sqlite')])
    assert result == 1
    captured = capsys.readouterr()
    assert 'synthetic start failure' in captured.err and 'Traceback' not in captured.err


def test_failed_database_write_results_in_nonzero_exit(app, tmp_path, packet_factory, monkeypatch, capsys):
    import database
    import rich.live
    import scapy.all
    import ui
    monkeypatch.setattr(main.sys, 'platform', 'linux')
    monkeypatch.setattr(main.Path, 'exists', lambda self: True)
    monkeypatch.setattr(main.shutil, 'which', lambda name: '/mock/iw')
    monkeypatch.setattr(scanner, 'validate_monitor_mode', lambda interface: None)
    monkeypatch.setattr(scanner, 'set_channel', lambda interface, channel: None)
    monkeypatch.setattr(ui, 'generate_ui', lambda *args: 'display')
    reported = threading.Event()
    original_report = app.report_database_error
    def report(message):
        original_report(message)
        reported.set()
    monkeypatch.setattr(app, 'report_database_error', report)
    def fail_write(*args):
        raise OSError('synthetic database failure')
    monkeypatch.setattr(database.DatabaseLogger, 'update_network', fail_write)
    def fake_sniff(*, prn, **kwargs):
        prn(packet_factory())
        reported.wait(1)
    monkeypatch.setattr(scapy.all, 'sniff', fake_sniff)
    class InterruptLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self):
            assert reported.wait(2)
            raise KeyboardInterrupt
        def __exit__(self, *args): pass
    monkeypatch.setattr(rich.live, 'Live', InterruptLive)
    assert main.main(['-i', 'radio0', '--bssid', '02:00:00:00:00:01', '--channel', '1', '--database', str(tmp_path / 'db.sqlite')]) == 1
    assert 'synthetic database failure' in capsys.readouterr().err
