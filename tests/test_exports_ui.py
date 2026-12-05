import builtins
import csv
import io
import json

import pytest
from rich.console import Console

import main
import ui


def render(renderable):
    output = io.StringIO()
    console = Console(file=output, width=160, height=30, force_terminal=False)
    console.print(renderable)
    return output.getvalue()


def test_demo_display_is_labeled(app):
    app.mode = 'SIMULATION'
    main.mock_data()
    output = render(ui.generate_ui('simulated-interface'))
    assert 'SIMULATION' in output and 'SIMULATED_NETWORK' in output
    assert 'LIVE CAPTURE' not in output


@pytest.mark.parametrize('mode', ['SIMULATION', 'LIVE CAPTURE'])
@pytest.mark.parametrize('empty', [True, False])
def test_json_export(app, tmp_path, mode, empty):
    app.mode = mode
    if not empty:
        main.mock_data()
    path = tmp_path / 'output.json'
    main.export_results(str(path))
    data = json.loads(path.read_text())
    assert data['mode'] == mode
    assert len(data['observations']) == (0 if empty else 1)
    assert all(row['mode'] == mode for row in data['observations'])


@pytest.mark.parametrize('mode', ['SIMULATION', 'LIVE CAPTURE'])
@pytest.mark.parametrize('empty', [True, False])
def test_csv_export(app, tmp_path, mode, empty):
    app.mode = mode
    if not empty:
        main.mock_data()
    path = tmp_path / 'output.csv'
    main.export_results(str(path))
    with path.open(newline='') as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1 and rows[0]['mode'] == mode
    assert rows[0]['ssid'] == ('' if empty else 'SIMULATED_NETWORK')


def test_export_does_not_overwrite(app, tmp_path):
    path = tmp_path / 'data.json'
    path.write_text('original')
    with pytest.raises(FileExistsError):
        main.export_results(str(path))
    assert path.read_text() == 'original'


def test_unwritable_path_reported_without_permission_assumptions(app, tmp_path, monkeypatch):
    original_open = builtins.open
    path = str(tmp_path / 'denied.json')
    def denied(file, *args, **kwargs):
        if str(file) == path:
            raise PermissionError('synthetic permission failure')
        return original_open(file, *args, **kwargs)
    monkeypatch.setattr(builtins, 'open', denied)
    with pytest.raises(PermissionError, match='synthetic permission failure'):
        main.export_results(path)


def test_main_reports_export_failure(app, tmp_path, monkeypatch, capsys):
    import rich.live
    class InterruptedLive:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): raise KeyboardInterrupt
        def __exit__(self, *args): pass
    monkeypatch.setattr(rich.live, 'Live', InterruptedLive)
    def fail_export(path):
        raise PermissionError('synthetic permission failure')
    monkeypatch.setattr(main, 'export_results', fail_export)
    assert main.main(['--demo-mode', '--export', str(tmp_path / 'denied.json')]) == 1
    assert 'Export failed: synthetic permission failure' in capsys.readouterr().err
