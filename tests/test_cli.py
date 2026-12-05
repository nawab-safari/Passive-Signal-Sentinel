import argparse
import subprocess
import sys

import pytest

import main


def test_defaults_and_valid_options(tmp_path):
    defaults = main.setup_args(['--bssid', '02:00:00:00:00:01'])
    assert defaults.band == 'ALL' and defaults.interface == 'wlan0mon'
    assert not defaults.demo_mode and defaults.database is None
    args = main.setup_args(['--demo-mode', '-i', 'radio_0', '-b', '5G', '--export', str(tmp_path / 'out.JSON')])
    assert args.demo_mode and args.interface == 'radio_0' and args.band == '5G'
    assert args.export.endswith('out.JSON')


@pytest.mark.parametrize('value', ['02:00:00:00:00:01', 'AA:BB:CC:DD:EE:FF'])
def test_mac_normalization(value):
    assert main.mac_address(value) == value.lower()


@pytest.mark.parametrize('value', ['', '02:00:00:00:00', '02:00:00:00:00:000',
                                    'gg:00:00:00:00:00', '020000000001',
                                    '02-00-00-00-00-01', ' 02:00:00:00:00:01'])
def test_malformed_macs_rejected(value):
    with pytest.raises(argparse.ArgumentTypeError):
        main.mac_address(value)


@pytest.mark.parametrize('args', [
    ['-i', '../radio'], ['-i', 'a' * 16], ['-i', '.'], ['-b', '6G'],
    [], ['--bssid', 'ff:ff:ff:ff:ff:ff'], ['--bssid', '00:00:00:00:00:00'],
    ['--bssid', 'invalid'], ['--demo-mode', '--bssid', '02:00:00:00:00:01'],
    ['--watchlist', 'not-a-mac'], ['--watchlist', '02:00:00:00:00:01'],
    ['--pcap', 'out.pcap'], ['--export', 'bad.txt'], ['--not-an-option'],
])
def test_invalid_options(args):
    with pytest.raises(SystemExit) as exc:
        main.setup_args(args)
    assert exc.value.code == 2


def test_invalid_paths_and_conflicting_options(tmp_path):
    existing = tmp_path / 'existing.json'
    existing.write_text('preserve')
    for args in (['--export', str(existing)], ['--export', str(tmp_path / 'missing' / 'out.json')],
                 ['--database', str(tmp_path)], ['--database', str(tmp_path / 'missing' / 'db')],
                 ['--demo-mode', '--database', str(tmp_path / 'db')]):
        with pytest.raises(SystemExit):
            main.setup_args(args)
    assert existing.read_text() == 'preserve'


def test_missing_dependencies_are_actionable():
    result = subprocess.run([sys.executable, '-S', 'main.py', '--demo-mode'],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 2
    assert 'pip install -r requirements.txt' in result.stderr
    assert 'Traceback' not in result.stderr


@pytest.mark.parametrize('band,channel', [('2.4G', '6'), ('5G', '36'), ('ALL', '14')])
def test_fixed_channel_validation_accepts_supported_band(band, channel):
    args = main.setup_args(['--bssid', '02:00:00:00:00:01', '-b', band, '--channel', channel])
    assert args.channel == int(channel)


@pytest.mark.parametrize('arguments', [
    ['--bssid', '02:00:00:00:00:01', '-b', '2.4G', '--channel', '36'],
    ['--bssid', '02:00:00:00:00:01', '-b', '5G', '--channel', '6'],
    ['--bssid', '02:00:00:00:00:01', '--channel', '999'],
    ['--demo-mode', '--channel', '1'],
])
def test_fixed_channel_validation_rejects_invalid_band(arguments):
    with pytest.raises(SystemExit):
        main.setup_args(arguments)


def test_missing_interface_is_actionable_without_capture():
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux interface path validation')
    result = subprocess.run([sys.executable, 'main.py', '-i', 'absent_wifi_123',
                             '--bssid', '02:00:00:00:00:01'],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 2
    assert 'not found' in result.stderr and 'Traceback' not in result.stderr
