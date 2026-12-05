"""Local passive Wi-Fi observation. Simulation requires explicit opt-in."""
import argparse
import csv
import json
import os
from pathlib import Path
import re
import shutil
import sys
import threading
import time

from constants import CHANNELS_2G, CHANNELS_5G, DEFAULT_CHANNELS
from state import state


def mac_address(value):
    if not re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}', value):
        raise argparse.ArgumentTypeError('MAC address must be six colon-separated hexadecimal octets')
    return value.lower()


def bssid_address(value):
    mac = mac_address(value)
    if int(mac[:2], 16) & 1 or mac == '00:00:00:00:00:00':
        raise argparse.ArgumentTypeError('BSSID must be a nonzero unicast MAC address')
    return mac


def interface_name(value):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value) or value in ('.', '..'):
        raise argparse.ArgumentTypeError('invalid Linux interface name (1–15 letters, digits, _, - or .)')
    return value


def export_path(value):
    path = Path(value)
    if path.suffix.lower() not in ('.json', '.csv'):
        raise argparse.ArgumentTypeError('export path must end in .json or .csv')
    if not path.parent.is_dir():
        raise argparse.ArgumentTypeError('export parent directory does not exist')
    if path.exists() or path.is_symlink():
        raise argparse.ArgumentTypeError('export path already exists; choose a new file')
    return value


def setup_args(argv=None):
    parser = argparse.ArgumentParser(description='Passive local Wi-Fi observations for authorized use')
    parser.add_argument('-i', '--interface', default='wlan0mon', type=interface_name)
    parser.add_argument('--bssid', nargs='+', type=bssid_address, help='Authorized AP BSSID(s); required for live capture')
    parser.add_argument('-b', '--band', choices=['2.4G', '5G', 'ALL'], default='ALL', help='Select predefined channel subset, not full band coverage')
    parser.add_argument('--channel', type=int, help='Stay on a single channel instead of hopping')
    parser.add_argument('--export', type=export_path, help='Write a new CSV or JSON snapshot')
    parser.add_argument('--database', metavar='PATH', help='Opt in to persistent SQLite AP observations at PATH')
    parser.add_argument('--demo-mode', action='store_true', help='Use explicitly labeled simulated data; no capture')
    parser.add_argument('-w', '--watchlist', nargs='+', type=mac_address, help=argparse.SUPPRESS)
    parser.add_argument('--pcap', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.watchlist:
        parser.error('device watchlists and probe profiling are no longer supported')
    if args.pcap:
        parser.error('raw PCAP capture is disabled to prevent collection of sensitive payloads')
    if args.channel is not None:
        supported = CHANNELS_2G if args.band == '2.4G' else CHANNELS_5G if args.band == '5G' else CHANNELS_2G + CHANNELS_5G
        if args.channel not in supported:
            parser.error('--channel is not in the selected band’s supported channel list')
        if args.demo_mode:
            parser.error('--channel is only applicable to live capture')
    if not args.demo_mode and not args.bssid:
        parser.error('live capture requires --bssid with at least one authorized AP BSSID')
    if args.demo_mode and args.bssid:
        parser.error('--bssid is only applicable to live capture')
    if args.database and (not Path(args.database).parent.is_dir() or Path(args.database).is_dir()):
        parser.error('database path must be a file in an existing directory')
    if args.database and args.demo_mode:
        parser.error('--database cannot be used with --demo-mode')
    return args


def mock_data():
    with state.lock:
        state.discovered_aps['02:00:00:00:00:01'] = {
            'ssid': 'SIMULATED_NETWORK', 'mac': '02:00:00:00:00:01', 'rssi': [-55],
            'channel': 1, 'hidden': False, 'last_seen': time.time(),
            'crypto': ['simulated'], 'wps': False, 'vendor': 'Unknown'}


def csv_safe_text(value):
    """Mitigate spreadsheet formulas in untrusted text; JSON keeps the original."""
    if value and (value[0] in '\t\r\n' or value.lstrip().startswith(('=', '+', '-', '@'))):
        return "'" + value
    return value


def export_results(filepath):
    with state.lock:
        mode = state.mode
        data = [{'mode': mode, 'ssid': ap['ssid'], 'bssid': ap['mac'],
                 'advertised_channel': ap['channel'], 'rssi_dbm': ap['rssi'][-1] if ap['rssi'] else None,
                 'advertised_security': '/'.join(ap['crypto']), 'wps_observed': ap['wps'],
                 'hidden_beacon': ap['hidden']} for ap in state.discovered_aps.values()]
    # Exclusive creation prevents accidental overwrite, including a race after validation.
    with open(filepath, 'x', encoding='utf-8', newline='') as f:
        if filepath.lower().endswith('.csv'):
            fields = ['mode', 'ssid', 'bssid', 'advertised_channel', 'rssi_dbm', 'advertised_security', 'wps_observed', 'hidden_beacon']
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            safe_data = [dict(row, ssid=csv_safe_text(row['ssid'])) for row in data]
            writer.writerows(safe_data or [{'mode': mode}])
        else:
            json.dump({'mode': mode, 'observations': data}, f, indent=2)


def main(argv=None):
    args = setup_args(argv)
    try:
        from scapy.all import sniff
        from rich.live import Live
        from ui import generate_ui, console
        from scanner import set_channel, channel_hopper, packet_handler
    except ImportError as exc:
        print(f'Missing dependency ({exc.name}). Install with: python3 -m pip install -r requirements.txt', file=sys.stderr)
        return 2
    stop = threading.Event()
    worker_failed = threading.Event()
    workers = []
    # A programmatic second invocation must not relabel old demo observations as live.
    with state.lock:
        state.discovered_aps.clear()
        state.hidden_ssids.clear()
        state.security_alerts.clear()
        state.errors.clear()
        state.database_failed = False
        state.mode = 'SIMULATION' if args.demo_mode else 'LIVE CAPTURE'
    channels = [args.channel] if args.channel is not None else (CHANNELS_2G if args.band == '2.4G' else CHANNELS_5G if args.band == '5G' else DEFAULT_CHANNELS)
    if args.demo_mode:
        mock_data()
    else:
        if not sys.platform.startswith('linux'):
            print('Live capture requires Linux, iw, and a local monitor-mode interface. Use --demo-mode for simulation.', file=sys.stderr)
            return 2
        if not Path('/sys/class/net', args.interface).exists():
            print(f'Interface {args.interface!r} not found. Select an existing local monitor-mode interface with -i.', file=sys.stderr)
            return 2
        if not shutil.which('iw'):
            print('The iw command is required to select channels; install it and retry.', file=sys.stderr)
            return 2
        try:
            from scanner import validate_monitor_mode
            validate_monitor_mode(args.interface)
            set_channel(args.interface, channels[0])
        except RuntimeError as exc:
            print(exc, file=sys.stderr)
            return 2
        allowed_bssids = frozenset(args.bssid)
        def capture():
            try:
                while not stop.is_set():
                    sniff(iface=args.interface, prn=lambda packet: packet_handler(packet, allowed_bssids), store=False, timeout=1)
            except Exception as exc:
                worker_failed.set()
                state.report_error(f'Capture failed on {args.interface}: {exc}. Check monitor mode and permissions.')
                stop.set()
        workers = [threading.Thread(target=capture, name='capture', daemon=True)]
        if args.channel is None:
            workers.append(threading.Thread(target=channel_hopper, args=(args.interface, channels, stop, worker_failed), name='channel hopper', daemon=True))
    failed = False
    started_workers = []
    try:
        if args.database:
            state.start_database(args.database)
        for worker in workers:
            worker.start()
            started_workers.append(worker)
        with Live(generate_ui(args.interface), refresh_per_second=2, screen=True) as live:
            while not stop.wait(0.5):
                live.update(generate_ui(args.interface))
        failed = not args.demo_mode
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        state.report_error(f'Could not start or refresh the terminal monitor: {exc}')
        failed = True
    finally:
        stop.set()
        for worker in started_workers:
            worker.join(timeout=5)
            if worker.is_alive():
                state.report_error(f'{worker.name} did not stop; data may be incomplete.')
                failed = True
        state.stop_database()
        if args.export:
            try:
                export_results(args.export)
                console.print(f'Exported {state.mode} snapshot to {args.export}')
            except (OSError, ValueError) as exc:
                state.report_error(f'Export failed: {exc}')
                failed = True
        with state.lock:
            errors = list(state.errors)
            failed = failed or state.database_failed or worker_failed.is_set()
        for error in errors:
            print(error, file=sys.stderr)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
