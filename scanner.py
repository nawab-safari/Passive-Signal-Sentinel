"""Passive beacon/probe-response observation; no packet transmission."""
import subprocess
import time
from state import state
from utils import resolve_oui

try:
    from scapy.all import Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt
except ImportError:
    Dot11 = Dot11Beacon = Dot11ProbeResp = Dot11Elt = None


def validate_monitor_mode(interface):
    try:
        result = subprocess.run(['iw', 'dev', interface, 'info'], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f'Cannot inspect interface {interface}: {exc}') from exc
    if result.returncode:
        raise RuntimeError(f'Cannot inspect interface {interface}: {result.stderr.strip() or "iw failed"}')
    if not any(line.strip() == 'type monitor' for line in result.stdout.splitlines()):
        raise RuntimeError(f'Interface {interface} is not in monitor mode. Configure an authorized local monitor interface first.')


def set_channel(interface, channel):
    try:
        result = subprocess.run(['iw', 'dev', interface, 'set', 'channel', str(channel)],
                                capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f'Cannot set channel {channel} on {interface}: {exc}') from exc
    if result.returncode:
        raise RuntimeError(f'Cannot set channel {channel} on {interface}: {result.stderr.strip() or "unsupported channel or insufficient permissions"}')


def channel_hopper(interface, channels, stop, worker_failed=None):
    for_loop = iter(channels)
    # The first channel was verified before capture starts.
    next(for_loop, None)
    remaining = list(for_loop) + channels[:1]
    while not stop.wait(1):
        for channel in remaining:
            if stop.is_set():
                return
            try:
                set_channel(interface, channel)
            except Exception as exc:
                if worker_failed is not None:
                    worker_failed.set()
                state.report_error(f'Channel hopping failed: {exc}')
                stop.set()
                return
            if stop.wait(1):
                return


_MISSING_SSID = object()


def _ssid(pkt):
    """Read only an SSID information element, not an arbitrary .info field."""
    elt = pkt.getlayer(Dot11Elt)
    while isinstance(elt, Dot11Elt):
        if elt.ID == 0:
            raw = bytes(elt.info or b'')
            return None if not raw or not raw.strip(b'\x00') else raw.decode('utf-8', errors='replace')
        elt = elt.payload
    return _MISSING_SSID


def packet_handler(pkt, allowed_bssids=None):
    try:
        if Dot11 is None or not pkt.haslayer(Dot11):
            return
        # Discard all other BSSIDs before extracting or retaining observation data.
        bssid = pkt[Dot11].addr2
        if allowed_bssids is not None and (not bssid or bssid.lower() not in allowed_bssids):
            return
        now = time.time()
        if pkt.haslayer(Dot11Beacon):
            handle_beacon(pkt, now)
        elif pkt.haslayer(Dot11ProbeResp):
            handle_probe_resp(pkt, now)
    except Exception as exc:
        state.report_error(f'Could not parse a packet: {exc}')


def handle_beacon(pkt, now):
    bssid = pkt[Dot11].addr2
    if not bssid:
        return
    ssid = _ssid(pkt)
    if ssid is _MISSING_SSID:
        return
    try:
        stats = pkt[Dot11Beacon].network_stats()
        channel = stats.get('channel')
        crypto = sorted(stats.get('crypto', set())) or ['Unknown']
    except Exception:
        channel, crypto = None, ['Unknown']
    wps = False
    elt = pkt.getlayer(Dot11Elt)
    while isinstance(elt, Dot11Elt):
        if elt.ID == 221 and bytes(elt.info or b'').startswith(b'\x00P\xf2\x04'):
            wps = True
        elt = elt.payload
    rssi = getattr(pkt, 'dBm_AntSignal', None)
    with state.lock:
        old = state.discovered_aps.get(bssid)
        if ssid is not None:
            state.hidden_ssids[bssid] = ssid
        known_ssid = ssid or (old and old['ssid']) or state.hidden_ssids.get(bssid) or '[hidden]'
        history = list(old['rssi']) if old else []
        if isinstance(rssi, (int, float)):
            history = (history + [rssi])[-20:]
        ap = {'ssid': known_ssid, 'mac': bssid, 'rssi': history, 'channel': channel,
              'hidden': ssid is None, 'last_seen': now, 'crypto': crypto, 'wps': wps,
              'vendor': resolve_oui(bssid)}
        state.discovered_aps[bssid] = ap
    state.enqueue('update_network', bssid, known_ssid, channel, ap['vendor'], crypto, wps, now)


def handle_probe_resp(pkt, now):
    bssid = pkt[Dot11].addr2
    ssid = _ssid(pkt)
    if not bssid or ssid is _MISSING_SSID or not ssid:
        return
    with state.lock:
        # Only associate a response with an AP already observed via beacon.
        ap = state.discovered_aps.get(bssid)
        if not ap:
            return
        state.hidden_ssids[bssid] = ssid
        ap['ssid'] = ssid
        ap['last_seen'] = max(ap['last_seen'], now)
        values = (bssid, ssid, ap['channel'], ap['vendor'], list(ap['crypto']), ap['wps'], ap['last_seen'])
    state.enqueue('update_network', *values)
