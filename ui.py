from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.layout import Layout
from state import state

console = Console()


def generate_ui(interface, watchlist=None):
    with state.lock:
        aps = [dict(ap, rssi=list(ap['rssi']), crypto=list(ap['crypto'])) for ap in state.discovered_aps.values()]
        errors = list(state.errors)
        alerts = list(state.security_alerts)
        mode = state.mode
    table = Table(expand=True)
    for col in ('SSID', 'BSSID', 'Advertised channel', 'RSSI', 'Advertised security', 'WPS'):
        table.add_column(col)
    for ap in sorted(aps, key=lambda x: x['last_seen'], reverse=True)[:30]:
        rssi = f"{ap['rssi'][-1]} dBm" if ap['rssi'] else 'unknown'
        table.add_row(Text(ap['ssid'] + (' (hidden beacon)' if ap['hidden'] else '')),
                      Text(ap['mac']), str(ap['channel'] if ap['channel'] is not None else 'unknown'),
                      rssi, Text('/'.join(ap['crypto'])), 'advertised' if ap['wps'] else 'not observed')
    layout = Layout()
    layout.split_column(Layout(Panel(Text(f'HomeSync | {mode} | Interface: {interface} | {datetime.now():%H:%M:%S}')), size=3),
                        Layout(Panel(table, title='Observed access points')),
                        Layout(Panel(Text('\n'.join(errors + alerts) or 'No errors or events.')), size=6))
    return layout
