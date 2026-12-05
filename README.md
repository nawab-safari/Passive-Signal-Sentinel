# HomeSync Passive Wi-Fi Monitor

HomeSync is a terminal tool for passive, local observations of access points you own or are explicitly authorized to monitor. **It does not jam signals, control SIM cards, disconnect devices, inject or transmit packets, or recover credentials.** It does not scan remote targets or determine whether an observed event is an attack.

## Requirements

- Python 3 with `pip`, Scapy and Rich (see installation below). Demo mode needs no Wi-Fi adapter, special permissions, or Linux.
- Live mode requires Linux, the `iw` utility, and a local Wi-Fi adapter and driver that support monitor mode and the selected channels. Support varies by adapter, driver, regulatory domain, and operating system; having Wi-Fi hardware does not guarantee it will work.
- The interface must already be in monitor mode. Configuring it is outside this tool. Channel changes and raw packet capture need suitable system permissions; depending on the system, elevated privileges or appropriate capabilities may be necessary. Do not grant more privileges than required.

## Install and run

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
```

**Try the TUI safely without an adapter:**

```sh
python3 main.py --demo-mode
```

Demo mode uses synthetic data only, makes no wireless capture, and shows `SIMULATION` in the UI and any export. It is not evidence of real events. Press Ctrl-C to stop.

**Live mode:** supply an existing local monitor-mode interface and one or more BSSIDs of access points you are authorized to monitor. Replace the illustrative BSSID below with your own authorized AP's BSSID; it is not a real target:

```sh
python3 main.py -i wlan0mon -b 2.4G --bssid 02:00:00:00:00:01
```

The program displays and retains only beacon and probe-response observations whose transmitter address matches the supplied BSSIDs. Radio hardware and Scapy may still receive other nearby frames briefly before they are discarded; use the tool only where you are authorized to monitor. BSSIDs can be spoofed, so the filter is not proof of identity or authorization. Live mode does not automatically switch to demo when permissions are missing. Use `python3 main.py --help` for options.

`python3 main.py --demo-mode` or the live command above starts the TUI; `python3 main.py` without a mode/allowlist reports a usage error. `npm start` and `npm run dev` instead start `server.py`, a static informational placeholder on port 3000; they do not start a monitor or a web dashboard. Node is not needed for the TUI. `npm run build` is a no-op. No AI service, API key, or environment configuration is used.

## Privacy and retention

By default, observations remain in memory until exit; no database or export is created. To opt in to persistence, pass `--database PATH` in live mode. Its parent directory must exist. The SQLite `networks` table stores BSSID, observed SSID (including one seen in a probe response), advertised channel and security, a small built-in vendor lookup, first/last seen times, and WPS indication. It does not store RSSI. Records remain until deleted; the database is not encrypted by the application. A bounded asynchronous queue may drop records on overload. Shutdown attempts to flush queued writes for up to two seconds; unsaved records are reported. Database initialization, write, queue overflow, or shutdown failures also result in a nonzero exit status.

To disable persistent history, omit `--database` on future runs. To clear an existing history, stop the program, then delete the specific database file you chose and any corresponding SQLite `-journal`, `-wal`, and `-shm` files. For example, **only if you chose `observations.db` and want to delete it**:

```sh
rm -i -- observations.db observations.db-journal observations.db-wal observations.db-shm
```

Remove any backups or exported copies separately. Normal file deletion does not guarantee secure erasure. Reusing a database from an older version can leave old client, probe, or security-event records intact; the current capture path does not add client or probe-request records. Fresh databases still contain empty legacy tables for compatibility. Protect or remove older data as appropriate.

An optional `--export new-file.json` or `--export new-file.csv` writes a snapshot at exit. Exports contain mode, BSSID, SSID, advertised channel and security, latest available RSSI, WPS indication, and hidden-beacon status; even empty exports include the mode. Existing files are not overwritten. Exports may identify networks, so store and delete them carefully. SSIDs are untrusted text. CSV exports prefix an apostrophe to SSIDs that could be interpreted as spreadsheet formulas, so those CSV values differ from the original; JSON preserves the original. Spreadsheet handling varies, so import CSV columns as text and exercise caution with untrusted exports. Ignore rules cover common database and capture extensions, but not arbitrary database names or CSV/JSON exports; keep these files outside the repository or add local ignore rules, and review `git status` before committing.

Raw PCAP writing is disabled, and the application does not persist packet payloads or credentials. It does not retain probe requests, client identifiers, or device watchlists. Probe *responses* from an allowed AP can provide an SSID, including for an AP whose beacons hide it.

## Interpretation and limitations

RSSI is an approximate, uncalibrated signal measurement, not reliable distance or proof of presence. Multiple APs sharing an SSID do not alone prove a rogue AP. Packet and event indicators are not definitive attack attribution; this version does not claim to detect attacks or completed handshakes. Advertised security and WPS indicators are not verification. Channel hopping uses predefined subsets, not complete band coverage. To stay on one supported channel instead, add `--channel 6` (with `-b 2.4G`, for example); the adapter and regulatory domain must support the selected channel. The displayed channel comes from the beacon and is not proof of the adapter's current frequency; an unsupported selected channel stops capture with an error.

## Troubleshooting

- **Missing Scapy or Rich:** activate the intended virtual environment and run `python3 -m pip install -r requirements.txt` with the same Python used to start the TUI.
- **Permission denied:** check permission to change channels and capture on the chosen interface. Use only the privileges your system requires; non-root operation does not imply demo mode.
- **Unsupported adapter or driver:** confirm the interface exists, its driver supports monitor mode, and `iw dev INTERFACE info` reports monitor mode. Adapter, driver and regulatory restrictions can prevent use of some listed channels.
- **No packets received:** confirm live mode, the correct authorized BSSID(s), monitor mode, permissions, adapter/channel support, and that the AP is transmitting and within reception range. Channel hopping can miss frames. No observations do not prove a network is absent.
- **Database/export errors:** check that the parent directory exists and is writable, and that an export path does not already exist. Check the displayed error and treat incomplete output cautiously.

## Offline tests

```sh
python3 -m pip install -r requirements-test.txt
python3 -m pytest -q
```

Tests use synthetic frames, mocks, and temporary files; they do not require root, an interface, radio access, or network calls.
