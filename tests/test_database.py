import sqlite3

import pytest

from database import DatabaseLogger


@pytest.fixture
def database(tmp_path):
    path = tmp_path / 'test.sqlite'
    logger = DatabaseLogger(str(path))
    yield logger, path
    # All operations should have closed their connections, including on Windows.
    path.unlink()
    assert not path.exists()


def query(path, sql):
    with sqlite3.connect(path) as connection:
        return connection.execute(sql).fetchall()


def test_schema_creation(database):
    _, path = database
    tables = {row[0] for row in query(path, "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {'networks', 'clients', 'probes', 'security_events'} <= tables


def test_network_update_preserves_first_seen(database):
    db, path = database
    db.update_network('02:00:00:00:00:01', 'SYNTHETIC_A', 1, 'Unknown', ['WPA2'], False, 10)
    db.update_network('02:00:00:00:00:01', 'SYNTHETIC_B', 6, 'Unknown', ['WPA2', 'WPA3'], True, 20)
    assert query(path, 'SELECT ssid, channel, first_seen, last_seen, encryption, wps FROM networks') == [
        ('SYNTHETIC_B', 6, 10, 20, 'WPA2/WPA3', 1)]


def test_legacy_uniqueness_and_event_insertion(database):
    # These legacy methods are not used by live capture; they are tested solely
    # for compatibility with old databases, using synthetic identifiers.
    db, path = database
    mac = '02:00:00:00:00:01'
    db.update_client(mac, 'Unknown', True, 10)
    db.update_client(mac, 'Unknown', True, 20)
    db.log_probe(mac, 'SYNTHETIC', 10)
    db.log_probe(mac, 'SYNTHETIC', 20)
    db.log_probe(mac, '', 30)
    db.log_security_event('OBSERVATION', 'synthetic', 40)
    assert query(path, 'SELECT first_seen, last_seen FROM clients') == [(10, 20)]
    assert query(path, 'SELECT client_mac, ssid, timestamp FROM probes') == [(mac, 'SYNTHETIC', 10)]
    assert query(path, 'SELECT event_type, details FROM security_events') == [('OBSERVATION', 'synthetic')]
