import threading

from scapy.all import Dot11, Dot11Elt, RadioTap

import scanner


def test_broadcast_beacon_updates_state(app, packet_factory):
    packet = packet_factory(extra=Dot11Elt(ID='DSset', info=b'\x06'))
    scanner.packet_handler(packet)
    ap = app.discovered_aps['02:00:00:00:00:01']
    assert ap['ssid'] == 'SYNTHETIC_SSID'
    assert not ap['hidden'] and ap['channel'] == 6
    assert ap['rssi'] == []
    scanner.packet_handler(packet)
    assert len(app.discovered_aps) == 1


def test_hidden_beacon_and_observed_probe_response(app, packet_factory):
    scanner.packet_handler(packet_factory(ssid=b''))
    ap = app.discovered_aps['02:00:00:00:00:01']
    assert ap['hidden'] and ap['ssid'] == '[hidden]'
    scanner.packet_handler(packet_factory(ssid=b'SYNTHETIC_SSID', response=True))
    assert app.discovered_aps[ap['mac']]['ssid'] == 'SYNTHETIC_SSID'
    scanner.packet_handler(packet_factory(ssid=b'\x00' * 4))
    assert app.discovered_aps[ap['mac']]['ssid'] == 'SYNTHETIC_SSID'
    assert app.discovered_aps[ap['mac']]['hidden']


def test_unobserved_probe_response_does_not_create_ap(app, packet_factory):
    scanner.packet_handler(packet_factory(response=True))
    assert not app.discovered_aps and not app.hidden_ssids


def test_packet_types_are_not_misclassified(app):
    scanner.packet_handler(RadioTap())
    scanner.packet_handler(RadioTap() / Dot11(type=2, addr2='02:00:00:00:00:01'))
    assert not app.discovered_aps and not app.security_alerts


def test_wps_advertisement_only(app, packet_factory):
    packet = packet_factory(extra=Dot11Elt(ID=221, info=b'\x00\x50\xf2\x04' + b'\x00'))
    scanner.packet_handler(packet)
    assert app.discovered_aps['02:00:00:00:00:01']['wps'] is True


def test_repeated_beacons_do_not_trigger_previous_alert_deadlock(app, packet_factory):
    packet = packet_factory()
    def process():
        for _ in range(400):
            scanner.packet_handler(packet)
    worker = threading.Thread(target=process, daemon=True)
    worker.start()
    worker.join(timeout=3)
    assert not worker.is_alive(), 'packet processing deadlocked'
    assert app.lock.acquire(timeout=0.2)
    app.lock.release()


def test_ssid_not_first_information_element(app):
    from scapy.all import Dot11Beacon
    packet = (RadioTap() / Dot11(type=0, subtype=8, addr2='02:00:00:00:00:01') /
              Dot11Beacon() / Dot11Elt(ID='DSset', info=b'\x01') /
              Dot11Elt(ID='SSID', info=b'SYNTHETIC_SSID'))
    scanner.packet_handler(packet)
    assert app.discovered_aps['02:00:00:00:00:01']['ssid'] == 'SYNTHETIC_SSID'


def test_authorized_bssid_allowlist_excludes_other_frames(app, packet_factory):
    allowed = frozenset({'02:00:00:00:00:01'})
    scanner.packet_handler(packet_factory(address='02:00:00:00:00:02'), allowed)
    scanner.packet_handler(packet_factory(address='02:00:00:00:00:02', response=True), allowed)
    assert not app.discovered_aps and not app.hidden_ssids
    scanner.packet_handler(packet_factory(address='02:00:00:00:00:01'), allowed)
    assert list(app.discovered_aps) == ['02:00:00:00:00:01']


def test_malformed_security_is_unknown_and_processing_continues(app, packet_factory, monkeypatch):
    from scapy.all import Dot11Beacon
    def broken_stats(_):
        raise ValueError('synthetic malformed security')
    monkeypatch.setattr(Dot11Beacon, 'network_stats', broken_stats)
    scanner.packet_handler(packet_factory())
    ap = app.discovered_aps['02:00:00:00:00:01']
    assert ap['crypto'] == ['Unknown'] and ap['channel'] is None
    scanner.packet_handler(packet_factory())
    assert len(app.discovered_aps) == 1
