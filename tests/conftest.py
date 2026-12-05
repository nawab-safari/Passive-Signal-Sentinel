"""Shared offline fixtures. All identifiers and names are synthetic."""
import pytest
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp, RadioTap

import main
import scanner
import ui
from state import AppState


@pytest.fixture
def app(monkeypatch):
    state = AppState()
    for module in (main, scanner, ui):
        monkeypatch.setattr(module, 'state', state)
    yield state
    state.stop_database()


@pytest.fixture
def packet_factory():
    def create(ssid=b'SYNTHETIC_SSID', response=False, address='02:00:00:00:00:01', extra=None):
        body = Dot11ProbeResp() if response else Dot11Beacon()
        packet = (RadioTap() / Dot11(type=0, subtype=5 if response else 8,
                                     addr2=address, addr3=address) / body /
                  Dot11Elt(ID='SSID', info=ssid))
        return packet / extra if extra is not None else packet
    return create
