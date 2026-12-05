from constants import OUI_DICT


def resolve_oui(mac):
    return OUI_DICT.get(mac[:8].upper(), 'Unknown') if mac else 'Unknown'
