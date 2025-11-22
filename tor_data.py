# tor_data.py

import requests
from datetime import datetime
from typing import List

from models import RelayNode


def _classify_role(flags: list[str]) -> str:
    flags_set = set(flags or [])
    if "Guard" in flags_set:
        return "guard"
    if "Exit" in flags_set:
        return "exit"
    if "MiddleOnly" in flags_set:
        return "middle"
    return "unknown"


def fetch_tor_relays(details_url: str) -> List[RelayNode]:
    """
    Fetch relay metadata from Onionoo 'details' endpoint and
    return a list of RelayNode objects.
    """
    params = {
        "type": "relay",
        "running": "true"
    }
    resp = requests.get(details_url, params=params, timeout=20)
    resp.raise_for_status()
    data = resp.json()

    relays = []
    for r in data.get("relays", []):
        role = _classify_role(r.get("flags", []))
        last_seen_str = r.get("last_seen")
        last_seen = None
        if last_seen_str:
            try:
                last_seen = datetime.fromisoformat(last_seen_str.replace("Z", "+00:00"))
            except Exception:
                last_seen = None

        relay = RelayNode(
            fingerprint=r.get("fingerprint"),
            nickname=r.get("nickname", ""),
            ip=r.get("or_addresses", ["0.0.0.0"])[0].split(":")[0],
            or_port=r.get("or_port", 0),
            role=role,
            bandwidth=r.get("observed_bandwidth"),
            country=r.get("country"),
            last_seen=last_seen
        )
        relays.append(relay)

    return relays
