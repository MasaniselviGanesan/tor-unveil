# correlator.py

from typing import List, Dict
from collections import defaultdict

from models import FlowRecord, RelayNode, CorrelationResult
from config import (
    TIMESTAMP_WEIGHT,
    PACKET_SIZE_WEIGHT,
    NODE_CAPACITY_WEIGHT,
)


def _build_relay_indexes(relays: List[RelayNode]):
    """
    Build lookup dictionaries:
    - by (ip, or_port)
    - by ip only (best bandwidth relay per IP)
    """
    by_ip_port: Dict[tuple, RelayNode] = {}
    by_ip: Dict[str, RelayNode] = {}

    for r in relays:
        by_ip_port[(r.ip, r.or_port)] = r

        # if multiple relays share an IP, keep the highest-bandwidth one
        if r.ip not in by_ip or (r.bandwidth or 0) > (by_ip[r.ip].bandwidth or 0):
            by_ip[r.ip] = r

    return by_ip_port, by_ip


def correlate_flows_with_relays(
    flows: List[FlowRecord],
    relays: List[RelayNode]
) -> List[CorrelationResult]:
    """
    Prototype correlation algorithm:

    1. Map flows whose dst/src IP:port match known relay ORPorts.
    2. If that fails, fall back to matching on IP only.
    3. Aggregate per relay and compute heuristic scores.
    """
    if not flows or not relays:
        return []

    by_ip_port, by_ip = _build_relay_indexes(relays)

    relay_stats: Dict[str, Dict[str, float]] = defaultdict(
        lambda: {"flow_count": 0, "total_bytes": 0, "packet_sum": 0}
    )

    for f in flows:
        # First try strict (IP, port)
        key = (f.dst_ip, f.dst_port)
        relay = by_ip_port.get(key)

        if relay is None:
            key_rev = (f.src_ip, f.src_port)
            relay = by_ip_port.get(key_rev)

        # Fallback: IP-only match
        if relay is None:
            relay = by_ip.get(f.dst_ip) or by_ip.get(f.src_ip)

        if relay is None:
            continue

        stats = relay_stats[relay.fingerprint]
        stats["flow_count"] += 1
        stats["total_bytes"] += f.length
        stats["packet_sum"] += f.length

    if not relay_stats:
        return []

    # Normalisation
    max_flows = max(s["flow_count"] for s in relay_stats.values())
    max_bytes = max(s["total_bytes"] for s in relay_stats.values())
    max_bandwidth = max((r.bandwidth or 0) for r in relays) or 1

    results: List[CorrelationResult] = []
    relay_by_fp = {r.fingerprint: r for r in relays}

    for fp, stats in relay_stats.items():
        relay = relay_by_fp.get(fp)
        if not relay:
            continue

        flow_count = stats["flow_count"]
        total_bytes = stats["total_bytes"]
        avg_pkt = stats["packet_sum"] / flow_count if flow_count else 0

        flow_score = flow_count / max_flows if max_flows else 0
        volume_score = total_bytes / max_bytes if max_bytes else 0
        cap_score = (relay.bandwidth or 0) / max_bandwidth

        combined = (
            TIMESTAMP_WEIGHT * flow_score +
            PACKET_SIZE_WEIGHT * volume_score +
            NODE_CAPACITY_WEIGHT * cap_score
        )

        score_0_100 = combined * 100.0
        confidence = score_0_100

        results.append(
            CorrelationResult(
                relay=relay,
                flow_count=flow_count,
                total_bytes=total_bytes,
                avg_packet_size=avg_pkt,
                score=round(score_0_100, 2),
                confidence=round(confidence, 2),
            )
        )

    results.sort(key=lambda r: r.score, reverse=True)
    return results
