# pcap_parser.py

from typing import List
from datetime import datetime, timedelta
import random

import pyshark
import pandas as pd

from models import FlowRecord
from config import TOR_LIKE_PORTS


def parse_pcap(file_like) -> List[FlowRecord]:
    """
    Parse a PCAP/PCAPNG file object and return a list of FlowRecord entries.
    """
    flows: List[FlowRecord] = []

    import tempfile
    with tempfile.NamedTemporaryFile(delete=True) as tmp:
        tmp.write(file_like.read())
        tmp.flush()

        cap = pyshark.FileCapture(str(tmp.name), keep_packets=False)

        for pkt in cap:
            try:
                if not hasattr(pkt, "ip"):
                    continue

                if hasattr(pkt, "tcp"):
                    proto_layer = pkt.tcp
                    proto_name = "TCP"
                elif hasattr(pkt, "udp"):
                    proto_layer = pkt.udp
                    proto_name = "UDP"
                else:
                    continue

                src_ip = pkt.ip.src
                dst_ip = pkt.ip.dst
                src_port = int(proto_layer.srcport)
                dst_port = int(proto_layer.dstport)

                ts = datetime.fromtimestamp(float(pkt.sniff_timestamp))
                length = int(pkt.length)

                flows.append(
                    FlowRecord(
                        timestamp=ts,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=proto_name,
                        length=length
                    )
                )
            except Exception:
                continue

    return flows


# ------------ CSV HANDLING ---------------

def _looks_like_relay_csv(df: pd.DataFrame) -> bool:
    """
    Heuristic: check if this CSV looks like your relay export
    (Nickname, IP, ORPort, Role, Bandwidth, Country, Last Seen).
    """
    required = {"Nickname", "IP", "ORPort"}
    return required.issubset(set(df.columns))


def _generate_flows_from_relay_csv(df: pd.DataFrame) -> List[FlowRecord]:
    """
    DEMO-ONLY:
    Generate synthetic FlowRecord objects from a relay list CSV.

    - local 'client' IPs: 10.0.0.x
    - destination: relay IP + ORPort (or TOR-like port if ORPort=0)
    - protocol: TCP
    - timestamp: spread over time
    - length: random-ish packet sizes
    """
    flows: List[FlowRecord] = []
    base_time = datetime.utcnow()

    for i, row in df.iterrows():
        try:
            dst_ip = str(row["IP"])

            # ORPort from CSV (can be 0 in your export)
            try:
                orport_val = int(row["ORPort"])
            except Exception:
                orport_val = 0

            # If ORPort is 0 or missing, pick a typical TOR-like port
            if orport_val <= 0:
                dst_port = random.choice(TOR_LIKE_PORTS)
            else:
                dst_port = orport_val

            # Generate a few synthetic flows per relay
            num_flows = 3
            for j in range(num_flows):
                ts = base_time + timedelta(seconds=i * 5 + j)
                src_ip = f"10.0.0.{(i % 200) + 1}"
                src_port = 40000 + j
                length = random.randint(400, 1500)

                flows.append(
                    FlowRecord(
                        timestamp=ts,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol="TCP",
                        length=length
                    )
                )
        except Exception:
            continue

    return flows


def _parse_real_traffic_csv(df: pd.DataFrame) -> List[FlowRecord]:
    """
    Parse a CSV export of network traffic into FlowRecord entries.
    """
    def pick(*candidates):
        for c in candidates:
            if c in df.columns:
                return c
        return None

    ts_col = pick("frame.time_epoch", "timestamp", "time", "Time")
    src_ip_col = pick("ip.src", "src_ip", "Source", "source_ip")
    dst_ip_col = pick("ip.dst", "dst_ip", "Destination", "dest_ip")
    src_port_col = pick("tcp.srcport", "udp.srcport", "src_port", "Source Port", "srcport")
    dst_port_col = pick("tcp.dstport", "udp.dstport", "dst_port", "Destination Port", "dstport")
    length_col = pick("frame.len", "length", "Packet Length")
    proto_col = pick("protocol", "Protocol", "_ws.col.Protocol", "ip.proto")

    missing = [name for name, col in [
        ("timestamp", ts_col),
        ("source IP", src_ip_col),
        ("destination IP", dst_ip_col),
        ("source port", src_port_col),
        ("destination port", dst_port_col),
        ("length", length_col),
    ] if col is None]

    if missing:
        raise ValueError(
            f"CSV missing required columns (or they have unexpected names): {', '.join(missing)}"
        )

    flows: List[FlowRecord] = []

    for _, row in df.iterrows():
        try:
            ts_raw = row[ts_col]
            try:
                ts = datetime.fromtimestamp(float(ts_raw))
            except Exception:
                ts = datetime.fromisoformat(str(ts_raw))

            src_ip = str(row[src_ip_col])
            dst_ip = str(row[dst_ip_col])
            src_port = int(row[src_port_col])
            dst_port = int(row[dst_port_col])
            length = int(row[length_col])

            if proto_col and proto_col in df.columns:
                protocol = str(row[proto_col])
            else:
                protocol = "NA"

            flows.append(
                FlowRecord(
                    timestamp=ts,
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=protocol,
                    length=length
                )
            )
        except Exception:
            continue

    return flows


def parse_csv_flows(file_like) -> List[FlowRecord]:
    """
    Detect what kind of CSV this is and parse accordingly.
    """
    df = pd.read_csv(file_like)

    if _looks_like_relay_csv(df):
        # This matches your export (Nickname, IP, ORPort...)
        return _generate_flows_from_relay_csv(df)
    else:
        return _parse_real_traffic_csv(df)


def parse_network_file(uploaded_file) -> List[FlowRecord]:
    """
    Decide whether to parse as PCAP or CSV based on file extension.
    """
    name = uploaded_file.name.lower()
    if name.endswith(".csv"):
        return parse_csv_flows(uploaded_file)
    else:
        import io
        buf = io.BytesIO(uploaded_file.getvalue())
        return parse_pcap(buf)


def filter_tor_like_flows(flows: List[FlowRecord]) -> List[FlowRecord]:
    """
    Simple filter: keep flows that use Tor-like ports.
    """
    return [
        f for f in flows
        if f.dst_port in TOR_LIKE_PORTS or f.src_port in TOR_LIKE_PORTS
    ]
