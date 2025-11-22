# models.py

from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class RelayNode:
    fingerprint: str
    nickname: str
    ip: str
    or_port: int
    role: str  # "guard", "exit", "middle", "unknown"
    bandwidth: Optional[int]  # in bytes/second, can be None
    country: Optional[str]
    last_seen: Optional[datetime]


@dataclass
class FlowRecord:
    timestamp: datetime
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    length: int


@dataclass
class CorrelationResult:
    relay: RelayNode
    flow_count: int
    total_bytes: int
    avg_packet_size: float
    score: float  # 0–100
    confidence: float  # 0–100
