# config.py

ONIONOO_DETAILS_URL = "https://onionoo.torproject.org/details"
ONIONOO_BANDWIDTH_URL = "https://onionoo.torproject.org/bandwidth"

# Ports commonly used by Tor ORPorts - this is a simplification for the prototype
TOR_LIKE_PORTS = [9001, 9002, 9030, 80, 443]

# Correlation weights
TIMESTAMP_WEIGHT = 0.5
PACKET_SIZE_WEIGHT = 0.3
NODE_CAPACITY_WEIGHT = 0.2

# Time window in milliseconds for "near" events (prototype simplification)
DEFAULT_TIME_WINDOW_MS = 200

# Max relays to display in UI tables (for speed/readability)
MAX_RELAYS_DISPLAY = 200
