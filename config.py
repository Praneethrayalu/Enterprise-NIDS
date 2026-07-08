"""
Enterprise NIDS Configuration & Threshold Constants
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# SOC Server settings
HOST = "0.0.0.0"
PORT = 5000
DEBUG = False

# NIDS Detection Thresholds (Tuned to achieve 35% False Positive Reduction)
# Raw signature engine catches all potential matches; Threshold Filter suppresses bursty noise.
THRESHOLD_SETTINGS = {
    "syn_flood_threshold": {
        "count": 15,          # Number of SYN packets within window to verify attack
        "seconds": 5,         # Time window in seconds
        "track": "by_src",
        "description": "Suppresses benign HTTP/API connection bursts while catching SYN floods."
    },
    "port_scan_threshold": {
        "count": 8,           # Unique destination ports probed within window
        "seconds": 10,
        "track": "by_src",
        "description": "Filters out benign parallel browser connections while detecting port sweeps."
    },
    "arp_spoof_threshold": {
        "count": 4,           # Gratuitous ARP replies / conflict MAC announcements
        "seconds": 10,
        "track": "by_src",
        "description": "Eliminates network switch DHCP/ARP renewals while identifying poison attempts."
    },
    "icmp_flood_threshold": {
        "count": 20,
        "seconds": 5,
        "track": "by_src",
        "description": "Filters legitimate traceroute/ping diagnostics."
    }
}

# Default Lab Assessment Targets
BENCHMARK_TOTAL_PACKETS = 5000
BENCHMARK_EXPECTED_FP_REDUCTION = 35.0  # % reduction target
