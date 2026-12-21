"""
DeceptNet-SDN
Central Project Configuration

All configurable network, SDN, ML, honeypot, logging,
and reporting parameters are maintained here.
"""

from pathlib import Path


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SCRIPTS_DIR = PROJECT_ROOT / "scripts"
DATASET_DIR = PROJECT_ROOT / "dataset"
LOG_DIR = PROJECT_ROOT / "logs"
REPORT_DIR = PROJECT_ROOT / "reports"

MODEL_FILE = SCRIPTS_DIR / "attack_detection_model.pkl"

DETECTION_LOG = LOG_DIR / "detection_log.csv"
HONEYPOT_LOG = LOG_DIR / "honeypot_log.csv"
ADAPTATION_LOG = LOG_DIR / "adaptations.jsonl"

HONEYPOT_PROFILE_FILE = LOG_DIR / "honeypot_profile.json"

ATTACK_GRAPH_FILE = REPORT_DIR / "attack_path_graph.png"
FORENSIC_REPORT_FILE = REPORT_DIR / "DeceptNet_Forensic_Report.pdf"
ATTACK_REPORT_FILE = REPORT_DIR / "DeceptNet_Attack_Report.txt"


# ============================================================
# SDN / OPEN vSWITCH
# ============================================================

SWITCH_NAME = "s1"

# OVS internal interface used as the gateway
SDN_GATEWAY_IP = "10.0.0.254"
SDN_NETWORK = "10.0.0.0/24"


# ============================================================
# MININET HOSTS
# ============================================================

TARGET_IP = "10.0.0.1"
TARGET_MAC = "06:a2:1d:2e:07:46"

HOST2_IP = "10.0.0.2"

MININET_ATTACKER_IP = "10.0.0.100"
MININET_ATTACKER_PORT = 3


# ============================================================
# KALI EXTERNAL ATTACKER
# ============================================================

KALI_IP = "10.0.2.7"
KALI_NETWORK = "10.0.2.0/24"
UBUNTU_IP = "10.0.2.15"

# Kali traffic enters the SDN network through the OVS
# internal gateway interface.
KALI_RETURN_PORT = SWITCH_NAME


# ============================================================
# HONEYPOT
# ============================================================

HONEYPOT_IP = "10.0.0.200"

HONEYPOT_MAC = "ee:a9:95:ca:ab:9e"

HONEYPOT_PORT = 4

HONEYPOT_SERVICE_PORTS = [
    2222,
    2323,
    8080,
    9001,
]

HONEYPOT_DEFAULT_PROFILE = "linux-server"


# ============================================================
# MONITORED ATTACK SOURCES
# ============================================================

MONITORED_SOURCES = {
    MININET_ATTACKER_IP: {
        "interface": "s1-eth3",
        "return_port": str(MININET_ATTACKER_PORT),
        "name": "Mininet Attacker",
    },

    KALI_IP: {
        "interface": "s1-eth1",
        "return_port": KALI_RETURN_PORT,
        "name": "Kali Linux",
    },
}


# ============================================================
# ML DETECTION
# ============================================================

ML_FEATURES = [
    "packet_rate",
    "unique_dst_ports",
    "syn_count",
    "tcp_count",
    "byte_count",
    "login_attempts",
]

ATTACK_CONFIDENCE_THRESHOLD = 0.70

CLASSIFY_EVERY_N_PACKETS = 5

MONITOR_WINDOW_SECONDS = 10


# ============================================================
# FINGERPRINTING / ADAPTIVE HONEYPOT
# ============================================================

FINGERPRINT_THRESHOLD = 2

FINGERPRINT_PATTERNS = [
    "uname",
    "/proc/cpuinfo",
    "/etc/os-release",
    "hostname",
    "ip addr",
    "ifconfig",
    "ps aux",
    "cat /proc",
    "lscpu",
    "lsb_release",
]


# ============================================================
# DIRECTORY INITIALIZATION
# ============================================================

def initialize_directories():
    """
    Create required project directories if they do not exist.
    """
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)


if __name__ == "__main__":
    initialize_directories()

    print("DeceptNet-SDN Configuration")
    print("=" * 50)
    print(f"Project Root       : {PROJECT_ROOT}")
    print(f"Switch             : {SWITCH_NAME}")
    print(f"SDN Gateway        : {SDN_GATEWAY_IP}")
    print(f"Target             : {TARGET_IP}")
    print(f"Mininet Attacker   : {MININET_ATTACKER_IP}")
    print(f"Kali Attacker      : {KALI_IP}")
    print(f"Honeypot           : {HONEYPOT_IP}")
    print(f"ML Threshold       : {ATTACK_CONFIDENCE_THRESHOLD}")
    print(f"Monitor Window     : {MONITOR_WINDOW_SECONDS}s")
    print("=" * 50)
