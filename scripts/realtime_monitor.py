#!/usr/bin/env python3

import csv
import subprocess
import sys
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
from scapy.all import IP, TCP, sniff


# ============================================================
# PROJECT CONFIGURATION
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import config


config.initialize_directories()

MODEL_FILE = config.MODEL_FILE
LOG_FILE = config.DETECTION_LOG

ATTACKER_IP = config.MININET_ATTACKER_IP
TARGET_IP = config.TARGET_IP
TARGET_MAC = config.TARGET_MAC

HONEYPOT_IP = config.HONEYPOT_IP
HONEYPOT_MAC = config.HONEYPOT_MAC

MONITOR_INTERFACE = config.MONITORED_SOURCES[
    ATTACKER_IP
]["interface"]

SWITCH_NAME = config.SWITCH_NAME

HONEYPOT_PORT_NUMBER = config.HONEYPOT_PORT

MININET_ATTACKER_PORT = config.MININET_ATTACKER_PORT

WINDOW_SECONDS = config.MONITOR_WINDOW_SECONDS

CLASSIFY_EVERY = config.CLASSIFY_EVERY_N_PACKETS

CONFIDENCE_THRESHOLD = config.ATTACK_CONFIDENCE_THRESHOLD


# ============================================================
# SDN RESPONSE CONFIGURATION
# ============================================================

# Separate cookies make the forward and reverse rules
# easy to identify and remove later.
FORWARD_COOKIE = "0xd001"
REVERSE_COOKIE = "0xd002"

SDN_PRIORITY = 200


# ============================================================
# LOAD ML MODEL
# ============================================================

print("Loading ML Model...")

model = joblib.load(MODEL_FILE)

print("ML Model loaded successfully.")


# ============================================================
# GLOBAL STATE
# ============================================================

packet_windows = defaultdict(deque)

detected_attackers = set()


# ============================================================
# STARTUP INFORMATION
# ============================================================

print()
print("=" * 55)
print("       DECEPTNET-SDN REAL-TIME ML MONITOR")
print("=" * 55)

print(
    f"Monitoring interface : {MONITOR_INTERFACE}"
)

print(
    f"Monitoring attacker  : {ATTACKER_IP}"
)

print(
    f"Target host          : {TARGET_IP}"
)

print(
    f"Honeypot             : {HONEYPOT_IP}"
)

print(
    f"OVS switch           : {SWITCH_NAME}"
)

print(
    f"Honeypot switch port : {HONEYPOT_PORT_NUMBER}"
)

print(
    f"Window size          : {WINDOW_SECONDS} seconds"
)

print(
    f"Classification rate   : Every {CLASSIFY_EVERY} packets"
)

print(
    f"Confidence threshold : {CONFIDENCE_THRESHOLD:.0%}"
)

print()
print("ML Features:")

for feature in config.ML_FEATURES:
    print(
        f"  - {feature}"
    )

print("=" * 55)
print()


# ============================================================
# DETECTION LOG
# ============================================================

def create_detection_log():
    """
    Create the detection CSV with the feature columns.
    """

    LOG_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if not LOG_FILE.exists():

        with open(
            LOG_FILE,
            "w",
            newline=""
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "timestamp",
                "source_ip",
                "packet_rate",
                "unique_dst_ports",
                "syn_count",
                "tcp_count",
                "byte_count",
                "login_attempts",
                "prediction",
                "confidence"
            ])


def log_detection(
    src_ip,
    features,
    prediction,
    confidence
):
    """
    Write one ML classification event to the detection log.
    """

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    LOG_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        LOG_FILE,
        "a",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            timestamp,
            src_ip,
            features["packet_rate"],
            features["unique_dst_ports"],
            features["syn_count"],
            features["tcp_count"],
            features["byte_count"],
            features["login_attempts"],
            prediction,
            f"{confidence:.4f}"
        ])


# ============================================================
# MAINTAIN SLIDING WINDOW
# ============================================================

def cleanup_window(src_ip):
    """
    Remove packets older than the configured window.
    """

    now = time.time()

    packets = packet_windows[src_ip]

    while packets:

        age = now - packets[0]["timestamp"]

        if age <= WINDOW_SECONDS:
            break

        packets.popleft()


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def calculate_features(src_ip):
    """
    Calculate the six ML features for one source.
    """

    cleanup_window(src_ip)

    packets = packet_windows[src_ip]

    if not packets:
        return None

    packet_rate = (
        len(packets) / WINDOW_SECONDS
    )

    unique_dst_ports = len({
        packet["dst_port"]
        for packet in packets
        if packet["dst_port"] is not None
    })

    syn_count = sum(
        packet["syn_count"]
        for packet in packets
    )

    tcp_count = sum(
        packet["tcp_count"]
        for packet in packets
    )

    byte_count = sum(
        packet["byte_count"]
        for packet in packets
    )

    login_attempts = sum(
        1
        for packet in packets
        if packet["dst_port"] in {
            22,
            23,
            2222,
            2323
        }
    )

    return {
        "packet_rate": packet_rate,
        "unique_dst_ports": unique_dst_ports,
        "syn_count": syn_count,
        "tcp_count": tcp_count,
        "byte_count": byte_count,
        "login_attempts": login_attempts
    }


# ============================================================
# RUN OVS COMMAND
# ============================================================

def run_ovs_command(arguments):
    """
    Execute an ovs-ofctl command and return its result.
    """

    return subprocess.run(
        [
            "sudo",
            "ovs-ofctl",
            "-O",
            "OpenFlow13"
        ] + arguments,
        capture_output=True,
        text=True
    )


# ============================================================
# INSTALL TRANSPARENT SDN REDIRECTION
# ============================================================

def install_sdn_redirect(src_ip):
    """
    Install paired OpenFlow rules for transparent deception.

    Forward direction:

        Attacker -> Legitimate Target

    is rewritten to:

        Attacker -> Honeypot

    Reverse direction:

        Honeypot -> Attacker

    is rewritten so that the attacker sees responses as
    coming from the original legitimate target.
    """

    print()
    print("=" * 60)
    print("        TRANSPARENT SDN REDIRECTION ACTIVATED")
    print("=" * 60)

    print(
        f"Attacker source : {src_ip}"
    )

    print(
        f"Original target : {TARGET_IP}"
    )

    print(
        f"Target MAC      : {TARGET_MAC}"
    )

    print(
        f"Honeypot        : {HONEYPOT_IP}"
    )

    print(
        f"Honeypot MAC    : {HONEYPOT_MAC}"
    )

    print(
        f"OVS switch      : {SWITCH_NAME}"
    )

    print(
        f"Attacker port    : {MININET_ATTACKER_PORT}"
    )

    print(
        f"Honeypot port    : {HONEYPOT_PORT_NUMBER}"
    )

    print("=" * 60)

    # --------------------------------------------------------
    # Forward rule
    #
    # Attacker:
    #   10.0.0.100 -> 10.0.0.1
    #
    # Rewrite:
    #   destination IP  -> 10.0.0.200
    #   destination MAC -> honeypot MAC
    #
    # Then output to honeypot port.
    # --------------------------------------------------------

    forward_flow = (
        f"cookie={FORWARD_COOKIE},"
        f"priority={SDN_PRIORITY},"
        f"ip,"
        f"nw_src={src_ip},"
        f"nw_dst={TARGET_IP},"
        f"actions="
        f"set_field:{HONEYPOT_IP}->ip_dst,"
        f"set_field:{HONEYPOT_MAC}->eth_dst,"
        f"output:{HONEYPOT_PORT_NUMBER}"
    )

    # --------------------------------------------------------
    # Reverse rule
    #
    # Honeypot:
    #   10.0.0.200 -> 10.0.0.100
    #
    # Rewrite:
    #   source IP  -> 10.0.0.1
    #   source MAC -> original target MAC
    #
    # Then output to attacker port.
    # --------------------------------------------------------

    reverse_flow = (
        f"cookie={REVERSE_COOKIE},"
        f"priority={SDN_PRIORITY},"
        f"ip,"
        f"in_port={HONEYPOT_PORT_NUMBER},"
        f"nw_src={HONEYPOT_IP},"
        f"nw_dst={src_ip},"
        f"actions="
        f"set_field:{TARGET_IP}->ip_src,"
        f"set_field:{TARGET_MAC}->eth_src,"
        f"output:{MININET_ATTACKER_PORT}"
    )

    print()
    print("Installing forward OpenFlow rule:")
    print(forward_flow)

    print()
    print("Installing reverse OpenFlow rule:")
    print(reverse_flow)

    try:

        # ----------------------------------------------------
        # Install forward rule
        # ----------------------------------------------------

        forward_result = run_ovs_command([
            "add-flow",
            SWITCH_NAME,
            forward_flow
        ])

        if forward_result.returncode != 0:

            print()
            print(
                "FORWARD SDN FLOW INSTALLATION FAILED"
            )

            print(
                forward_result.stderr.strip()
            )

            return False

        # ----------------------------------------------------
        # Install reverse rule
        # ----------------------------------------------------

        reverse_result = run_ovs_command([
            "add-flow",
            SWITCH_NAME,
            reverse_flow
        ])

        if reverse_result.returncode != 0:

            print()
            print(
                "REVERSE SDN FLOW INSTALLATION FAILED"
            )

            print(
                reverse_result.stderr.strip()
            )

            # Remove forward rule if reverse installation
            # failed so we don't leave a half-configured path.
            run_ovs_command([
                "del-flows",
                SWITCH_NAME,
                f"cookie={FORWARD_COOKIE}/-1"
            ])

            return False

        print()
        print(
            "TRANSPARENT SDN FLOWS INSTALLED SUCCESSFULLY"
        )

        print()
        print(
            f"Forward : {src_ip} -> {TARGET_IP}"
        )

        print(
            f"           rewritten to {HONEYPOT_IP}"
        )

        print(
            f"Reverse : {HONEYPOT_IP} -> {src_ip}"
        )

        print(
            f"           rewritten to source {TARGET_IP}"
        )

        return True

    except Exception as error:

        print()
        print(
            f"SDN ERROR: {error}"
        )

        return False


# ============================================================
# VERIFY SDN FLOWS
# ============================================================

def verify_sdn_flow(src_ip):
    """
    Verify that both transparent SDN rules exist in OVS.
    """

    try:

        result = run_ovs_command([
            "dump-flows",
            SWITCH_NAME
        ])

        if result.returncode != 0:

            print(
                "Unable to query OVS flow table."
            )

            return False

        flow_table = result.stdout

        forward_found = (
            src_ip in flow_table
            and TARGET_IP in flow_table
            and HONEYPOT_IP in flow_table
            and f"cookie={FORWARD_COOKIE}" in flow_table
        )

        reverse_found = (
            HONEYPOT_IP in flow_table
            and src_ip in flow_table
            and TARGET_IP in flow_table
            and f"cookie={REVERSE_COOKIE}" in flow_table
        )

        print()
        print(
            "SDN flow verification:"
        )

        print(
            f"  Forward flow : "
            f"{'FOUND' if forward_found else 'NOT FOUND'}"
        )

        print(
            f"  Reverse flow : "
            f"{'FOUND' if reverse_found else 'NOT FOUND'}"
        )

        if forward_found and reverse_found:

            print(
                "  Transparent redirect is active."
            )

            return True

        print(
            "  Transparent redirect is incomplete."
        )

        return False

    except Exception as error:

        print(
            f"SDN verification error: {error}"
        )

        return False


# ============================================================
# REMOVE SDN REDIRECTION
# ============================================================

def remove_sdn_redirect():
    """
    Remove both transparent deception rules.
    """

    print()
    print(
        "Removing DeceptNet transparent SDN flows..."
    )

    forward_result = run_ovs_command([
        "del-flows",
        SWITCH_NAME,
        f"cookie={FORWARD_COOKIE}/-1"
    ])

    reverse_result = run_ovs_command([
        "del-flows",
        SWITCH_NAME,
        f"cookie={REVERSE_COOKIE}/-1"
    ])

    if (
        forward_result.returncode == 0
        and reverse_result.returncode == 0
    ):

        print(
            "DeceptNet SDN redirection flows removed."
        )

        return True

    print(
        "Unable to remove one or more SDN flows."
    )

    return False


# ============================================================
# ML CLASSIFICATION
# ============================================================

def classify_features(features):
    """
    Run the trained Random Forest model.
    """

    sample = pd.DataFrame(
        [[
            features[feature]
            for feature in config.ML_FEATURES
        ]],
        columns=config.ML_FEATURES
    )

    prediction = int(
        model.predict(sample)[0]
    )

    probabilities = model.predict_proba(
        sample
    )[0]

    class_index = list(
        model.classes_
    ).index(
        prediction
    )

    confidence = float(
        probabilities[class_index]
    )

    return prediction, confidence


# ============================================================
# PROCESS NETWORK PACKET
# ============================================================

def process_packet(packet):

    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src

    # Current active capture is for the Mininet attacker.
    if src_ip != ATTACKER_IP:
        return

    dst_port = None

    syn_count = 0

    tcp_count = 0

    if packet.haslayer(TCP):

        tcp_count = 1

        dst_port = int(
            packet[TCP].dport
        )

        if packet[TCP].flags & 0x02:

            syn_count = 1

    packet_windows[src_ip].append({

        "timestamp": time.time(),

        "dst_port": dst_port,

        "syn_count": syn_count,

        "tcp_count": tcp_count,

        "byte_count": len(packet)
    })

    packet_count = len(
        packet_windows[src_ip]
    )

    # Classification is intentionally performed only
    # after every configured number of packets.
    if packet_count % CLASSIFY_EVERY != 0:
        return

    features = calculate_features(
        src_ip
    )

    if features is None:
        return

    prediction, confidence = classify_features(
        features
    )

    prediction_name = (
        "ATTACK"
        if prediction == 1
        else "NORMAL"
    )

    print()
    print(
        "-----------------------------------------------"
    )

    print(
        f"Source IP        : {src_ip}"
    )

    print(
        f"Packets in window: {packet_count}"
    )

    print(
        f"Packet rate      : "
        f"{features['packet_rate']:.2f}"
    )

    print(
        f"Unique dst ports : "
        f"{features['unique_dst_ports']}"
    )

    print(
        f"SYN count        : "
        f"{features['syn_count']}"
    )

    print(
        f"TCP count        : "
        f"{features['tcp_count']}"
    )

    print(
        f"Byte count       : "
        f"{features['byte_count']}"
    )

    print(
        f"Login attempts   : "
        f"{features['login_attempts']}"
    )

    print(
        f"Prediction       : {prediction_name}"
    )

    print(
        f"Confidence       : {confidence:.2%}"
    )

    # ========================================================
    # CONFIRMED ATTACK
    # ========================================================

    if (
        prediction == 1
        and confidence >= CONFIDENCE_THRESHOLD
    ):

        print()
        print(
            "ATTACK DETECTED WITH HIGH CONFIDENCE"
        )

        # Record the actual ML prediction
        log_detection(
            src_ip,
            features,
            "ATTACK",
            confidence
        )

        # ----------------------------------------------------
        # Activate SDN response only once per attacker
        # ----------------------------------------------------

        if src_ip not in detected_attackers:

            success = install_sdn_redirect(
                src_ip
            )

            if success:

                detected_attackers.add(
                    src_ip
                )

                verify_sdn_flow(
                    src_ip
                )

        else:

            print()
            print(
                "SDN transparent redirection already "
                "active for this attacker."
            )

    # ========================================================
    # LOW-CONFIDENCE ATTACK
    # ========================================================

    elif prediction == 1:

        # Important:
        # The model predicted ATTACK, but confidence is
        # below the response threshold.
        log_detection(
            src_ip,
            features,
            "ATTACK",
            confidence
        )

        print()
        print(
            "ATTACK PREDICTION BELOW CONFIDENCE THRESHOLD"
        )

        print(
            "SDN response not activated."
        )

    # ========================================================
    # NORMAL ACTIVITY
    # ========================================================

    else:

        log_detection(
            src_ip,
            features,
            "NORMAL",
            confidence
        )

        print(
            "Normal activity."
        )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    create_detection_log()

    print(
        "Starting packet capture..."
    )

    print(
        "Waiting for attacker traffic..."
    )

    print()

    try:

        sniff(
            iface=MONITOR_INTERFACE,
            filter=f"src host {ATTACKER_IP}",
            prn=process_packet,
            store=False
        )

    except KeyboardInterrupt:

        print()
        print("=" * 55)
        print(
            "Realtime monitor stopped."
        )
        print("=" * 55)

    except Exception as error:

        print()
        print("=" * 55)
        print(
            "MONITOR ERROR"
        )
        print("=" * 55)
        print(error)
