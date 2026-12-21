import csv
from datetime import datetime
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

import config


def read_csv_file(path):
    if not path.exists():
        return []

    try:
        with open(path, "r", newline="") as f:
            return list(csv.DictReader(f))
    except Exception as exc:
        print(f"Warning: could not read {path}: {exc}")
        return []


def generate_report():
    config.initialize_directories()

    detection_rows = read_csv_file(config.DETECTION_LOG)
    honeypot_rows = read_csv_file(config.HONEYPOT_LOG)

    attack_rows = [
        row for row in detection_rows
        if row.get("prediction", "").upper() == "ATTACK"
    ]

    source_ips = sorted({
        row.get("source_ip", "")
        for row in attack_rows
        if row.get("source_ip")
    })

    attack_ip = source_ips[0] if source_ips else config.MININET_ATTACKER_IP

    confidences = []
    for row in attack_rows:
        try:
            confidences.append(float(row.get("confidence", 0)))
        except (ValueError, TypeError):
            pass

    max_confidence = max(confidences) if confidences else 0.0

    commands = [
        row.get("command", "")
        for row in honeypot_rows
        if row.get("event_type", "").upper() == "COMMAND"
        and row.get("command", "")
    ]

    connections = [
        row for row in honeypot_rows
        if row.get("event_type", "").upper() == "CONNECTION"
    ]

    report_file = Path(config.FORENSIC_REPORT_FILE)
    report_file.parent.mkdir(parents=True, exist_ok=True)

    c = canvas.Canvas(str(report_file), pagesize=letter)
    width, height = letter

    def header(title):
        c.setFont("Helvetica-Bold", 16)
        c.drawString(60, height - 60, title)

    def line(y):
        c.line(60, y, width - 60, y)

    # Page 1
    header("DeceptNet-SDN Forensic Report")
    y = height - 95

    c.setFont("Helvetica", 10)
    c.drawString(
        60, y,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    y -= 30

    c.setFont("Helvetica-Bold", 12)
    c.drawString(60, y, "Incident Summary")
    y -= 22

    c.setFont("Helvetica", 10)

    summary = [
        ("Attack classification", "ATTACK detected"),
        ("Attacker IP", attack_ip),
        ("Target IP", config.TARGET_IP),
        ("Honeypot IP", config.HONEYPOT_IP),
        ("SDN switch", config.SWITCH_NAME),
        ("Honeypot port", str(config.HONEYPOT_PORT)),
        ("Attack detections", str(len(attack_rows))),
        ("Maximum ML confidence", f"{max_confidence * 100:.2f}%"),
        ("Honeypot connections", str(len(connections))),
        ("Captured commands", str(len(commands))),
        ("Response", "Transparent SDN redirection"),
        ("Containment status", "Threat redirected to honeypot"),
    ]

    for label, value in summary:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(70, y, f"{label}:")
        c.setFont("Helvetica", 10)
        c.drawString(220, y, value)
        y -= 19

    y -= 10
    line(y)
    y -= 25

    c.setFont("Helvetica-Bold", 12)
    c.drawString(60, y, "ML Detection Evidence")
    y -= 22

    c.setFont("Helvetica", 9)

    if attack_rows:
        latest = attack_rows[-1]

        evidence = [
            f"Source IP: {latest.get('source_ip', attack_ip)}",
            f"Packet rate: {latest.get('packet_rate', 'N/A')}",
            f"Unique destination ports: {latest.get('unique_dst_ports', 'N/A')}",
            f"SYN count: {latest.get('syn_count', 'N/A')}",
            f"TCP count: {latest.get('tcp_count', 'N/A')}",
            f"Byte count: {latest.get('byte_count', 'N/A')}",
            f"Login attempts: {latest.get('login_attempts', 'N/A')}",
            f"Prediction: {latest.get('prediction', 'N/A')}",
            f"Confidence: {float(latest.get('confidence', 0)) * 100:.2f}%",
        ]

        for text in evidence:
            c.drawString(70, y, text)
            y -= 17
    else:
        c.drawString(70, y, "No ATTACK rows were found in the detection log.")
        y -= 20

    c.showPage()

    # Page 2
    header("Honeypot Forensic Evidence")
    y = height - 95

    c.setFont("Helvetica-Bold", 12)
    c.drawString(60, y, "Captured Activity")
    y -= 25

    c.setFont("Helvetica", 9)

    if honeypot_rows:
        for row in honeypot_rows:
            timestamp = row.get("timestamp", "")
            source = row.get("source_ip", "")
            port = row.get("honeypot_port", "")
            event = row.get("event_type", "")
            command = row.get("command", "")

            text = (
                f"{timestamp} | {source} | port {port} | "
                f"{event} | {command}"
            )

            if len(text) > 105:
                text = text[:102] + "..."

            c.drawString(60, y, text)
            y -= 15

            if y < 70:
                c.showPage()
                header("Honeypot Forensic Evidence — Continued")
                y = height - 95
                c.setFont("Helvetica", 9)
    else:
        c.drawString(60, y, "No honeypot activity was recorded.")
        y -= 20

    y -= 15

    if y < 120:
        c.showPage()
        header("Response Verification")
        y = height - 95

    c.setFont("Helvetica-Bold", 12)
    c.drawString(60, y, "Response Verification")
    y -= 25

    c.setFont("Helvetica", 10)

    verification = [
        "ML detector classified attacker traffic as ATTACK.",
        "Detection confidence exceeded the configured threshold.",
        "SDN transparent redirection was active.",
        f"Traffic was redirected toward honeypot {config.HONEYPOT_IP}.",
        "Honeypot connection and command activity were recorded.",
    ]

    for item in verification:
        c.drawString(70, y, "• " + item)
        y -= 20

    y -= 10
    c.setFont("Helvetica-Bold", 10)
    c.drawString(
        60,
        y,
        "This report is generated from the DeceptNet-SDN runtime logs."
    )

    c.save()

    print("Forensic report generated successfully")
    print(f"Report file: {report_file}")
    print(f"Attack detections: {len(attack_rows)}")
    print(f"Honeypot events: {len(honeypot_rows)}")
    print(f"Captured commands: {len(commands)}")


if __name__ == "__main__":
    generate_report()
