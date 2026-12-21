

#!/usr/bin/env python3

import socket
import threading
import csv
import sys
from datetime import datetime
from pathlib import Path


# =========================================================
# DeceptNet-SDN Configuration
# =========================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent

sys.path.insert(0, str(SCRIPT_DIR))

import config


# =========================================================
# Honeypot Configuration
# =========================================================

HOST = "0.0.0.0"

PORTS = config.HONEYPOT_SERVICE_PORTS

LOG_FILE = Path(config.HONEYPOT_LOG)

# Maximum time to keep an inactive client connection open
CLIENT_TIMEOUT = 30

# Maximum number of bytes accepted for one command
MAX_COMMAND_LENGTH = 1024


# =========================================================
# Log Initialization
# =========================================================

def create_log():

    LOG_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if not LOG_FILE.exists():

        with LOG_FILE.open(
            "w",
            newline=""
        ) as f:

            writer = csv.writer(f)

            writer.writerow([
                "timestamp",
                "source_ip",
                "source_port",
                "honeypot_port",
                "event_type",
                "command"
            ])


# =========================================================
# Log Event
# =========================================================

def log_event(
    source_ip,
    source_port,
    honeypot_port,
    event_type,
    command=""
):
    """
    Record honeypot activity in the centralized
    forensic CSV log.
    """

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    LOG_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with LOG_FILE.open(
        "a",
        newline=""
    ) as f:

        writer = csv.writer(f)

        writer.writerow([
            timestamp,
            source_ip,
            source_port,
            honeypot_port,
            event_type,
            command
        ])

    return timestamp


# =========================================================
# Display Connection
# =========================================================

def display_connection(
    timestamp,
    source_ip,
    source_port,
    honeypot_port
):

    print("\n" + "=" * 55)

    print(
        "🍯 HONEYPOT CONNECTION DETECTED"
    )

    print("=" * 55)

    print(
        f"Time          : {timestamp}"
    )

    print(
        f"Source IP     : {source_ip}"
    )

    print(
        f"Source Port   : {source_port}"
    )

    print(
        f"Honeypot Port : {honeypot_port}"
    )

    print("=" * 55)


# =========================================================
# Display Command
# =========================================================

def display_command(
    timestamp,
    source_ip,
    honeypot_port,
    command
):

    print("\n" + "-" * 55)

    print(
        "🍯 HONEYPOT ACTIVITY CAPTURED"
    )

    print("-" * 55)

    print(
        f"Time          : {timestamp}"
    )

    print(
        f"Source IP     : {source_ip}"
    )

    print(
        f"Honeypot Port : {honeypot_port}"
    )

    print(
        f"Command       : {command}"
    )

    print("-" * 55)


# =========================================================
# Simulated Command Responses
# =========================================================

def generate_response(command):

    command = command.strip()

    # -----------------------------------------------------
    # Basic identity commands
    # -----------------------------------------------------

    if command == "whoami":

        return (
            "root\r\n"
        )

    # -----------------------------------------------------
    # Host information
    # -----------------------------------------------------

    if command == "hostname":

        return (
            "deceptnet-server\r\n"
        )

    # -----------------------------------------------------
    # Operating system information
    # -----------------------------------------------------

    if command == "uname -a":

        return (
            "Linux deceptnet-server 5.15.0-generic "
            "#1 SMP x86_64 GNU/Linux\r\n"
        )

    if command == "uname":

        return (
            "Linux\r\n"
        )

    # -----------------------------------------------------
    # Network information
    # -----------------------------------------------------

    if command in (
        "ip addr",
        "ip a"
    ):

        return (
            "1: lo: <LOOPBACK,UP,LOWER_UP>\r\n"
            "    inet 127.0.0.1/8\r\n"
            "2: eth0: <BROADCAST,MULTICAST,UP>\r\n"
            "    inet 10.0.0.200/24\r\n"
        )

    if command == "ifconfig":

        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING>\r\n"
            "        inet 10.0.0.200\r\n"
        )

    # -----------------------------------------------------
    # Process information
    # -----------------------------------------------------

    if command == "ps aux":

        return (
            "USER       PID %CPU %MEM COMMAND\r\n"
            "root         1  0.0  0.1 /sbin/init\r\n"
            "root       412  0.1  0.5 sshd\r\n"
            "root       731  0.2  1.0 python3 service.py\r\n"
        )

    # -----------------------------------------------------
    # OS release information
    # -----------------------------------------------------

    if command == "cat /etc/os-release":

        return (
            "NAME=\"Ubuntu\"\r\n"
            "VERSION=\"22.04 LTS\"\r\n"
            "ID=ubuntu\r\n"
        )

    # -----------------------------------------------------
    # CPU information
    # -----------------------------------------------------

    if command in (
        "lscpu",
        "cat /proc/cpuinfo"
    ):

        return (
            "Architecture: x86_64\r\n"
            "CPU(s): 2\r\n"
            "Model name: Intel(R) CPU\r\n"
        )

    # -----------------------------------------------------
    # Directory listing
    # -----------------------------------------------------

    if command == "ls":

        return (
            "bin  boot  dev  etc  home  opt  tmp  usr  var\r\n"
        )

    # -----------------------------------------------------
    # Help
    # -----------------------------------------------------

    if command in (
        "help",
        "?"
    ):

        return (
            "Available commands:\r\n"
            "whoami\r\n"
            "hostname\r\n"
            "uname -a\r\n"
            "ip addr\r\n"
            "ifconfig\r\n"
            "ps aux\r\n"
            "ls\r\n"
            "cat /etc/os-release\r\n"
            "exit\r\n"
        )

    # -----------------------------------------------------
    # Exit
    # -----------------------------------------------------

    if command in (
        "exit",
        "quit",
        "logout"
    ):

        return (
            "Connection closed.\r\n"
        )

    # -----------------------------------------------------
    # Generic response
    # -----------------------------------------------------

    return (
        f"bash: {command}: command executed\r\n"
    )


# =========================================================
# Client Handler
# =========================================================

def handle_client(
    client_socket,
    address,
    honeypot_port
):

    source_ip = address[0]
    source_port = address[1]

    # -----------------------------------------------------
    # Log connection
    # -----------------------------------------------------

    timestamp = log_event(
        source_ip,
        source_port,
        honeypot_port,
        "CONNECTION",
        ""
    )

    display_connection(
        timestamp,
        source_ip,
        source_port,
        honeypot_port
    )

    try:

        # -------------------------------------------------
        # Honeypot banner
        # -------------------------------------------------

        banner = (
            b"DeceptNet Honeypot\r\n"
            b"Unauthorized access is monitored.\r\n"
            b"deceptnet@server:~$ "
        )

        client_socket.sendall(
            banner
        )

        client_socket.settimeout(
            CLIENT_TIMEOUT
        )

        # -------------------------------------------------
        # Persistent interaction loop
        # -------------------------------------------------

        buffer = b""

        while True:

            data = client_socket.recv(
                MAX_COMMAND_LENGTH
            )

            if not data:

                break

            buffer += data

            # ---------------------------------------------
            # Process complete lines
            # ---------------------------------------------

            while b"\n" in buffer:

                raw_command, buffer = buffer.split(
                    b"\n",
                    1
                )

                command = raw_command.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

                if not command:

                    client_socket.sendall(
                        b"deceptnet@server:~$ "
                    )

                    continue

                # -----------------------------------------
                # Log attacker command
                # -----------------------------------------

                timestamp = log_event(
                    source_ip,
                    source_port,
                    honeypot_port,
                    "COMMAND",
                    command
                )

                display_command(
                    timestamp,
                    source_ip,
                    honeypot_port,
                    command
                )

                # -----------------------------------------
                # Generate simulated response
                # -----------------------------------------

                response = generate_response(
                    command
                )

                client_socket.sendall(
                    response.encode()
                )

                # -----------------------------------------
                # Close if attacker requested exit
                # -----------------------------------------

                if command in (
                    "exit",
                    "quit",
                    "logout"
                ):

                    return

                # -----------------------------------------
                # Display fake shell prompt
                # -----------------------------------------

                client_socket.sendall(
                    b"deceptnet@server:~$ "
                )

    except socket.timeout:

        # Inactive attacker session
        log_event(
            source_ip,
            source_port,
            honeypot_port,
            "TIMEOUT",
            ""
        )

    except Exception as e:

        print(
            f"Honeypot connection error: {e}"
        )

        log_event(
            source_ip,
            source_port,
            honeypot_port,
            "ERROR",
            str(e)
        )

    finally:

        client_socket.close()


# =========================================================
# Honeypot TCP Service
# =========================================================

def start_honeypot(port):

    server = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server.bind(
        (HOST, port)
    )

    server.listen(10)

    print(
        f"🍯 Honeypot listening on TCP port {port}"
    )

    while True:

        client, address = server.accept()

        thread = threading.Thread(
            target=handle_client,
            args=(
                client,
                address,
                port
            )
        )

        thread.daemon = True

        thread.start()


# =========================================================
# Main
# =========================================================

def main():

    # -----------------------------------------------------
    # Initialize centralized forensic logging
    # -----------------------------------------------------

    create_log()

    # -----------------------------------------------------
    # Startup banner
    # -----------------------------------------------------

    print("=" * 55)

    print(
        "        DECEPTNET HONEYPOT"
    )

    print("=" * 55)

    print(
        f"Log file      : {LOG_FILE}"
    )

    print(
        f"Service ports : {PORTS}"
    )

    print(
        "Starting honeypot services..."
    )

    print()

    # -----------------------------------------------------
    # Start honeypot services
    # -----------------------------------------------------

    for port in PORTS:

        thread = threading.Thread(
            target=start_honeypot,
            args=(port,)
        )

        thread.daemon = True

        thread.start()

    print()

    print(
        "🍯 Honeypot is running."
    )

    print(
        "Waiting for connections..."
    )

    print()

    # -----------------------------------------------------
    # Keep main process alive without input()
    # -----------------------------------------------------

    try:

        while True:

            threading.Event().wait(1)

    except KeyboardInterrupt:

        print(
            "\nHoneypot stopped."
        )


# =========================================================
# Entry Point
# =========================================================

if __name__ == "__main__":
    main()
