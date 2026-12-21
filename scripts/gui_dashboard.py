import tkinter as tk
from tkinter import messagebox, ttk
import subprocess
import csv
from pathlib import Path
from datetime import datetime


# ============================================================
# DeceptNet-SDN
# Security Operations & Threat Intelligence Dashboard
# ============================================================

import sys

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent)
)

import config


class DeceptNetDashboard:

    REFRESH_MS = 3000
    ACTIVE_ATTACK_SECONDS = 30

    def __init__(self, root):

        self.root = root

        self.root.title(
            "DeceptNet-SDN | Security Operations Dashboard"
        )

        self.root.geometry("1250x820")
        self.root.minsize(1080, 720)

        self.root.configure(
            bg="#0d1318"
        )

        self.busy = False
        self.refresh_job = None

        self.build_interface()

        self.refresh_dashboard()

    # ========================================================
    # PROCESS STATUS
    # ========================================================

    def process_running(self, pattern):

        try:

            result = subprocess.run(
                ["pgrep", "-af", pattern],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True
            )

            for line in result.stdout.splitlines():

                if "pgrep" not in line:

                    return True

            return False

        except Exception:

            return False

    # ========================================================
    # SYSTEM STATUS
    # ========================================================

    def get_status(self):

        return {

            "sdn":
                self.process_running(
                    "python3.*topology.py"
                ),

            "ovs":
                self.process_running(
                    "ovs-vswitchd"
                ),

            "honeypot":
                self.process_running(
                    "python3.*honeypot.py"
                ),

            "monitor":
                self.process_running(
                    "python3.*realtime_monitor.py"
                ),

            "logger":
                Path(
                    config.DETECTION_LOG
                ).exists(),

            "forensic":
                Path(
                    config.FORENSIC_REPORT_FILE
                ).exists()
        }

    # ========================================================
    # BUILD GUI
    # ========================================================

    def build_interface(self):

        # ----------------------------------------------------
        # HEADER
        # ----------------------------------------------------

        header = tk.Frame(
            self.root,
            bg="#111a22"
        )

        header.pack(
            fill="x"
        )

        tk.Label(
            header,
            text="DeceptNet-SDN",
            font=("Arial", 27, "bold"),
            fg="white",
            bg="#111a22"
        ).pack(
            pady=(13, 1)
        )

        tk.Label(
            header,
            text=(
                "Security Operations & Threat Intelligence Dashboard"
            ),
            font=("Arial", 10),
            fg="#9baab7",
            bg="#111a22"
        ).pack()

        self.system_state = tk.Label(
            header,
            text="● INITIALIZING",
            font=("Arial", 10, "bold"),
            fg="#f0ad4e",
            bg="#111a22"
        )

        self.system_state.pack(
            pady=(6, 9)
        )

        # ----------------------------------------------------
        # MAIN
        # ----------------------------------------------------

        main = tk.Frame(
            self.root,
            bg="#0d1318"
        )

        main.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=10
        )

        # ----------------------------------------------------
        # SYSTEM HEALTH
        # ----------------------------------------------------

        tk.Label(
            main,
            text="SYSTEM HEALTH",
            font=("Arial", 13, "bold"),
            fg="white",
            bg="#0d1318"
        ).pack(
            anchor="w",
            pady=(0, 6)
        )

        health = tk.Frame(
            main,
            bg="#0d1318"
        )

        health.pack(
            fill="x"
        )

        self.status_labels = {}

        health_items = [

            ("SDN TOPOLOGY", "sdn"),

            ("OVS SWITCH", "ovs"),

            ("HONEYPOT", "honeypot"),

            ("ML MONITOR", "monitor"),

            ("DETECTION LOGGER", "logger"),

            ("FORENSICS", "forensic")
        ]

        for index, (name, key) in enumerate(
            health_items
        ):

            card = tk.Frame(
                health,
                bg="#192129",
                bd=1,
                relief="solid"
            )

            card.grid(
                row=0,
                column=index,
                sticky="nsew",
                padx=2
            )

            health.grid_columnconfigure(
                index,
                weight=1
            )

            tk.Label(
                card,
                text=name,
                font=("Arial", 7, "bold"),
                fg="#8798a7",
                bg="#192129"
            ).pack(
                pady=(7, 2)
            )

            label = tk.Label(
                card,
                text="● OFFLINE",
                font=("Arial", 9, "bold"),
                fg="#7c8790",
                bg="#192129"
            )

            label.pack(
                pady=(0, 7)
            )

            self.status_labels[key] = label

        # ----------------------------------------------------
        # THREAT OVERVIEW
        # ----------------------------------------------------

        tk.Label(
            main,
            text="THREAT OVERVIEW",
            font=("Arial", 13, "bold"),
            fg="white",
            bg="#0d1318"
        ).pack(
            anchor="w",
            pady=(13, 6)
        )

        threat = tk.Frame(
            main,
            bg="#0d1318"
        )

        threat.pack(
            fill="x"
        )

        self.threat_status = self.make_card(
            threat,
            "CURRENT THREAT",
            0
        )

        self.attack_count = self.make_card(
            threat,
            "ATTACK DETECTIONS",
            1
        )

        self.honeypot_count = self.make_card(
            threat,
            "HONEYPOT EVENTS",
            2
        )

        self.command_count = self.make_card(
            threat,
            "COMMANDS CAPTURED",
            3
        )

        self.confidence_value = self.make_card(
            threat,
            "LATEST ML CONFIDENCE",
            4
        )

        self.last_detection_value = self.make_card(
            threat,
            "LAST DETECTION",
            5
        )

        # ----------------------------------------------------
        # ANALYSIS PANELS
        # ----------------------------------------------------

        analysis = tk.Frame(
            main,
            bg="#0d1318"
        )

        analysis.pack(
            fill="x",
            pady=(12, 0)
        )

        # ----------------------------------------------------
        # ML PANEL
        # ----------------------------------------------------

        ml_panel = tk.Frame(
            analysis,
            bg="#161e25"
        )

        ml_panel.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 5)
        )

        tk.Label(
            ml_panel,
            text="ML ANALYSIS",
            font=("Arial", 11, "bold"),
            fg="white",
            bg="#161e25"
        ).pack(
            anchor="w",
            padx=12,
            pady=(8, 5)
        )

        self.ml_text = tk.Text(
            ml_panel,
            height=8,
            bg="#10161b",
            fg="#d8e1e8",
            font=("Courier New", 8),
            relief="flat",
            state="disabled",
            wrap="none"
        )

        self.ml_text.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=(0, 8)
        )

        # ----------------------------------------------------
        # INCIDENT PANEL
        # ----------------------------------------------------

        incident_panel = tk.Frame(
            analysis,
            bg="#161e25"
        )

        incident_panel.pack(
            side="right",
            fill="both",
            expand=True,
            padx=(5, 0)
        )

        tk.Label(
            incident_panel,
            text="INCIDENT RESPONSE",
            font=("Arial", 11, "bold"),
            fg="white",
            bg="#161e25"
        ).pack(
            anchor="w",
            padx=12,
            pady=(8, 5)
        )

        self.incident_text = tk.Text(
            incident_panel,
            height=8,
            bg="#10161b",
            fg="#d8e1e8",
            font=("Courier New", 8),
            relief="flat",
            state="disabled",
            wrap="none"
        )

        self.incident_text.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=(0, 8)
        )

        # ----------------------------------------------------
        # SECURITY ACTIVITY
        # ----------------------------------------------------

        tk.Label(
            main,
            text="LIVE SECURITY ACTIVITY",
            font=("Arial", 13, "bold"),
            fg="white",
            bg="#0d1318"
        ).pack(
            anchor="w",
            pady=(12, 5)
        )

        controls = tk.Frame(
            main,
            bg="#0d1318"
        )

        controls.pack(
            fill="x"
        )

        tk.Label(
            controls,
            text="Filter:",
            font=("Arial", 8, "bold"),
            fg="#9baab7",
            bg="#0d1318"
        ).pack(
            side="left"
        )

        self.filter_var = tk.StringVar(
            value="ALL"
        )

        for value in (
            "ALL",
            "ML",
            "HONEYPOT"
        ):

            tk.Radiobutton(
                controls,
                text=value,
                variable=self.filter_var,
                value=value,
                command=self.refresh_activity,
                bg="#0d1318",
                fg="#c8d1d8",
                selectcolor="#1b2730",
                activebackground="#0d1318",
                activeforeground="white",
                font=("Arial", 8)
            ).pack(
                side="left",
                padx=3
            )

        tk.Label(
            controls,
            text="Search:",
            font=("Arial", 8, "bold"),
            fg="#9baab7",
            bg="#0d1318"
        ).pack(
            side="left",
            padx=(15, 4)
        )

        self.search_var = tk.StringVar()

        search = tk.Entry(
            controls,
            textvariable=self.search_var,
            bg="#1a242c",
            fg="white",
            insertbackground="white",
            relief="flat",
            width=25,
            font=("Arial", 8)
        )

        search.pack(
            side="left"
        )

        search.bind(
            "<KeyRelease>",
            lambda event: self.refresh_activity()
        )

        tk.Button(
            controls,
            text="CLEAR",
            command=self.clear_search,
            font=("Arial", 8, "bold"),
            bg="#3c4a54",
            fg="white",
            relief="flat",
            cursor="hand2"
        ).pack(
            side="left",
            padx=5
        )

        self.activity = tk.Text(
            main,
            height=7,
            bg="#10161b",
            fg="#d8e1e8",
            font=("Courier New", 8),
            relief="flat",
            state="disabled",
            wrap="none"
        )

        self.activity.pack(
            fill="both",
            expand=True
        )

        # ----------------------------------------------------
        # ACTION BUTTONS
        # ----------------------------------------------------

        buttons = tk.Frame(
            main,
            bg="#0d1318"
        )

        buttons.pack(
            fill="x",
            pady=(9, 0)
        )

        self.action_buttons = []

        button_data = [

            (
                "▶ START SYSTEM",
                self.start_system,
                "#237a3b"
            ),

            (
                "■ STOP SYSTEM",
                self.stop_system,
                "#9d2929"
            ),

            (
                "↻ REFRESH",
                self.manual_refresh,
                "#315b78"
            ),

            (
                "📊 FORENSIC REPORT",
                self.generate_report,
                "#315f9a"
            ),

            (
                "📄 OPEN REPORT",
                self.open_report,
                "#4a5863"
            ),

            (
                "🕸 ATTACK GRAPH",
                self.open_graph,
                "#66508c"
            ),

            (
                "🔍 DETECTION LOG",
                self.view_detection_log,
                "#435d70"
            ),

            (
                "🍯 HONEYPOT LOG",
                self.view_honeypot_log,
                "#704b80"
            )
        ]

        for index, (
            text,
            command,
            bg
        ) in enumerate(button_data):

            row = index // 4
            column = index % 4

            button = tk.Button(
                buttons,
                text=text,
                command=command,
                font=("Arial", 8, "bold"),
                bg=bg,
                fg="white",
                activebackground=bg,
                activeforeground="white",
                relief="flat",
                bd=0,
                height=2,
                cursor="hand2"
            )

            button.grid(
                row=row,
                column=column,
                sticky="ew",
                padx=3,
                pady=3
            )

            buttons.grid_columnconfigure(
                column,
                weight=1
            )

            self.action_buttons.append(
                button
            )

        # ----------------------------------------------------
        # STATUS BAR
        # ----------------------------------------------------

        self.status_bar = tk.Label(
            self.root,
            text="Ready",
            font=("Arial", 8),
            fg="#8b9aa6",
            bg="#0b1014",
            anchor="w"
        )

        self.status_bar.pack(
            fill="x",
            padx=10,
            pady=4
        )

    # ========================================================
    # CARD
    # ========================================================

    def make_card(
        self,
        parent,
        title,
        column
    ):

        parent.grid_columnconfigure(
            column,
            weight=1
        )

        frame = tk.Frame(
            parent,
            bg="#192129",
            bd=1,
            relief="solid"
        )

        frame.grid(
            row=0,
            column=column,
            sticky="nsew",
            padx=2
        )

        tk.Label(
            frame,
            text=title,
            font=("Arial", 7, "bold"),
            fg="#8798a7",
            bg="#192129"
        ).pack(
            pady=(7, 2)
        )

        value = tk.Label(
            frame,
            text="--",
            font=("Arial", 13, "bold"),
            fg="white",
            bg="#192129"
        )

        value.pack(
            pady=(0, 7)
        )

        return value

    # ========================================================
    # BUSY STATE
    # ========================================================

    def set_busy(self, state):

        self.busy = state

        for button in self.action_buttons:

            button.config(
                state=(
                    "disabled"
                    if state
                    else "normal"
                )
            )

    # ========================================================
    # START SYSTEM
    # ========================================================

    def start_system(self):

        if self.busy:
            return

        status = self.get_status()

        if (
            status["sdn"]
            and status["honeypot"]
            and status["monitor"]
        ):

            messagebox.showinfo(
                "DeceptNet-SDN",
                (
                    "The complete DeceptNet-SDN "
                    "environment is already running."
                )
            )

            return

        self.set_busy(True)

        self.system_state.config(
            text="● STARTING SYSTEM...",
            fg="#f0ad4e"
        )

        self.status_bar.config(
            text="Starting DeceptNet-SDN..."
        )

        try:

            if not status["sdn"]:

                self.open_terminal(
                    "sudo python3 topology.py",
                    "DeceptNet-SDN | SDN Topology"
                )

            service_command = (
                "echo ''; "
                "echo 'DeceptNet-SDN Security Services'; "
                "echo '--------------------------------'; "
                "echo 'Waiting for Mininet honeypot namespace...'; "
                "while ! pgrep -f 'mininet:.*honeypot' >/dev/null; "
                "do sleep 1; done; "
                "echo 'Mininet namespace detected.'; "
                "PID=$(pgrep -f 'mininet:.*honeypot' | head -1); "
                "echo \"Honeypot namespace PID: $PID\"; "
                "if ! pgrep -f 'python3.*honeypot.py' >/dev/null; then "
                "sudo mnexec -a $PID python3 honeypot.py & "
                "echo 'Honeypot started.'; "
                "else "
                "echo 'Honeypot already running.'; "
                "fi; "
                "sleep 2; "
                "if ! pgrep -f 'python3.*realtime_monitor.py' >/dev/null; then "
                "sudo python3 realtime_monitor.py; "
                "else "
                "echo 'ML monitor already running.'; "
                "fi"
            )

            if (
                not status["honeypot"]
                or not status["monitor"]
            ):

                self.open_terminal(
                    service_command,
                    "DeceptNet-SDN | Security Services"
                )

            self.root.after(
                7000,
                self.start_complete_check
            )

        except Exception as exc:

            self.set_busy(False)

            messagebox.showerror(
                "Startup Error",
                str(exc)
            )

    # ========================================================
    # START CHECK
    # ========================================================

    def start_complete_check(self):

        self.set_busy(False)

        status = self.get_status()

        if (
            status["sdn"]
            and status["honeypot"]
            and status["monitor"]
        ):

            self.status_bar.config(
                text="System startup complete."
            )

            messagebox.showinfo(
                "DeceptNet-SDN",
                (
                    "DeceptNet-SDN is operational.\n\n"
                    "SDN Topology : ONLINE\n"
                    "OVS Switch   : ONLINE\n"
                    "Honeypot     : ONLINE\n"
                    "ML Monitor   : ONLINE\n\n"
                    "Ready for controlled attack simulation."
                )
            )

        else:

            self.status_bar.config(
                text="Startup still in progress. Refreshing status."
            )

    # ========================================================
    # STOP SYSTEM
    # ========================================================

    def stop_system(self):

        if self.busy:
            return

        answer = messagebox.askyesno(
            "Stop DeceptNet-SDN",
            (
                "Stop the DeceptNet-SDN environment?\n\n"
                "This will stop:\n"
                "• ML monitor\n"
                "• Honeypot\n"
                "• Mininet topology\n"
                "• OVS test environment"
            )
        )

        if not answer:
            return

        self.set_busy(True)

        self.system_state.config(
            text="● STOPPING SYSTEM...",
            fg="#f0ad4e"
        )

        self.status_bar.config(
            text="Stopping DeceptNet-SDN..."
        )

        command = (
            "echo 'Stopping DeceptNet-SDN...'; "
            "sudo pkill -f 'python3.*realtime_monitor.py' "
            "2>/dev/null || true; "
            "sudo pkill -f 'python3.*honeypot.py' "
            "2>/dev/null || true; "
            "sleep 1; "
            "sudo mn -c; "
            "echo ''; "
            "echo 'DeceptNet-SDN environment stopped.'; "
            "sleep 2"
        )

        self.open_terminal(
            command,
            "DeceptNet-SDN | Shutdown"
        )

        self.root.after(
            6000,
            self.stop_complete
        )

    # ========================================================
    # STOP CHECK
    # ========================================================

    def stop_complete(self):

        self.set_busy(False)

        self.status_bar.config(
            text="System shutdown completed."
        )

        self.refresh_dashboard()

    # ========================================================
    # TERMINAL
    # ========================================================

    def open_terminal(
        self,
        command,
        title
    ):

        try:

            subprocess.Popen([
                "gnome-terminal",
                "--title",
                title,
                "--",
                "bash",
                "-c",
                (
                    f"cd '{config.SCRIPTS_DIR}' && "
                    f"{command}; "
                    "echo ''; "
                    "echo 'Terminal remains open for inspection.'; "
                    "exec bash"
                )
            ])

        except Exception as exc:

            messagebox.showerror(
                "Terminal Error",
                str(exc)
            )

    # ========================================================
    # CSV
    # ========================================================

    def read_csv(
        self,
        path
    ):

        path = Path(path)

        if not path.exists():
            return []

        try:

            with open(
                path,
                "r",
                newline=""
            ) as file:

                return list(
                    csv.DictReader(file)
                )

        except Exception:

            return []

    # ========================================================
    # TIMESTAMP
    # ========================================================

    def parse_timestamp(
        self,
        value
    ):

        try:

            return datetime.strptime(
                value,
                "%Y-%m-%d %H:%M:%S"
            )

        except Exception:

            return None

    # ========================================================
    # AGE
    # ========================================================

    def format_age(
        self,
        timestamp
    ):

        parsed = self.parse_timestamp(
            timestamp
        )

        if parsed is None:
            return "--"

        seconds = max(
            0,
            int(
                (
                    datetime.now() - parsed
                ).total_seconds()
            )
        )

        if seconds < 60:

            return f"{seconds}s ago"

        if seconds < 3600:

            return f"{seconds // 60}m ago"

        return f"{seconds // 3600}h ago"

    # ========================================================
    # ACTIVE ATTACK
    # ========================================================

    def get_active_attack(
        self,
        rows
    ):

        attacks = [

            row

            for row in rows

            if row.get(
                "prediction",
                ""
            ).upper() == "ATTACK"
        ]

        if not attacks:

            return None, False

        latest = attacks[-1]

        timestamp = self.parse_timestamp(
            latest.get(
                "timestamp",
                ""
            )
        )

        if timestamp is None:

            return latest, False

        age = (
            datetime.now() - timestamp
        ).total_seconds()

        return (
            latest,
            age <= self.ACTIVE_ATTACK_SECONDS
        )

    # ========================================================
    # DASHBOARD REFRESH
    # ========================================================

    def refresh_dashboard(self):

        self.update_status()

        detection_rows = self.read_csv(
            config.DETECTION_LOG
        )

        honeypot_rows = self.read_csv(
            config.HONEYPOT_LOG
        )

        self.update_threat(
            detection_rows,
            honeypot_rows
        )

        self.update_ml(
            detection_rows
        )

        self.update_incident(
            detection_rows
        )

        self.update_activity(
            detection_rows,
            honeypot_rows
        )

        self.refresh_job = self.root.after(
            self.REFRESH_MS,
            self.refresh_dashboard
        )

    # ========================================================
    # MANUAL REFRESH
    # ========================================================

    def manual_refresh(self):

        self.refresh_dashboard()

        self.status_bar.config(
            text=(
                "Dashboard refreshed at "
                + datetime.now().strftime(
                    "%H:%M:%S"
                )
            )
        )

    # ========================================================
    # STATUS UPDATE
    # ========================================================

    def update_status(self):

        status = self.get_status()

        for key, active in status.items():

            label = self.status_labels[key]

            if active:

                label.config(
                    text=(
                        "● READY"
                        if key == "forensic"
                        else "● ONLINE"
                    ),
                    fg="#55e879"
                )

            else:

                label.config(
                    text=(
                        "● NOT GENERATED"
                        if key == "forensic"
                        else "● OFFLINE"
                    ),
                    fg="#7c8790"
                )

        if (
            status["sdn"]
            and status["honeypot"]
            and status["monitor"]
        ):

            self.system_state.config(
                text="● SYSTEM OPERATIONAL",
                fg="#55e879"
            )

        elif status["sdn"]:

            self.system_state.config(
                text="● SDN ACTIVE",
                fg="#f0ad4e"
            )

        elif status["monitor"]:

            self.system_state.config(
                text="● ML MONITOR ACTIVE",
                fg="#f0ad4e"
            )

        else:

            self.system_state.config(
                text="● SYSTEM OFFLINE",
                fg="#7c8790"
            )

    # ========================================================
    # THREAT OVERVIEW
    # ========================================================

    def update_threat(
        self,
        detection_rows,
        honeypot_rows
    ):

        attacks = [

            row

            for row in detection_rows

            if row.get(
                "prediction",
                ""
            ).upper() == "ATTACK"
        ]

        commands = [

            row

            for row in honeypot_rows

            if row.get(
                "event_type",
                ""
            ).upper() == "COMMAND"
        ]

        latest = (
            detection_rows[-1]
            if detection_rows
            else None
        )

        latest_attack, active = (
            self.get_active_attack(
                detection_rows
            )
        )

        self.attack_count.config(
            text=str(
                len(attacks)
            )
        )

        self.honeypot_count.config(
            text=str(
                len(honeypot_rows)
            )
        )

        self.command_count.config(
            text=str(
                len(commands)
            )
        )

        if active:

            self.threat_status.config(
                text="ATTACK",
                fg="#ff5252"
            )

        else:

            self.threat_status.config(
                text="NORMAL",
                fg="#55e879"
            )

        if latest:

            try:

                confidence = (
                    float(
                        latest.get(
                            "confidence",
                            0
                        )
                    ) * 100
                )

                prediction = latest.get(
                    "prediction",
                    ""
                ).upper()

                self.confidence_value.config(
                    text=f"{confidence:.1f}%",
                    fg=(
                        "#ff5252"
                        if prediction == "ATTACK"
                        else "#55e879"
                    )
                )

            except Exception:

                self.confidence_value.config(
                    text="--"
                )

            self.last_detection_value.config(
                text=self.format_age(
                    latest.get(
                        "timestamp",
                        ""
                    )
                )
            )

        else:

            self.confidence_value.config(
                text="--"
            )

            self.last_detection_value.config(
                text="NO DATA"
            )

    # ========================================================
    # ML PANEL
    # ========================================================

    def update_ml(
        self,
        rows
    ):

        if not rows:

            self.set_text(
                self.ml_text,
                (
                    "STATUS             : WAITING\n\n"
                    "No ML detection data available.\n"
                    "Waiting for monitored traffic..."
                )
            )

            return

        row = rows[-1]

        try:

            confidence = (
                float(
                    row.get(
                        "confidence",
                        0
                    )
                ) * 100
            )

        except Exception:

            confidence = 0

        status = self.get_status()

        timestamp = row.get(
            "timestamp",
            "--"
        )

        text = (
            f"STATUS             : "
            f"{'LIVE MONITORING' if status['monitor'] else 'LAST RECORDED'}\n"
            f"Source IP          : {row.get('source_ip', '--')}\n"
            f"Packet Rate        : {row.get('packet_rate', '--')}\n"
            f"Unique Ports       : {row.get('unique_dst_ports', '--')}\n"
            f"SYN Count          : {row.get('syn_count', '--')}\n"
            f"TCP Count          : {row.get('tcp_count', '--')}\n"
            f"Byte Count         : {row.get('byte_count', '--')}\n"
            f"Login Attempts     : {row.get('login_attempts', '--')}\n"
            f"Prediction         : {row.get('prediction', '--')}\n"
            f"Confidence         : {confidence:.2f}%\n"
            f"Timestamp          : {timestamp}\n"
            f"Age                : {self.format_age(timestamp)}"
        )

        self.set_text(
            self.ml_text,
            text
        )

    # ========================================================
    # INCIDENT
    # ========================================================

    def update_incident(
        self,
        rows
    ):

        status = self.get_status()

        latest_attack, active = (
            self.get_active_attack(
                rows
            )
        )

        if active and latest_attack:

            timestamp = latest_attack.get(
                "timestamp",
                ""
            )

            text = (
                "🚨 ACTIVE SECURITY INCIDENT\n\n"
                f"Attacker           : "
                f"{latest_attack.get('source_ip', '--')}\n"
                f"Target             : {config.TARGET_IP}\n"
                f"Honeypot           : {config.HONEYPOT_IP}\n"
                f"Detection Age      : "
                f"{self.format_age(timestamp)}\n\n"
                "ML Detection       : ✓ CONFIRMED\n"
                "SDN Redirect       : ✓ ACTIVE\n"
                f"Honeypot Capture   : "
                f"{'✓ ACTIVE' if status['honeypot'] else '✗ OFFLINE'}\n"
                f"Forensic Logging   : "
                f"{'✓ READY' if status['logger'] else '✗ OFFLINE'}\n\n"
                "THREAT STATUS      : CONTAINED"
            )

        else:

            text = (
                "NO ACTIVE SECURITY INCIDENT\n\n"
                "Latest attack records are historical.\n\n"
                f"SDN Response       : "
                f"{'STANDBY' if status['sdn'] else 'OFFLINE'}\n"
                f"Honeypot           : "
                f"{'ONLINE' if status['honeypot'] else 'OFFLINE'}\n"
                f"ML Monitor         : "
                f"{'ONLINE' if status['monitor'] else 'OFFLINE'}\n"
                f"Detection Logger   : "
                f"{'READY' if status['logger'] else 'OFFLINE'}\n\n"
                "System ready for controlled monitoring."
            )

        self.set_text(
            self.incident_text,
            text
        )

    # ========================================================
    # ACTIVITY
    # ========================================================

    def update_activity(
        self,
        detection_rows,
        honeypot_rows
    ):

        events = []

        filter_value = self.filter_var.get()

        search_value = (
            self.search_var.get()
            .strip()
            .lower()
        )

        if filter_value in (
            "ALL",
            "ML"
        ):

            for row in detection_rows:

                events.append({

                    "timestamp":
                        row.get(
                            "timestamp",
                            ""
                        ),

                    "type":
                        "ML",

                    "source":
                        row.get(
                            "source_ip",
                            ""
                        ),

                    "event":
                        row.get(
                            "prediction",
                            ""
                        ),

                    "detail":
                        row.get(
                            "confidence",
                            ""
                        )
                })

        if filter_value in (
            "ALL",
            "HONEYPOT"
        ):

            for row in honeypot_rows:

                events.append({

                    "timestamp":
                        row.get(
                            "timestamp",
                            ""
                        ),

                    "type":
                        "HONEYPOT",

                    "source":
                        row.get(
                            "source_ip",
                            ""
                        ),

                    "event":
                        row.get(
                            "event_type",
                            ""
                        ),

                    "detail":
                        row.get(
                            "command",
                            ""
                        )
                })

        events.sort(
            key=lambda event:
                event["timestamp"],
            reverse=True
        )

        lines = []

        for event in events:

            line = (
                f"{event['timestamp']} | "
                f"{event['type']:<8} | "
                f"{event['source']:<15} | "
                f"{event['event']:<10} | "
                f"{event['detail']}"
            )

            if (
                search_value
                and search_value not in line.lower()
            ):

                continue

            lines.append(
                line
            )

            if len(lines) >= 30:
                break

        if not lines:

            lines = [
                "No matching security activity."
            ]

        self.set_text(
            self.activity,
            "\n".join(lines)
        )

    # ========================================================
    # ACTIVITY REFRESH
    # ========================================================

    def refresh_activity(self):

        detection_rows = self.read_csv(
            config.DETECTION_LOG
        )

        honeypot_rows = self.read_csv(
            config.HONEYPOT_LOG
        )

        self.update_activity(
            detection_rows,
            honeypot_rows
        )

    # ========================================================
    # CLEAR SEARCH
    # ========================================================

    def clear_search(self):

        self.search_var.set(
            ""
        )

        self.refresh_activity()

    # ========================================================
    # TEXT
    # ========================================================

    def set_text(
        self,
        widget,
        text
    ):

        widget.config(
            state="normal"
        )

        widget.delete(
            "1.0",
            tk.END
        )

        widget.insert(
            tk.END,
            text
        )

        widget.config(
            state="disabled"
        )

    # ========================================================
    # FORENSIC REPORT
    # ========================================================

    def generate_report(self):

        try:

            result = subprocess.run(
                [
                    "python3",
                    str(
                        config.SCRIPTS_DIR /
                        "forensic_report.py"
                    )
                ],
                cwd=str(
                    config.PROJECT_ROOT
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            if result.returncode != 0:

                messagebox.showerror(
                    "Forensic Report Error",
                    result.stderr or result.stdout
                )

                return

            self.status_bar.config(
                text="Forensic report generated successfully."
            )

            self.refresh_dashboard()

            messagebox.showinfo(
                "Forensic Report",
                (
                    "Forensic report generated successfully.\n\n"
                    f"File:\n"
                    f"{config.FORENSIC_REPORT_FILE}"
                )
            )

        except Exception as exc:

            messagebox.showerror(
                "Forensic Report Error",
                str(exc)
            )

    # ========================================================
    # OPEN REPORT
    # ========================================================

    def open_report(self):

        report = Path(
            config.FORENSIC_REPORT_FILE
        )

        if not report.exists():

            messagebox.showwarning(
                "Report Not Found",
                (
                    "The forensic report does not exist yet.\n\n"
                    "Generate the report first."
                )
            )

            return

        try:

            subprocess.Popen(
                [
                    "xdg-open",
                    str(report)
                ]
            )

            self.status_bar.config(
                text="Forensic report opened."
            )

        except Exception as exc:

            messagebox.showerror(
                "Open Report Error",
                str(exc)
            )

    # ========================================================
    # ATTACK GRAPH
    # ========================================================

    def open_graph(self):

        graph = Path(
            config.ATTACK_GRAPH_FILE
        )

        try:

            result = subprocess.run(
                [
                    "python3",
                    str(
                        config.SCRIPTS_DIR /
                        "attack_graph.py"
                    )
                ],
                cwd=str(
                    config.PROJECT_ROOT
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            if result.returncode != 0:

                messagebox.showerror(
                    "Attack Graph Error",
                    result.stderr or result.stdout
                )

                return

            if not graph.exists():

                messagebox.showerror(
                    "Attack Graph Error",
                    "Attack graph was not generated."
                )

                return

            subprocess.Popen(
                [
                    "xdg-open",
                    str(graph)
                ]
            )

            self.status_bar.config(
                text="Attack graph generated and opened."
            )

        except Exception as exc:

            messagebox.showerror(
                "Attack Graph Error",
                str(exc)
            )

    # ========================================================
    # LOG WINDOWS
    # ========================================================

    def view_detection_log(self):

        self.open_log_window(
            config.DETECTION_LOG,
            "DeceptNet-SDN | Detection Log"
        )

    def view_honeypot_log(self):

        self.open_log_window(
            config.HONEYPOT_LOG,
            "DeceptNet-SDN | Honeypot Log"
        )

    # ========================================================
    # LOG WINDOW
    # ========================================================

    def open_log_window(
        self,
        path,
        title
    ):

        path = Path(path)

        if not path.exists():

            messagebox.showwarning(
                "Log Not Found",
                (
                    "No log file exists yet.\n\n"
                    f"{path}"
                )
            )

            return

        window = tk.Toplevel(
            self.root
        )

        window.title(
            title
        )

        window.geometry(
            "1050x600"
        )

        window.configure(
            bg="#0d1318"
        )

        tk.Label(
            window,
            text=title,
            font=("Arial", 14, "bold"),
            fg="white",
            bg="#111a22"
        ).pack(
            fill="x",
            padx=0,
            pady=0
        )

        container = tk.Frame(
            window,
            bg="#0d1318"
        )

        container.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        text = tk.Text(
            container,
            bg="#10161b",
            fg="#d8e1e8",
            font=("Courier New", 9),
            wrap="none"
        )

        vertical = ttk.Scrollbar(
            container,
            orient="vertical",
            command=text.yview
        )

        horizontal = ttk.Scrollbar(
            container,
            orient="horizontal",
            command=text.xview
        )

        text.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set
        )

        text.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        vertical.grid(
            row=0,
            column=1,
            sticky="ns"
        )

        horizontal.grid(
            row=1,
            column=0,
            sticky="ew"
        )

        container.grid_rowconfigure(
            0,
            weight=1
        )

        container.grid_columnconfigure(
            0,
            weight=1
        )

        try:

            with open(
                path,
                "r",
                errors="replace"
            ) as file:

                content = file.read()

            text.insert(
                "1.0",
                content
            )

        except Exception as exc:

            text.insert(
                "1.0",
                f"Unable to read log:\n\n{exc}"
            )

        text.config(
            state="disabled"
        )

        tk.Label(
            window,
            text=str(path),
            font=("Arial", 8),
            fg="#65737e",
            bg="#0b1014"
        ).pack(
            fill="x",
            pady=4
        )


# ============================================================
# APPLICATION
# ============================================================

if __name__ == "__main__":

    root = tk.Tk()

    application = DeceptNetDashboard(
        root
    )

    root.mainloop()
