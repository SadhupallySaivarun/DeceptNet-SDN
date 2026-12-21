#!/usr/bin/env python3

import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import config


class SDNController:

    def __init__(self, switch_name=None):
        self.switch_name = switch_name or config.SWITCH_NAME

    def run_command(self, command):
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        return result.stdout.strip()

    def get_flows(self):
        return self.run_command(
            f"sudo ovs-ofctl -O OpenFlow13 dump-flows {self.switch_name}"
        )

    def show_switch(self):
        return self.run_command(
            f"sudo ovs-ofctl -O OpenFlow13 show {self.switch_name}"
        )

    def add_flow(self, flow):
        return self.run_command(
            f"sudo ovs-ofctl -O OpenFlow13 add-flow {self.switch_name} '{flow}'"
        )

    def delete_flow(self, flow=""):
        return self.run_command(
            f"sudo ovs-ofctl -O OpenFlow13 del-flows {self.switch_name} '{flow}'"
        )

    def delete_cookie(self, cookie):
        return self.delete_flow(f"cookie={cookie}/-1")


def main():
    controller = SDNController()

    print("=" * 50)
    print("       DeceptNet-SDN SDN Controller")
    print("=" * 50)
    print(f"Switch: {controller.switch_name}")
    print()
    print("Switch information:")
    print(controller.show_switch())
    print()
    print("Current OpenFlow flows:")
    print(controller.get_flows())


if __name__ == "__main__":
    main()
