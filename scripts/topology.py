"""
DeceptNet-SDN
Mininet SDN Topology

Creates the isolated DeceptNet-SDN laboratory network using
Mininet and Open vSwitch.

Topology:

    h1 --------\
    h2 ---------\
    attacker ---- s1
    honeypot ----/
                  \
                   10.0.0.254
                   SDN Gateway
"""

from mininet.net import Mininet
from mininet.node import OVSController
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

import sys
from pathlib import Path


# ------------------------------------------------------------
# Allow importing config.py when this file is executed directly
# ------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import config


# ------------------------------------------------------------
# Helper functions
# ------------------------------------------------------------

def configure_gateway(switch):
    """
    Configure the OVS internal interface as the SDN gateway.
    """

    info("*** Configuring SDN gateway\n")

    switch.cmd(
        f"ip addr flush dev {config.SWITCH_NAME}"
    )

    switch.cmd(
        f"ip addr add {config.SDN_GATEWAY_IP}/24 "
        f"dev {config.SWITCH_NAME}"
    )

    switch.cmd(
        f"ip link set {config.SWITCH_NAME} up"
    )


def configure_host_routes(hosts):
    """
    Configure the default route of each Mininet host
    through the SDN gateway.
    """

    info("*** Configuring host default routes\n")

    for host in hosts:
        host.cmd(
            f"ip route replace default via {config.SDN_GATEWAY_IP}"
        )


# ------------------------------------------------------------
# Topology creation
# ------------------------------------------------------------

def create_topology():

    info("\n")
    info("==============================================\n")
    info("       DeceptNet-SDN Mininet Laboratory\n")
    info("==============================================\n")

    # Initialize network using the existing OVS controller
    net = Mininet(
        controller=OVSController,
        link=TCLink
    )

    # --------------------------------------------------------
    # Controller
    # --------------------------------------------------------

    info("*** Adding OpenFlow controller\n")

    net.addController("c0")

    # --------------------------------------------------------
    # Hosts
    # --------------------------------------------------------

    info("*** Adding hosts\n")

    h1 = net.addHost(
        "h1",
        ip=f"{config.TARGET_IP}/24",
        mac=config.TARGET_MAC
    )

    h2 = net.addHost(
        "h2",
        ip=f"{config.HOST2_IP}/24"
    )

    attacker = net.addHost(
        "attacker",
        ip=f"{config.MININET_ATTACKER_IP}/24"
    )

    honeypot = net.addHost(
        "honeypot",
        ip=f"{config.HONEYPOT_IP}/24",
        mac=config.HONEYPOT_MAC
    )

    # --------------------------------------------------------
    # Switch
    # --------------------------------------------------------

    info("*** Adding Open vSwitch switch\n")

    s1 = net.addSwitch(
        config.SWITCH_NAME
    )

    # --------------------------------------------------------
    # Links
    # --------------------------------------------------------

    info("*** Creating links\n")

    net.addLink(h1, s1)
    net.addLink(h2, s1)
    net.addLink(attacker, s1)
    net.addLink(honeypot, s1)

    # --------------------------------------------------------
    # Start network
    # --------------------------------------------------------

    info("*** Starting network\n")

    net.start()

    # --------------------------------------------------------
    # Configure gateway
    # --------------------------------------------------------

    configure_gateway(s1)

    # --------------------------------------------------------
    # Configure default routes
    # --------------------------------------------------------

    configure_host_routes([
        h1,
        h2,
        attacker,
        honeypot
    ])

    # --------------------------------------------------------
    # Display network information
    # --------------------------------------------------------

    info("\n")
    info("==============================================\n")
    info("       DeceptNet-SDN Network Ready\n")
    info("==============================================\n")

    info(f"SDN Gateway      : {config.SDN_GATEWAY_IP}\n")
    info(f"Target           : {config.TARGET_IP}\n")
    info(f"Host 2           : {config.HOST2_IP}\n")
    info(f"Mininet Attacker : {config.MININET_ATTACKER_IP}\n")
    info(f"Honeypot         : {config.HONEYPOT_IP}\n")

    info("\n*** Hosts:\n")
    net["h1"].cmd("ip addr show")
    net["h2"].cmd("ip addr show")
    net["attacker"].cmd("ip addr show")
    net["honeypot"].cmd("ip addr show")

    info("\n*** Routing configuration:\n")

    for host in [h1, h2, attacker, honeypot]:
        info(f"\n[{host.name}]\n")
        info(host.cmd("ip route"))

    info("\n*** Switch ports:\n")
    info(s1.cmd(
        f"ovs-vsctl list-ports {config.SWITCH_NAME}"
    ))

    # --------------------------------------------------------
    # Mininet CLI
    # --------------------------------------------------------

    CLI(net)

    # --------------------------------------------------------
    # Cleanup
    # --------------------------------------------------------

    info("*** Stopping network\n")

    net.stop()


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

if __name__ == "__main__":

    setLogLevel("info")

    create_topology()
