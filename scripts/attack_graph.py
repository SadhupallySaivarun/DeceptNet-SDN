import sys
from pathlib import Path

import networkx as nx
import matplotlib.pyplot as plt

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config


def generate_attack_graph():

    config.initialize_directories()

    output_file = Path(config.ATTACK_GRAPH_FILE)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    graph = nx.DiGraph()

    # ========================================================
    # Nodes
    # ========================================================

    graph.add_node(
        "Attacker\n10.0.0.100",
        role="attacker"
    )

    graph.add_node(
        "SDN Switch\ns1",
        role="switch"
    )

    graph.add_node(
        "Target Host\n10.0.0.1",
        role="target"
    )

    graph.add_node(
        "Host 2\n10.0.0.2",
        role="host"
    )

    graph.add_node(
        "Honeypot\n10.0.0.200",
        role="honeypot"
    )

    # ========================================================
    # Network relationships
    # ========================================================

    graph.add_edge(
        "Attacker\n10.0.0.100",
        "SDN Switch\ns1",
        label="Attack Traffic"
    )

    graph.add_edge(
        "SDN Switch\ns1",
        "Target Host\n10.0.0.1",
        label="Original Target"
    )

    graph.add_edge(
        "SDN Switch\ns1",
        "Host 2\n10.0.0.2",
        label="Protected Host"
    )

    graph.add_edge(
        "SDN Switch\ns1",
        "Honeypot\n10.0.0.200",
        label="SDN Redirect"
    )

    # ========================================================
    # Layout
    # ========================================================

    positions = {
        "Attacker\n10.0.0.100": (-2.8, 0),
        "SDN Switch\ns1": (0, 0),
        "Target Host\n10.0.0.1": (2.8, 1.3),
        "Host 2\n10.0.0.2": (2.8, -1.3),
        "Honeypot\n10.0.0.200": (2.8, 0),
    }

    plt.figure(figsize=(11, 7))

    nx.draw_networkx_nodes(
        graph,
        positions,
        node_size=3600,
        node_color="lightblue",
        edgecolors="black",
        linewidths=1.5
    )

    nx.draw_networkx_edges(
        graph,
        positions,
        arrows=True,
        arrowsize=22,
        width=1.8,
        edge_color="black"
    )

    nx.draw_networkx_labels(
        graph,
        positions,
        font_size=10,
        font_weight="bold"
    )

    edge_labels = nx.get_edge_attributes(
        graph,
        "label"
    )

    nx.draw_networkx_edge_labels(
        graph,
        positions,
        edge_labels=edge_labels,
        font_size=8
    )

    plt.title(
        "DeceptNet-SDN Attack Path and SDN Response",
        fontsize=16,
        fontweight="bold"
    )

    plt.axis("off")
    plt.tight_layout()

    # IMPORTANT:
    # Save instead of relying only on plt.show()
    plt.savefig(
        output_file,
        dpi=180,
        bbox_inches="tight"
    )

    plt.close()

    print("Attack graph generated successfully")
    print(f"Graph file: {output_file}")

    return output_file


if __name__ == "__main__":
    generate_attack_graph()

