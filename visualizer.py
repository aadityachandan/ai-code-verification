from pyvis.network import Network


def generate_flow_graph(edges):

    net = Network(
        height="700px",
        width="100%",
        directed=True,
        bgcolor="#111111",
        font_color="white"
    )

    added_nodes = set()

    for edge in edges:

        source = edge["from"]
        target = edge["to"]
        edge_type = edge["type"]

        # Add source node
        if source not in added_nodes:

            net.add_node(
                source,
                label=source
            )

            added_nodes.add(source)

        # Add target node
        if target not in added_nodes:

            net.add_node(
                target,
                label=target
            )

            added_nodes.add(target)

        # Add edge
        net.add_edge(
            source,
            target,
            title=edge_type
        )

    net.save_graph("flow_graph.html")