"""Lay out the reviewed traversals. Connections represent order, never observations."""
from collections import defaultdict
from graphlib import TopologicalSorter
from textwrap import wrap


def architecture_map(data):
    rels = data["relationships"]
    routes = data["routes"]
    entities = data["entities"]
    members = defaultdict(set)
    rank = {}
    path_edges = {}
    optional_edges = set()
    start_ids = set()
    destination = "target:" + data["objective"]["destination"]
    for lane, route in enumerate(routes):
        start = "start:" + route["start"]
        start_ids.add(start)
        sequence = [start, *route["required"], destination]
        for ident in sequence:
            members[ident].add(lane)
        for pair in zip(sequence, sequence[1:]):
            path_edges.setdefault(pair, []).append(route["id"])
        for ident in route["optional"]:
            # These pilots model optional entry-context lookups.
            if rels[ident]["from"] != route["start"]:
                raise ValueError("Optional map anchor requires a reviewed attachment point")
            members[ident].add(lane)
            optional_edges.add((start, ident))

    parents = defaultdict(set)
    for parent, child in path_edges:
        parents[child].add(parent)
    for ident in TopologicalSorter(parents).static_order():
        rank[ident] = max((rank[p] + 1 for p in parents[ident]), default=0)
    for _, optional in sorted(optional_edges):
        if optional in rank:
            raise ValueError("Mixed required/optional map node needs a route-specific projection")
        rank[optional] = 0
    optional_ids = {target for _, target in optional_edges}
    width = 620
    row_height = 152
    zones = defaultdict(list)
    by_rank = defaultdict(list)
    for ident in members:
        by_rank[rank[ident]].append(ident)
    centers = {}
    for level, identifiers in by_rank.items():
        ordered = sorted(identifiers, key=lambda i: (i in optional_ids, sum(members[i])/len(members[i])))
        for index, ident in enumerate(ordered):
            # Put concurrent alternatives side by side. Shared steps occupy one box.
            centers[ident] = width * (index + .5)/len(ordered)

    positions = {}
    nodes = []
    for ident, lanes in members.items():
        x = centers[ident]
        y = 75 + rank[ident] * row_height
        positions[ident] = (x, y)
        if ident in start_ids or ident == destination:
            entity = ident.split(":", 1)[1]
            kind = "start" if ident in start_ids else "target"
            label = entities[entity]["label"]
            caption = "Starting context" if kind == "start" else "Destination"
        else:
            rel = rels[ident]
            accented = rel["operation"] in data["mapEmphasis"]
            kind = "optional" if ident in optional_ids else "required" if accented else "step"
            label = rel["bridge"]
            caption = ("Optional anchor" if kind == "optional" else
                       "Required · all routes" if accented and len(lanes)==len(routes) else
                       f"Required · {len(lanes)} of {len(routes)} routes" if accented else "Route operation")
        half_width = min(119, width / len(by_rank[rank[ident]])/2 - 18)
        node = {"id":ident, "kind":kind, "caption":caption, "label":label,
                "lines":wrap(label, max(12,int(half_width*2/8)-2)),
                "x":x, "y":y, "left":-half_width,"width":half_width*2}
        if ident in rels:
            rel = rels[ident]
            component = data["operations"][rel["operation"]]["componentId"]
            node.update(operation=rel["operation"], placement=rel["placement"]["id"], component=component,
                        actor=entities[rel["from"]]["label"],
                       routes=", ".join(routes[i]["label"] for i in sorted(lanes)),
                       inputLabels=[entities[item]["label"] for item in rel.get("inputs", [])],
                        route=routes[next(iter(lanes))]["id"] if len(lanes)==1 else "")
            zones[rank[ident], component].append(node)
        else:
            node["actor"] = entities[entity]["type"].capitalize()
        nodes.append(node)

    connections = []
    for source, target in [*path_edges, *sorted(optional_edges)]:
        x1, y1 = positions[source]
        x2, y2 = positions[target]
        optional = (source, target) in optional_edges
        if optional:
            path = f"M{x1+119},{y1} H{x2-122}"
        else:
            if y2 <= y1:
                raise ValueError("Map cannot represent this route order")
            a, b = y1+42, y2-45
            mid = (a+b)/2
            if rank[target] - rank[source] > 1:
                # Keep bypasses outside intermediate operation boxes.
                rail = 9 if x1 + x2 < width else width-9
                path = f"M{x1},{a} V{a+13} H{rail} V{y2-78} H{x2} V{b}"
            else:
                path = f"M{x1},{a} V{mid} H{x2} V{b}"
        connections.append({"source":source, "target":target, "path":path,
                            "style": "optional" if optional else "required" if target in rels and
                            rels[target]["operation"] in data["mapEmphasis"] else "route",
                            "optional":optional, "routes":path_edges.get((source,target), [])})
    frames = []
    for (_, component), group in zones.items():
        left = min(n["x"] + n["left"] for n in group)-9
        right = max(n["x"] - n["left"] for n in group)+9
        frames.append({"component":component,"label":data["components"][component],"x":left,"labelX":left+8,
                       "y":group[0]["y"]-69,"labelY":group[0]["y"]-52,"width":right-left})
    return {"nodes":nodes,"zones":frames,"connections":connections,"width":width,
            "height":150+rank[destination]*row_height}
