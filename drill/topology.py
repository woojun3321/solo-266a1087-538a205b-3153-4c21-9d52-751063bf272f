"""Static topology and the per-node migration state model.

Each of the four built-in nodes (two proxies, two gateways) is always in one
of four migration states.  A state is the combination of the certificate
generation it currently presents and the CA roots it trusts:

    A: certificate signed by OLD CA, trust == {OLD}          (baseline)
    B: certificate signed by OLD CA, trust == {OLD, NEW}     (dual root)
    C: certificate signed by NEW CA, trust == {OLD, NEW}     (dual root)
    D: certificate signed by NEW CA, trust == {NEW}         (target)

A selected directed call ``source -> target`` is a working mutual-TLS link
exactly when both handshake directions verify:

    cert(source) issuer  in trust(target)
    cert(target) issuer  in trust(source)

The resulting compatibility matrix (rows/columns A..D) is the single source
of truth used by the planner and by the runtime probe expectations.
"""

from __future__ import annotations

from dataclasses import dataclass

# Fixed ordering used by the planner state tuple and BFS determinism.
NODE_ORDER = ["proxy-a", "proxy-b", "gw-x", "gw-y"]

NODES: dict[str, dict[str, str]] = {
    "proxy-a": {
        "id": "proxy-a",
        "label": "代理 A",
        "role": "proxy",
        "role_label": "代理",
        "host_hint": "proxy-a",
    },
    "proxy-b": {
        "id": "proxy-b",
        "label": "代理 B",
        "role": "proxy",
        "role_label": "代理",
        "host_hint": "proxy-b",
    },
    "gw-x": {
        "id": "gw-x",
        "label": "网关 X",
        "role": "gateway",
        "role_label": "网关",
        "host_hint": "gw-x",
    },
    "gw-y": {
        "id": "gw-y",
        "label": "网关 Y",
        "role": "gateway",
        "role_label": "网关",
        "host_hint": "gw-y",
    },
}

# All candidate directed calls the duty officer may tick.  The four natural
# proxy -> gateway calls are pre-selected.
CANDIDATE_LINKS: list[tuple[str, str, str]] = [
    # (source, target, group)
    ("proxy-a", "gw-x", "代理 → 网关"),
    ("proxy-a", "gw-y", "代理 → 网关"),
    ("proxy-b", "gw-x", "代理 → 网关"),
    ("proxy-b", "gw-y", "代理 → 网关"),
    ("gw-x", "proxy-a", "网关 → 代理"),
    ("gw-y", "proxy-a", "网关 → 代理"),
    ("gw-x", "proxy-b", "网关 → 代理"),
    ("gw-y", "proxy-b", "网关 → 代理"),
    ("proxy-a", "proxy-b", "横向调用"),
    ("proxy-b", "proxy-a", "横向调用"),
    ("gw-x", "gw-y", "横向调用"),
    ("gw-y", "gw-x", "横向调用"),
]

DEFAULT_SELECTED_KEYS: list[str] = [
    "proxy-a->gw-x",
    "proxy-a->gw-y",
    "proxy-b->gw-x",
    "proxy-b->gw-y",
]

CANDIDATE_KEYS: set[str] = {f"{s}->{t}" for s, t, _ in CANDIDATE_LINKS}

# Migration states.
STATE_A = 0
STATE_B = 1
STATE_C = 2
STATE_D = 3

STATE_INFO: dict[int, dict[str, object]] = {
    STATE_A: {
        "key": "A",
        "name": "旧证书 · 仅旧根",
        "cert": "old",
        "trust": "old",
        "cert_label": "旧证书（OLD CA 签发）",
        "trust_label": "仅信任 OLD CA",
        "dual": False,
        "color": "#64748b",
    },
    STATE_B: {
        "key": "B",
        "name": "旧证书 · 双根",
        "cert": "old",
        "trust": "dual",
        "cert_label": "旧证书（OLD CA 签发）",
        "trust_label": "信任 OLD + NEW 双根",
        "dual": True,
        "color": "#d97706",
    },
    STATE_C: {
        "key": "C",
        "name": "新证书 · 双根",
        "cert": "new",
        "trust": "dual",
        "cert_label": "新证书（NEW CA 签发）",
        "trust_label": "信任 OLD + NEW 双根",
        "dual": True,
        "color": "#7c3aed",
    },
    STATE_D: {
        "key": "D",
        "name": "新证书 · 仅新根",
        "cert": "new",
        "trust": "new",
        "cert_label": "新证书（NEW CA 签发）",
        "trust_label": "仅信任 NEW CA",
        "dual": False,
        "color": "#059669",
    },
}

# COMPAT[x][y] == 1 when a selected link between a node in state x and a node
# in state y can complete mutual TLS in both directions.  Derived from the
# certificate-issuer / trust-set rule above.
COMPAT: tuple[tuple[int, ...], ...] = (
    (1, 1, 0, 0),  # A
    (1, 1, 1, 0),  # B
    (0, 1, 1, 1),  # C
    (0, 0, 1, 1),  # D
)

CERT_GENERATION: dict[int, str] = {
    STATE_A: "old",
    STATE_B: "old",
    STATE_C: "new",
    STATE_D: "new",
}
TRUST_KIND: dict[int, str] = {
    STATE_A: "old",
    STATE_B: "dual",
    STATE_C: "dual",
    STATE_D: "new",
}


@dataclass(frozen=True)
class Link:
    key: str
    source: str
    target: str
    group: str

    def to_dict(self) -> dict[str, str]:
        return {
            "key": self.key,
            "source": self.source,
            "target": self.target,
            "source_label": NODES[self.source]["label"],
            "target_label": NODES[self.target]["label"],
            "group": self.group,
        }


def build_links(keys: list[str] | tuple[str, ...]) -> list[Link]:
    """Parse and validate link keys, preserving order and de-duplicating."""
    group_of = {f"{s}->{t}": g for s, t, g in CANDIDATE_LINKS}
    links: list[Link] = []
    seen: set[str] = set()
    for key in keys:
        if key in seen:
            continue
        if key not in CANDIDATE_KEYS:
            raise ValueError(f"未知的调用关系: {key!r}")
        source, target = key.split("->", 1)
        if source not in NODES or target not in NODES:
            raise ValueError(f"调用关系引用了未知节点: {key!r}")
        seen.add(key)
        links.append(Link(key=key, source=source, target=target, group=group_of[key]))
    return links


def induced_edges(links: list[Link]) -> list[tuple[int, int]]:
    """Unique undirected node-index edges that constrain the plan."""
    index = {nid: i for i, nid in enumerate(NODE_ORDER)}
    edges: set[tuple[int, int]] = set()
    for link in links:
        u, v = index[link.source], index[link.target]
        if u == v:
            continue
        edges.add((min(u, v), max(u, v)))
    return sorted(edges)


def dual_count(state: tuple[int, ...] | list[int]) -> int:
    return sum(1 for s in state if STATE_INFO[s]["dual"])


def link_compatible(state: tuple[int, ...], edges: list[tuple[int, int]]) -> bool:
    for u, v in edges:
        if not COMPAT[state[u]][state[v]]:
            return False
    return True
