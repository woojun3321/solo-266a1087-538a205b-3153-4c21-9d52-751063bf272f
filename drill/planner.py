"""Plan generation for the CA root-rotation drill.

The migration is modelled as a shortest-path search over the 4^4 = 256 global
node states.  One BFS edge reloads exactly one node into one of the four
states (a single reload is allowed to replace the leaf certificate and the
trust bundle at the same time).  Every visited global state must:

  * keep every selected call link mTLS-compatible (COMPAT matrix);
  * contain at most ``cap`` dual-root-trusting nodes (the operator's limit).

BFS therefore returns the minimum possible number of reloads.  When no plan
exists under the requested cap, a second search over caps 0..4 finds the
exact minimum dual-root peak the selected graph requires, which is used for
the human-readable "no solution" explanation.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .topology import (
    NODE_ORDER,
    NODES,
    STATE_A,
    STATE_D,
    STATE_INFO,
    TRUST_KIND,
    CERT_GENERATION,
    Link,
    build_links,
    dual_count,
    induced_edges,
    link_compatible,
)

START_STATE: tuple[int, ...] = tuple(STATE_A for _ in NODE_ORDER)
GOAL_STATE: tuple[int, ...] = tuple(STATE_D for _ in NODE_ORDER)


@dataclass
class PlanStep:
    index: int
    node_id: str
    node_label: str
    from_state: int
    to_state: int
    title: str
    changes: list[str]
    dual_after: int
    state_after: list[int]

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "node_id": self.node_id,
            "node_label": self.node_label,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "from_info": STATE_INFO[self.from_state],
            "to_info": STATE_INFO[self.to_state],
            "cert_from": CERT_GENERATION[self.from_state],
            "cert_to": CERT_GENERATION[self.to_state],
            "trust_from": TRUST_KIND[self.from_state],
            "trust_to": TRUST_KIND[self.to_state],
            "title": self.title,
            "changes": self.changes,
            "dual_after": self.dual_after,
            "state_after": self.state_after,
        }


@dataclass
class Plan:
    requested_cap: int
    cap_effective: int
    links: list[Link]
    edges: list[tuple[int, int]]
    feasible: bool
    reload_count: int = 0
    peak_dual: int = 0
    required_cap: int = 0
    steps: list[PlanStep] = field(default_factory=list)
    states_path: list[list[int]] = field(default_factory=list)
    reason: str | None = None
    peak_nodes: list[str] = field(default_factory=list)
    required_peak_state: list[int] | None = None

    def to_dict(self) -> dict:
        return {
            "feasible": self.feasible,
            "requested_cap": self.requested_cap,
            "cap_effective": self.cap_effective,
            "links": [link.to_dict() for link in self.links],
            "link_keys": [link.key for link in self.links],
            "edge_count": len(self.edges),
            "reload_count": self.reload_count,
            "peak_dual": self.peak_dual,
            "required_cap": self.required_cap,
            "steps": [step.to_dict() for step in self.steps],
            "states_path": self.states_path,
            "reason": self.reason,
            "peak_nodes": self.peak_nodes,
            "required_peak_state": self.required_peak_state,
            "nodes": [NODES[nid] for nid in NODE_ORDER],
        }


def _describe_transition(node_id: str, frm: int, to: int) -> tuple[str, list[str]]:
    f = STATE_INFO[frm]
    t = STATE_INFO[to]
    changes: list[str] = []
    parts: list[str] = []
    if CERT_GENERATION[frm] != CERT_GENERATION[to]:
        changes.append("cert")
        parts.append(f"证书 {f['cert_label']} → {t['cert_label']}")
    if TRUST_KIND[frm] != TRUST_KIND[to]:
        changes.append("trust")
        parts.append(f"信任根 {f['trust_label']} → {t['trust_label']}")
    if not parts:
        parts.append(f"配置保持 {t['name']}")
    title = f"重载 {NODES[node_id]['label']}（{node_id}）：" + "；".join(parts)
    if "cert" in changes and "trust" in changes:
        title += "（一次重载同时更换证书与信任根）"
    return title, changes


def _bfs(cap: int, edges: list[tuple[int, int]]) -> list[tuple[int, ...]] | None:
    """BFS shortest path START -> GOAL with dual count <= cap everywhere."""
    if dual_count(START_STATE) > cap or dual_count(GOAL_STATE) > cap:
        return None
    # parent[state] = (previous_state, node_index, target_state)
    parent: dict[tuple[int, ...], tuple[tuple[int, ...], int, int] | None] = {
        START_STATE: None
    }
    queue: deque[tuple[int, ...]] = deque([START_STATE])
    while queue:
        current = queue.popleft()
        if current == GOAL_STATE:
            break
        for i in range(len(NODE_ORDER)):
            for target in range(4):
                if target == current[i]:
                    continue
                nxt = list(current)
                nxt[i] = target
                nxt_state = tuple(nxt)
                if nxt_state in parent:
                    continue
                if dual_count(nxt_state) > cap:
                    continue
                if not link_compatible(nxt_state, edges):
                    continue
                parent[nxt_state] = (current, i, target)
                queue.append(nxt_state)
    if GOAL_STATE not in parent:
        return None
    # Reconstruct states only; actions are recovered by diffing.
    path: list[tuple[int, ...]] = []
    cur: tuple[int, ...] | None = GOAL_STATE
    while cur is not None:
        path.append(cur)
        par = parent[cur]
        cur = par[0] if par is not None else None
    path.reverse()
    return path


def _diagnose_required_cap(edges: list[tuple[int, int]]) -> tuple[int, list[int], list[str]]:
    """Smallest cap that admits any plan, plus a witnessing peak state."""
    for cap in range(0, len(NODE_ORDER) + 1):
        path = _bfs(cap, edges)
        if path is not None:
            peak_state = max(path, key=dual_count)
            peak_nodes = [
                NODES[NODE_ORDER[i]]["label"]
                for i, s in enumerate(peak_state)
                if STATE_INFO[s]["dual"]
            ]
            return cap, list(peak_state), peak_nodes
    # The canonical A->B->C->D-per-node sequence always works with cap 4.
    raise RuntimeError("internal planner error: no path even with cap=4")


def make_plan(selected_keys: list[str], cap: int) -> Plan:
    links = build_links(selected_keys)
    edges = induced_edges(links)
    cap = int(cap)
    cap_effective = max(0, min(cap, len(NODE_ORDER)))

    plan = Plan(
        requested_cap=cap,
        cap_effective=cap_effective,
        links=links,
        edges=edges,
        feasible=False,
    )

    path = _bfs(cap_effective, edges)
    if path is None:
        required, peak_state, peak_nodes = _diagnose_required_cap(edges)
        plan.required_cap = required
        plan.required_peak_state = peak_state
        plan.peak_nodes = peak_nodes
        edge_desc = "、".join(
            f"{NODES[NODE_ORDER[u]]['label']}↔{NODES[NODE_ORDER[v]]['label']}"
            for u, v in edges
        ) or "（无依赖边）"
        if not links:
            plan.reason = "未勾选任何调用关系：所有节点可直接切换到新证书+仅新根，双根峰值为 0。"
            # Empty graph with cap 0 is actually feasible via direct A->D; the
            # only way to land here is an invalid cap, so keep a generic note.
        else:
            plan.reason = (
                f"当前勾选了 {len(links)} 条调用关系，归并为 {len(edges)} 条双向依赖边：{edge_desc}。"
                f"在这些链路的 mTLS 双向校验约束下，换根过程中出现“新证书节点”之前，"
                f"其所有对端都必须已经信任新 CA（处于 B/C 双根状态）；"
                f"搜索全部 256 种节点状态组合后，至少需要 {required} 台节点同时信任新旧 CA"
                f"（见证峰值状态：{ '、'.join(peak_nodes) } 同时双根）。"
                f"值班员填写的上限为 {cap}，小于最低要求 {required}，因此不存在满足约束的逐步重载计划。"
                f"请把“双根并存节点数上限”提高到 ≥ {required}，或调整勾选的调用关系（减少依赖边/降低节点度数）后重新生成。"
            )
        return plan

    # Build executable steps from the state path.
    plan.feasible = True
    plan.states_path = [list(s) for s in path]
    plan.peak_dual = max(dual_count(s) for s in path)
    plan.reload_count = len(path) - 1
    for k in range(1, len(path)):
        prev_state = path[k - 1]
        cur_state = path[k]
        changed = [i for i in range(len(NODE_ORDER)) if prev_state[i] != cur_state[i]]
        if len(changed) != 1:
            raise RuntimeError(f"planner path step {k} changes {len(changed)} nodes")
        i = changed[0]
        node_id = NODE_ORDER[i]
        title, changes = _describe_transition(node_id, prev_state[i], cur_state[i])
        plan.steps.append(
            PlanStep(
                index=k - 1,
                node_id=node_id,
                node_label=NODES[node_id]["label"],
                from_state=prev_state[i],
                to_state=cur_state[i],
                title=title,
                changes=changes,
                dual_after=dual_count(cur_state),
                state_after=list(cur_state),
            )
        )
    required, peak_state, peak_nodes = _diagnose_required_cap(edges)
    plan.required_cap = required
    plan.required_peak_state = peak_state
    plan.peak_nodes = peak_nodes
    return plan
