"""Session state machine for step-by-step plan execution.

A session owns one generated plan and the execution cursor ``index`` (number
of steps successfully committed).  Executing the next step:

  1. reloads exactly the plan's one node (optionally with injected failure);
  2. on reload failure the node runtime has already rolled back to its
     previous committed configuration; the cursor does not advance and the
     session enters ``failed`` waiting for retry;
  3. on successful reload, every selected link is probed with a fresh real
     mTLS connection; any probe failure also halts the step;
  4. otherwise the cursor advances and the session becomes ``completed``
     after the last step.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from .nodes import DrillWorld, NodeReloadError, ProbeResult
from .planner import Plan, make_plan


class NoActiveSession(RuntimeError):
    pass


@dataclass
class Session:
    session_id: str
    links: list[str]
    cap: int
    plan: Plan
    index: int = 0
    status: str = "ready"  # ready | failed | completed
    events: list[dict[str, Any]] = field(default_factory=list)
    failed_step: int | None = None
    last_error: str | None = None
    _attempts: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "links": self.links,
            "cap": self.cap,
            "plan": self.plan.to_dict(),
            "index": self.index,
            "status": self.status,
            "events": self.events,
            "failed_step": self.failed_step,
            "last_error": self.last_error,
        }


class DrillEngine:
    def __init__(self, world: DrillWorld):
        self.world = world
        self._lock = threading.RLock()
        self.session: Session | None = None

    # ------------------------------------------------------------------ session
    def create_session(self, link_keys: list[str], cap: int) -> Session:
        with self._lock:
            plan = make_plan(link_keys, cap)
            # Every new plan starts from the physical baseline A config.
            self.world.reset_initial()
            self.session = Session(
                session_id=uuid.uuid4().hex[:12],
                links=list(link_keys),
                cap=int(cap),
                plan=plan,
            )
            return self.session

    def reset(self) -> None:
        with self._lock:
            self.world.reset_initial()
            self.session = None

    def require_session(self) -> Session:
        if self.session is None:
            raise NoActiveSession("尚未生成迁移计划，请先勾选调用关系并生成计划。")
        return self.session

    # ------------------------------------------------------------------ execute
    def execute_next(self, inject_failure: bool = False) -> Session:
        with self._lock:
            session = self.require_session()
            if not session.plan.feasible:
                raise RuntimeError("当前计划无解，不能执行；请调整上限或调用关系后重新生成。")
            if session.status == "completed":
                return session

            step_index = session.index
            step = session.plan.steps[step_index]
            attempt = session._attempts.get(step_index, 0) + 1
            session._attempts[step_index] = attempt
            event: dict[str, Any] = {
                "seq": len(session.events) + 1,
                "step_index": step_index,
                "node_id": step.node_id,
                "node_label": step.node_label,
                "title": step.title,
                "attempt": attempt,
                "inject_failure": bool(inject_failure),
                "ok": False,
                "phase": "reload",
                "error": None,
                "probes": [],
                "rollback_check": None,
                "post_failure_probes": [],
                "live_states": self.world.state_dict(),
            }

            try:
                self.world.reload_node(
                    step.node_id, step.to_state, inject_failure=inject_failure
                )
            except NodeReloadError as exc:
                # The node runtime rolled the listener back to the previous
                # committed state.  Verify the rollback and re-test all links
                # against that preserved configuration as evidence.
                event["phase"] = "reload"
                event["error"] = str(exc)
                try:
                    self_probe = self.world.probe_self(step.node_id)
                    event["rollback_check"] = self_probe.to_dict()
                except Exception as rb_exc:  # pragma: no cover
                    event["rollback_check"] = {"ok": False, "error": str(rb_exc)}
                event["post_failure_probes"] = [
                    p.to_dict() for p in self.world.probe_all(session.links)
                ]
                event["live_states"] = self.world.state_dict()
                session.events.append(event)
                session.status = "failed"
                session.failed_step = step_index
                session.last_error = str(exc)
                return session

            # Reload committed: real mTLS verification of every selected link.
            probes: list[ProbeResult] = self.world.probe_all(session.links)
            event["phase"] = "verify"
            event["probes"] = [p.to_dict() for p in probes]
            event["live_states"] = self.world.state_dict()
            probe_failures = [p for p in probes if not p.ok]
            if probe_failures:
                event["error"] = (
                    f"重载后有 {len(probe_failures)}/{len(probes)} 条选定链路 mTLS 实测失败："
                    + "；".join(f"{p.key}({p.error})" for p in probe_failures)
                )
                session.events.append(event)
                session.status = "failed"
                session.failed_step = step_index
                session.last_error = event["error"]
                return session

            event["ok"] = True
            event["error"] = None
            session.events.append(event)
            session.last_error = None
            session.failed_step = None
            session.index = step_index + 1
            if session.index >= len(session.plan.steps):
                session.status = "completed"
            else:
                session.status = "ready"
            return session

    def probe_current_links(self, link_keys: list[str] | None = None) -> list[ProbeResult]:
        with self._lock:
            keys = link_keys
            if keys is None:
                keys = self.require_session().links
            return self.world.probe_all(keys)
