"""Flask drill console: page + JSON API for the mTLS root-rotation drill."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request

from .engine import DrillEngine, NoActiveSession
from .nodes import DrillWorld
from .topology import (
    CANDIDATE_LINKS,
    DEFAULT_SELECTED_KEYS,
    NODE_ORDER,
    NODES,
    STATE_INFO,
    build_links,
)


def create_app(data_dir: str | Path | None = None) -> Flask:
    data_dir = data_dir or os.environ.get(
        "DRILL_DATA_DIR", str(Path.cwd() / ".drill-data")
    )
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.config["DRILL_DATA_DIR"] = str(data_dir)

    world = DrillWorld(data_dir)
    engine = DrillEngine(world)
    app.extensions["drill_world"] = world
    app.extensions["drill_engine"] = engine

    # ------------------------------------------------------------ page
    @app.get("/")
    def index() -> str:
        return render_template(
            "index.html",
            nodes=[NODES[nid] for nid in NODE_ORDER],
            candidate_links=[
                {"key": f"{s}->{t}", "source": s, "target": t, "group": g,
                 "source_label": NODES[s]["label"], "target_label": NODES[t]["label"]}
                for s, t, g in CANDIDATE_LINKS
            ],
            default_selected=DEFAULT_SELECTED_KEYS,
            state_info={str(k): v for k, v in STATE_INFO.items()},
        )

    # ------------------------------------------------------------ health
    @app.get("/api/healthz")
    def healthz():
        return jsonify(
            {
                "ok": True,
                "service": "mtls-root-rotation-drill",
                "data_dir": str(data_dir),
                "live_states": world.state_dict(),
                "ports": {nid: world.nodes[nid].port for nid in NODE_ORDER},
            }
        )

    @app.get("/api/topology")
    def topology():
        return jsonify(
            {
                "nodes": [NODES[nid] for nid in NODE_ORDER],
                "candidate_links": [
                    {
                        "key": f"{s}->{t}",
                        "source": s,
                        "target": t,
                        "group": g,
                        "source_label": NODES[s]["label"],
                        "target_label": NODES[t]["label"],
                    }
                    for s, t, g in CANDIDATE_LINKS
                ],
                "default_selected": DEFAULT_SELECTED_KEYS,
                "state_info": {str(k): v for k, v in STATE_INFO.items()},
                "live_states": world.state_dict(),
                "ports": {nid: world.nodes[nid].port for nid in NODE_ORDER},
            }
        )

    @app.get("/api/state")
    def get_state():
        session = engine.session
        return jsonify(
            {
                "session": session.to_dict() if session else None,
                "live_states": world.state_dict(),
                "ports": {nid: world.nodes[nid].port for nid in NODE_ORDER},
            }
        )

    # ------------------------------------------------------------ plan
    @app.post("/api/plan")
    def create_plan():
        body: dict[str, Any] = request.get_json(silent=True) or {}
        raw_links = body.get("links")
        if not isinstance(raw_links, list) or not raw_links:
            return jsonify({"ok": False, "error": "请至少勾选一条调用关系。"}), 400
        links = [str(x) for x in raw_links]
        cap_raw = body.get("cap")
        try:
            if isinstance(cap_raw, bool):
                raise ValueError
            cap = int(cap_raw)
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "双根并存节点数上限必须是 0–4 的整数。"}), 400
        if not 0 <= cap <= len(NODE_ORDER):
            return jsonify(
                {"ok": False, "error": f"双根并存节点数上限必须在 0–{len(NODE_ORDER)} 之间。"}
            ), 400
        try:
            session = engine.create_session(links, cap)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify(
            {
                "ok": True,
                "session": session.to_dict(),
                "live_states": world.state_dict(),
                "ports": {nid: world.nodes[nid].port for nid in NODE_ORDER},
            }
        )

    # ------------------------------------------------------------ step
    @app.post("/api/step")
    def execute_step():
        body: dict[str, Any] = request.get_json(silent=True) or {}
        inject = bool(body.get("inject_failure", False))
        try:
            session = engine.execute_next(inject_failure=inject)
        except NoActiveSession:
            return jsonify({"ok": False, "error": "尚未生成计划。"}), 409
        except RuntimeError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 409
        return jsonify(
            {
                "ok": True,
                "session": session.to_dict(),
                "live_states": world.state_dict(),
                "ports": {nid: world.nodes[nid].port for nid in NODE_ORDER},
            }
        )

    # ------------------------------------------------------------ probes
    @app.post("/api/probe")
    def probe_now():
        body: dict[str, Any] = request.get_json(silent=True) or {}
        raw_links = body.get("links")
        try:
            if isinstance(raw_links, list) and raw_links:
                keys = [str(x) for x in raw_links]
                build_links(keys)  # validate against the candidate topology
                probes = engine.probe_current_links(keys)
            else:
                probes = engine.probe_current_links()
        except NoActiveSession:
            if not (isinstance(raw_links, list) and raw_links):
                return jsonify({"ok": False, "error": "请先勾选调用关系并生成计划。"}), 409
            keys = [str(x) for x in raw_links]
            probes = world.probe_all(keys)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify(
            {
                "ok": True,
                "probes": [p.to_dict() for p in probes],
                "live_states": world.state_dict(),
            }
        )

    # ------------------------------------------------------------ reset
    @app.post("/api/reset")
    def reset_drill():
        engine.reset()
        return jsonify(
            {
                "ok": True,
                "session": None,
                "live_states": world.state_dict(),
                "ports": {nid: world.nodes[nid].port for nid in NODE_ORDER},
            }
        )

    # ------------------------------------------------------------ errors
    @app.errorhandler(404)
    def not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "接口不存在"}), 404
        return render_template("index.html", **_template_context()), 404

    return app


def _template_context() -> dict[str, Any]:
    return {
        "nodes": [NODES[nid] for nid in NODE_ORDER],
        "candidate_links": [
            {"key": f"{s}->{t}", "source": s, "target": t, "group": g}
            for s, t, g in CANDIDATE_LINKS
        ],
        "default_selected": DEFAULT_SELECTED_KEYS,
        "state_info": {str(k): v for k, v in STATE_INFO.items()},
    }


def main() -> None:
    app = create_app()
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0")
    app.run(host=host, port=port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
