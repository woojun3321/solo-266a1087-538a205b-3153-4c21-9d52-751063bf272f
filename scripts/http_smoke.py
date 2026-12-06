#!/usr/bin/env python3
"""HTTP smoke driver for a running drill server (used by scripts/ and CI).

Usage: python3 scripts/http_smoke.py [base_url]
Drives the full API flow: topology -> feasible plan -> injected reload
failure with rollback -> retry -> completion -> live probes -> unsolvable
diagnostic -> page/static assets.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"


def call(path: str, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    method = "POST" if payload is not None else "GET"
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_raw(path: str) -> bytes:
    with urllib.request.urlopen(BASE + path, timeout=10) as resp:
        return resp.read()


def main() -> int:
    health = None
    for _ in range(60):
        try:
            health = call("/api/healthz")
            break
        except Exception:
            time.sleep(0.5)
    if health is None:
        print("FAIL: server never became healthy", file=sys.stderr)
        return 1
    print("[1] healthz:", health["ok"], health["live_states"])
    assert health["ok"] is True

    topo = call("/api/topology")
    links = topo["default_selected"]
    print("[2] topology nodes:", [n["id"] for n in topo["nodes"]],
          "candidate links:", len(topo["candidate_links"]))
    assert len(topo["nodes"]) == 4 and len(topo["candidate_links"]) == 12

    pki = call("/api/pki")
    import re
    fp_re = re.compile(r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
    print("[2b] pki volume_mode=%s counts=%s" % (pki["volume_mode"], pki["counts"]))
    assert set(pki["ca"]) == {"old", "new"}
    assert fp_re.match(pki["ca"]["old"]["fingerprint_sha256"])
    assert fp_re.match(pki["ca"]["new"]["fingerprint_sha256"])
    assert len(pki["leaves"]) == 4
    for nid, gens in pki["leaves"].items():
        assert set(gens) == {"old", "new"}
        for gen, entry in gens.items():
            assert entry["status"] in {"reused", "adopted", "issued", "reissued"}
            assert fp_re.match(entry["fingerprint_sha256"])
    page_html = get_raw("/").decode("utf-8")
    assert "CA 指纹核对与证书复用台账" in page_html
    assert pki["ca"]["old"]["fingerprint_sha256"] in page_html
    assert pki["ca"]["new"]["fingerprint_sha256"] in page_html

    plan_resp = call("/api/plan", {"links": links, "cap": 4})
    session = plan_resp["session"]
    plan = session["plan"]
    print("[3] plan: feasible=%s reloads=%s peak=%s required=%s"
          % (plan["feasible"], plan["reload_count"], plan["peak_dual"], plan["required_cap"]))
    assert plan["feasible"] and plan["reload_count"] == 8 and plan["peak_dual"] == 4

    fail_resp = call("/api/step", {"inject_failure": True})
    failed = fail_resp["session"]
    print("[4] injected failure -> status=%s index=%s" % (failed["status"], failed["index"]))
    print("    error:", failed["last_error"])
    assert failed["status"] == "failed" and failed["index"] == 0
    ev = failed["events"][-1]
    assert ev["rollback_check"]["ok"] is True
    assert all(p["ok"] for p in ev["post_failure_probes"])
    assert fail_resp["live_states"] == {"proxy-a": 0, "proxy-b": 0, "gw-x": 0, "gw-y": 0}

    retried = call("/api/step", {"inject_failure": False})["session"]
    print("[5] retry -> status=%s index=%s" % (retried["status"], retried["index"]))
    assert retried["status"] == "ready" and retried["index"] == 1

    session = retried
    steps = 0
    while session["status"] != "completed":
        session = call("/api/step", {})["session"]
        steps += 1
    print("[6] completed after %s further steps; index=%s" % (steps, session["index"]))
    assert session["status"] == "completed" and session["index"] == 8
    assert all(e["ok"] for e in session["events"] if e["ok"])
    for e in session["events"]:
        if e["ok"]:
            assert all(p["ok"] for p in e["probes"]), e["error"]

    state = call("/api/state")
    print("[7] final live states:", state["live_states"])
    assert all(v == 3 for v in state["live_states"].values())

    probes = call("/api/probe", {})["probes"]
    for p in probes:
        print("    probe", p["key"], p["ok"], p["server_issuer"], "->", p["client_issuer"])
    assert all(p["ok"] and p["server_issuer"] == "DRILL-NEW-CA"
               and p["client_issuer"] == "DRILL-NEW-CA" for p in probes)

    page = get_raw("/").decode("utf-8")
    assert "双向 TLS 换根演练台" in page
    js = get_raw("/static/app.js")
    css = get_raw("/static/styles.css")
    assert b"generatePlan" in js and b"state-badge" in css
    print("[8] page + static assets served OK")

    bad = call("/api/plan", {"links": links, "cap": 2})["session"]["plan"]
    print("[9] cap=2 -> feasible=%s required_cap=%s" % (bad["feasible"], bad["required_cap"]))
    assert bad["feasible"] is False and bad["required_cap"] == 4 and bad["reason"]

    print("HTTP SMOKE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
