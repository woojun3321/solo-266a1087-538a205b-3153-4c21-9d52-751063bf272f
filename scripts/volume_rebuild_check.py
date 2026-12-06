#!/usr/bin/env python3
"""End-to-end preserved-volume rebuild and material-corruption checker.

This is the host-side equivalent of the Docker Compose workflow:

    docker compose up --build          # boot #1 on a fresh named volume
    ... run a full drill round ...
    docker compose down
    docker compose up --build          # boot #2 with the SAME volume

Each "container boot" here is the exact image entrypoint
``python -m drill.web`` launched as a real subprocess with
``DRILL_DATA_DIR`` pointing at a directory that stands in for the named
volume ``mtls-drill-data``.  No Docker daemon is required, so the same
check runs in the delivery sandbox and in CI.

Scenarios
---------
A. Empty volume first boot: ``/api/pki`` reports the two generated CAs and
   8 newly issued node/generation leaves; drive the default 4-link plan to
   completion (all nodes D, real NEW/NEW mTLS).
B. Restart against the same volume: both CA fingerprints and all 8 leaf
   fingerprints are byte-identity stable; every leaf status is ``reused``;
   startup live states are all A (new round from the old root); the default
   links complete real mTLS with OLD issuers.
C. Legacy old-version volume (round-end volume copy with ``pki/leaves``
   removed, exactly the layout the previous app version persisted): the two
   CAs are reused with identical fingerprints; the round-end NEW leaves are
   adopted from ``runtime/<node>/live``; the OLD slots are re-signed; the
   server boots and baseline mTLS passes.
D. CA material corruption in three variants (garbled NEW cert, missing OLD
   key, OLD/NEW key swap): the server process must exit non-zero during
   startup, its log must name the generation and problem, and the original
   files must be left on disk unchanged.
E. One defective leaf slot (garbled ``gw-x/new/cert.pem`` on a volume whose
   active live bundle is OLD): the server stays up, only that slot is
   re-signed, every other volume file stays byte-identical, and a real
   single-edge plan drives the repaired NEW leaf through successful mTLS.

Usage:
    python3 scripts/volume_rebuild_check.py [--workdir DIR] [--port N] [--keep]

Exit code 0 means every scenario passed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
FP_RE = r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$"
DEFAULT_LINKS = [
    "proxy-a->gw-x",
    "proxy-a->gw-y",
    "proxy-b->gw-x",
    "proxy-b->gw-y",
]


class CheckFailure(RuntimeError):
    pass


class Report:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        self.results.append((name, bool(condition), detail))
        mark = "PASS" if condition else "FAIL"
        print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""), flush=True)
        if not condition:
            raise CheckFailure(f"{name}: {detail}")

    def summary(self) -> int:
        failed = [r for r in self.results if not r[1]]
        print("\n" + "=" * 78)
        for name, ok, detail in self.results:
            print(f"  {'✓' if ok else '✗'} {name}")
        print("=" * 78)
        if failed:
            print(f"VOLUME REBUILD CHECK FAILED ({len(failed)} failed)")
            return 1
        print(f"VOLUME REBUILD CHECK OK ({len(self.results)} assertions)")
        return 0


# --------------------------------------------------------------------------- HTTP
def http_request(base: str, path: str, payload: dict[str, Any] | None = None,
                 timeout: float = 30.0) -> Any:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        base + path, data=data, headers=headers,
        method="POST" if payload is not None else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise CheckFailure(f"HTTP {exc.code} for {path}: {detail[:500]}") from exc


def wait_health(base: str, proc: subprocess.Popen, log_path: Path,
                timeout: float = 45.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = log_tail(log_path)
            raise CheckFailure(
                f"server exited early with code {proc.returncode} before health; "
                f"log tail:\n{tail}"
            )
        try:
            health = http_request(base, "/api/healthz", timeout=3)
            if health.get("ok"):
                return health
        except Exception as exc:  # connection refused while booting is expected
            last_err = str(exc)
        time.sleep(0.5)
    raise CheckFailure(f"server did not become healthy within {timeout}s ({last_err})")


def log_tail(path: Path, lines: int = 40) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        return "<no log file>"


# --------------------------------------------------------------------------- process
def build_env(volume: Path, port: int) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "DRILL_DATA_DIR": str(volume),
            "HOST": "127.0.0.1",
            "PORT": str(port),
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    path_parts = [str(REPO_ROOT)]
    # Sandbox bootstrap convention used by scripts/selftest.sh.
    if Path("/tmp/pylibs").is_dir():
        path_parts.append("/tmp/pylibs")
    existing = env.get("PYTHONPATH", "")
    if existing:
        path_parts.append(existing)
    env["PYTHONPATH"] = ":".join(path_parts)
    return env


class Server:
    def __init__(self, workdir: Path, volume: Path, port: int, tag: str):
        self.volume = volume
        self.port = port
        self.base = f"http://127.0.0.1:{port}"
        self.log_path = workdir / "logs" / f"{tag}.log"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_fh = self.log_path.open("wb")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "drill.web"],
            cwd=str(REPO_ROOT),
            env=build_env(volume, port),
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )

    def wait_healthy(self) -> dict[str, Any]:
        return wait_health(self.base, self.proc, self.log_path)

    def get_pki(self) -> dict[str, Any]:
        return http_request(self.base, "/api/pki")

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                self.proc.terminate()
            try:
                self.proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    self.proc.kill()
                self.proc.wait(timeout=10)
        try:
            self._log_fh.close()
        except OSError:
            pass

    def wait_exit(self, timeout: float = 30.0) -> int:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.stop()
            raise CheckFailure(
                f"fatal-corruption server did not exit within {timeout}s; log:\n"
                f"{log_tail(self.log_path)}"
            )


# --------------------------------------------------------------------------- fs helpers
def manifest(root: Path) -> dict[str, str]:
    import hashlib

    out: dict[str, str] = {}
    for p in root.rglob("*"):
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def leaf_fp_map(pki: dict[str, Any]) -> dict[tuple[str, str], str]:
    return {
        (node_id, gen): entry["fingerprint_sha256"]
        for node_id, gens in pki["leaves"].items()
        for gen, entry in gens.items()
    }


def run_full_default_plan(base: str, rep: Report, label: str) -> None:
    plan = http_request(base, "/api/plan", {"links": DEFAULT_LINKS, "cap": 4})["session"]
    p = plan["plan"]
    rep.check(f"{label}: default plan feasible with 8 reloads",
              p["feasible"] and p["reload_count"] == 8,
              f"feasible={p['feasible']} reloads={p.get('reload_count')}")
    session = plan
    steps = 0
    while session["status"] != "completed":
        session = http_request(base, "/api/step", {})["session"]
        steps += 1
        if session["status"] == "failed":
            raise CheckFailure(f"{label}: step failed: {session.get('last_error')}")
        ev = session["events"][-1]
        if ev.get("ok"):
            bad = [x for x in ev.get("probes", []) if not x.get("ok")]
            if bad:
                raise CheckFailure(f"{label}: probes failed at step {steps}: {bad}")
    rep.check(f"{label}: all 8 steps committed with passing mTLS probes",
              session["index"] == 8 and session["status"] == "completed",
              f"index={session['index']}")
    state = http_request(base, "/api/state")
    rep.check(f"{label}: all nodes end in state D (NEW-only)",
              all(v == 3 for v in state["live_states"].values()),
              json.dumps(state["live_states"], ensure_ascii=False))
    probes = http_request(base, "/api/probe", {"links": DEFAULT_LINKS})["probes"]
    rep.check(f"{label}: final 4 links mTLS OK with NEW issuer both sides",
              all(p["ok"] and p["server_issuer"] == "DRILL-NEW-CA"
                  and p["client_issuer"] == "DRILL-NEW-CA" for p in probes),
              "; ".join(f"{p['key']}:{p['ok']}:{p.get('server_issuer')}" for p in probes))


# --------------------------------------------------------------------------- scenarios
def scenario_a_boot_and_round(workdir: Path, port: int, rep: Report):
    volume = workdir / "volume"
    volume.mkdir(parents=True, exist_ok=True)
    srv = Server(workdir, volume, port, "a-boot1")
    try:
        srv.wait_healthy()
        pki = srv.get_pki()
        rep.check("A1 empty volume mode", pki["volume_mode"] == "empty", pki["volume_mode"])
        rep.check("A2 both CAs generated with valid SHA-256 fingerprints",
                  all(pki["ca"][g]["source"] == "generated"
                      and _is_fp(pki["ca"][g]["fingerprint_sha256"]) for g in ("old", "new")),
                  json.dumps({g: pki["ca"][g]["fingerprint_sha256"] for g in pki["ca"]}))
        rep.check("A3 eight node/generation leaves issued",
                  pki["counts"]["issued"] == 8 and len(pki["leaves"]) == 4,
                  json.dumps(pki["counts"]))
        recorded = {
            "ca": {g: pki["ca"][g]["fingerprint_sha256"] for g in ("old", "new")},
            "leaves": leaf_fp_map(pki),
        }
        run_full_default_plan(srv.base, rep, "A4")
    finally:
        srv.stop()
    # Pristine snapshot of the volume exactly at round end: runtime/live holds
    # the NEW certificates still in use (the material an old-version volume
    # would retain).  Scenario C builds its legacy volume from this snapshot.
    roundend = workdir / "golden-roundend"
    shutil.copytree(volume, roundend)
    return volume, recorded, roundend


def scenario_b_rebuild_same_volume(workdir: Path, volume: Path, recorded: dict,
                                   port: int, rep: Report) -> None:
    srv = Server(workdir, volume, port, "b-rebuild")
    try:
        srv.wait_healthy()
        pki = srv.get_pki()
        rep.check("B1 existing-volume mode after rebuild",
                  pki["volume_mode"] == "existing", pki["volume_mode"])
        for gen in ("old", "new"):
            fp = pki["ca"][gen]["fingerprint_sha256"]
            rep.check(f"B2 {gen.upper()} CA fingerprint identical after rebuild",
                      fp == recorded["ca"][gen] and pki["ca"][gen]["source"] == "volume",
                      f"now={fp[:23]}…")
        now_leaves = leaf_fp_map(pki)
        same = all(now_leaves[k] == v for k, v in recorded["leaves"].items())
        reused = all(pki["leaves"][n][g]["status"] == "reused"
                      for n in ("proxy-a", "proxy-b", "gw-x", "gw-y")
                      for g in ("old", "new"))
        rep.check("B3 all 8 leaf fingerprints identical and status=reused",
                  same and reused and len(now_leaves) == 8,
                  f"same={same} reused={reused} counts={pki['counts']}")
        topo = http_request(srv.base, "/api/topology")
        rep.check("B4 new round starts at old-root state A for all nodes",
                  all(v == 0 for v in topo["live_states"].values()),
                  json.dumps(topo["live_states"]))
        probes = http_request(srv.base, "/api/probe", {"links": DEFAULT_LINKS})["probes"]
        rep.check("B5 baseline 4 links real mTLS OK with OLD issuer after rebuild",
                  all(p["ok"] and p["server_issuer"] == "DRILL-OLD-CA"
                      and p["client_issuer"] == "DRILL-OLD-CA" for p in probes),
                  "; ".join(f"{p['key']}:{p['ok']}:{p.get('error') or p.get('server_issuer')}"
                            for p in probes))
        page = urllib.request.urlopen(srv.base + "/", timeout=10).read().decode("utf-8")
        rep.check("B6 page shows PKI ledger card and both CA fingerprints",
                  "CA 指纹核对与证书复用台账" in page
                  and recorded["ca"]["old"] in page and recorded["ca"]["new"] in page)
    finally:
        srv.stop()


def scenario_c_legacy_volume(workdir: Path, roundend: Path, recorded: dict,
                             port: int, rep: Report) -> None:
    legacy = workdir / "legacy-volume"
    if legacy.exists():
        shutil.rmtree(legacy)
    # Start from the round-end snapshot (runtime/live = NEW certs in use) and
    # remove the new-code per-generation leaf store to emulate the old version.
    shutil.copytree(roundend, legacy)
    shutil.rmtree(legacy / "pki" / "leaves")
    srv = Server(workdir, legacy, port, "c-legacy")
    try:
        srv.wait_healthy()
        pki = srv.get_pki()
        ca_same = all(pki["ca"][g]["fingerprint_sha256"] == recorded["ca"][g]
                      for g in ("old", "new"))
        rep.check("C1 legacy volume: both CA fingerprints preserved", ca_same)
        new_adopted = all(pki["leaves"][n]["new"]["status"] == "adopted"
                          and pki["leaves"][n]["new"]["fingerprint_sha256"]
                          == recorded["leaves"][(n, "new")]
                          for n in ("proxy-a", "proxy-b", "gw-x", "gw-y"))
        rep.check("C2 round-end NEW leaves adopted from runtime live", new_adopted,
                  json.dumps(pki["counts"]))
        old_reissued = all(pki["leaves"][n]["old"]["status"] == "reissued"
                           for n in ("proxy-a", "proxy-b", "gw-x", "gw-y"))
        rep.check("C3 missing OLD leaf store slots are re-signed individually", old_reissued)
        topo = http_request(srv.base, "/api/topology")
        rep.check("C4 legacy volume boots at state A",
                  all(v == 0 for v in topo["live_states"].values()),
                  json.dumps(topo["live_states"]))
        probes = http_request(srv.base, "/api/probe", {"links": DEFAULT_LINKS})["probes"]
        rep.check("C5 baseline mTLS passes on migrated legacy volume",
                  all(p["ok"] and p["server_issuer"] == "DRILL-OLD-CA" for p in probes),
                  "; ".join(f"{p['key']}:{p['ok']}:{p.get('error')}" for p in probes if not p["ok"]))
    finally:
        srv.stop()


def scenario_d_ca_corruption(workdir: Path, golden: Path, base_port: int,
                             rep: Report) -> None:
    cases = [
        ("new_cert_garbled", "new", "ca.cert.pem",
         lambda v: (v / "pki/new/ca.cert.pem").write_bytes(b"GARBLED CA CERTIFICATE\n"),
         ["PKI 启动失败", "NEW CA", "损坏"]),
        ("old_key_missing", "old", "ca.key.pem",
         lambda v: (v / "pki/old/ca.key.pem").unlink(),
         ["PKI 启动失败", "OLD CA", "ca.key.pem", "缺少"]),
        ("new_key_mismatch", "new", "ca.key.pem",
         lambda v: shutil.copyfile(v / "pki/old/ca.key.pem", v / "pki/new/ca.key.pem"),
         ["PKI 启动失败", "NEW CA", "不配对"]),
    ]
    for idx, (name, gen, fname, mutate, needles) in enumerate(cases):
        vol = workdir / f"fatal-{name}"
        if vol.exists():
            shutil.rmtree(vol)
        shutil.copytree(golden, vol)
        target = vol / "pki" / gen / fname
        mutate(vol)
        mutated_marker = target.read_bytes() if target.exists() else None
        srv = Server(workdir, vol, base_port + 20 + idx, f"d-{name}")
        try:
            code = srv.wait_exit(timeout=30)
            log = log_tail(srv.log_path, lines=60)
            rep.check(f"D-{idx+1} {name}: process exits non-zero (got {code})",
                      code not in (0, None), f"returncode={code}")
            missing = [n for n in needles if n not in log]
            rep.check(f"D-{idx+1} {name}: log names generation/problem {needles}",
                      not missing, f"missing={missing}")
            # Failed CA validation must not rewrite/remove the offending file.
            after = target.read_bytes() if target.exists() else None
            rep.check(f"D-{idx+1} {name}: volume material preserved untouched",
                      after == mutated_marker,
                      f"target={target.relative_to(vol)} exists={target.exists()}")
        finally:
            srv.stop()


def scenario_e_leaf_repair(workdir: Path, golden: Path, recorded: dict,
                           port: int, rep: Report) -> None:
    vol = workdir / "leaf-bad"
    if vol.exists():
        shutil.rmtree(vol)
    shutil.copytree(golden, vol)
    bad_cert = vol / "pki/leaves/gw-x/new/cert.pem"
    bad_cert.write_bytes(b"garbled leaf certificate for repair check\n")
    m0 = manifest(vol)

    srv = Server(workdir, vol, port, "e-leaf-repair")
    try:
        srv.wait_healthy()
        pki = srv.get_pki()
        entry = pki["leaves"]["gw-x"]["new"]
        rep.check("E1 defective gw-x/NEW slot reported reissued",
                  entry["status"] == "reissued" and entry["issuer_cn"] == "DRILL-NEW-CA",
                  f"status={entry['status']} defect={entry.get('defect')}")
        other_ok = all(
            pki["leaves"][n][g]["fingerprint_sha256"] == recorded["leaves"][(n, g)]
            for n in ("proxy-a", "proxy-b", "gw-x", "gw-y")
            for g in ("old", "new")
            if not (n == "gw-x" and g == "new")
        )
        ca_ok = all(pki["ca"][g]["fingerprint_sha256"] == recorded["ca"][g]
                    for g in ("old", "new"))
        rep.check("E2 all other 7 leaf fingerprints and both CAs unchanged",
                  other_ok and ca_ok, f"counts={pki['counts']}")

        # Startup reconciliation wrote only the targeted leaf pair.
        m1 = manifest(vol)
        excluded = {"pki/leaves/gw-x/new/cert.pem", "pki/leaves/gw-x/new/key.pem"}
        changed = {k for k in set(m0) | set(m1) if m0.get(k) != m1.get(k) and k not in excluded}
        rep.check("E3 no other volume file changed during startup repair",
                  not changed, f"changed={sorted(changed)[:5]}")

        # The repaired NEW leaf is actually used by a real mTLS plan.
        plan = http_request(srv.base, "/api/plan",
                            {"links": ["proxy-a->gw-x"], "cap": 2})["session"]
        rep.check("E4 single-edge plan feasible (6 reloads)",
                  plan["plan"]["feasible"] and plan["plan"]["reload_count"] == 6,
                  f"reloads={plan['plan'].get('reload_count')}")
        session = plan
        while session["status"] != "completed":
            session = http_request(srv.base, "/api/step", {})["session"]
            if session["status"] == "failed":
                raise CheckFailure(f"E5 plan failed: {session.get('last_error')}")
        probes = http_request(srv.base, "/api/probe",
                              {"links": ["proxy-a->gw-x"]})["probes"]
        rep.check("E5 repaired gw-x NEW leaf completes real mTLS (NEW/NEW)",
                  session["status"] == "completed"
                  and all(p["ok"] and p["server_issuer"] == "DRILL-NEW-CA"
                          and p["client_issuer"] == "DRILL-NEW-CA" for p in probes),
                  "; ".join(f"{p['key']}:{p['ok']}:{p.get('error') or p.get('server_issuer')}"
                            for p in probes))
    finally:
        srv.stop()


def _is_fp(value: str) -> bool:
    import re
    return bool(re.match(FP_RE, value or ""))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", default=None,
                        help="directory for the simulated volume and logs (default: temp dir)")
    parser.add_argument("--port", type=int, default=18120, help="first TCP port to use")
    parser.add_argument("--keep", action="store_true",
                        help="keep the work directory on success (default keeps on failure)")
    args = parser.parse_args()

    workdir = Path(args.workdir) if args.workdir else Path(
        tempfile.mkdtemp(prefix="drill-volume-check-"))
    workdir.mkdir(parents=True, exist_ok=True)
    print(f"[info] work directory (simulated named volume + logs): {workdir}")
    print(f"[info] repo root: {REPO_ROOT} | python: {sys.executable}")

    rep = Report()
    try:
        volume, recorded, roundend = scenario_a_boot_and_round(workdir, args.port, rep)
        scenario_b_rebuild_same_volume(workdir, volume, recorded, args.port + 1, rep)
        scenario_c_legacy_volume(workdir, roundend, recorded, args.port + 2, rep)
        scenario_d_ca_corruption(workdir, volume, args.port, rep)
        scenario_e_leaf_repair(workdir, volume, recorded, args.port + 10, rep)
    except CheckFailure as exc:
        print(f"\n[ABORT] {exc}", file=sys.stderr)
        print(f"[info] work directory preserved for inspection: {workdir}", file=sys.stderr)
        return 1
    code = rep.summary()
    if code == 0 and not args.keep and args.workdir is None:
        shutil.rmtree(workdir, ignore_errors=True)
    else:
        print(f"[info] artifacts kept under: {workdir}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
