#!/usr/bin/env python3
"""End-to-end self-test for the mTLS root-rotation drill.

Covers:
  * planner optimality invariants and no-solution diagnostics;
  * real PKI issuance and real mTLS handshakes for every planned step;
  * failure injection -> rollback -> halt at the same step -> retry;
  * final state (new certs, new-CA-only trust) including negative probes;
  * preserved-volume rebuild semantics: stable CA fingerprints and leaf
    reuse, legacy live-bundle adoption, fatal CA corruption naming the
    generation with files preserved, and single-leaf repair;
  * the Flask HTTP/JSON API and the compose file shape.

Run:  PYTHONPATH=/tmp/pylibs:/workspace python3 tests/selftest.py -v
(or:  scripts/selftest.sh, which also runs scripts/volume_rebuild_check.py)
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from drill.engine import DrillEngine  # noqa: E402
from drill.nodes import DrillWorld  # noqa: E402
from drill.pki import Pki, VolumeMaterialError  # noqa: E402
from drill.planner import make_plan  # noqa: E402
from drill.topology import (  # noqa: E402
    CANDIDATE_KEYS,
    COMPAT,
    DEFAULT_SELECTED_KEYS,
    NODE_ORDER,
    build_links,
    dual_count,
    induced_edges,
)

ALL_KEYS = sorted(CANDIDATE_KEYS)


def assert_plan_invariants(testcase: unittest.TestCase, plan, cap: int) -> None:
    """Every returned plan must satisfy the model and the cap."""
    testcase.assertTrue(plan.feasible)
    testcase.assertEqual(plan.reload_count, len(plan.steps))
    testcase.assertEqual(plan.states_path[0], [0, 0, 0, 0])
    testcase.assertEqual(plan.states_path[-1], [3, 3, 3, 3])
    testcase.assertLessEqual(plan.peak_dual, cap)
    edges = plan.edges  # already unique undirected node-index pairs
    for state in plan.states_path:
        testcase.assertLessEqual(dual_count(state), cap)
        for u, v in edges:
            testcase.assertEqual(COMPAT[state[u]][state[v]], 1,
                                 f"incompatible state {state} edge {u}-{v}")
    for k, step in enumerate(plan.steps):
        prev = plan.states_path[k]
        cur = plan.states_path[k + 1]
        changed = [i for i in range(4) if prev[i] != cur[i]]
        testcase.assertEqual(len(changed), 1)
        testcase.assertEqual(step.index, k)
        testcase.assertEqual(step.state_after, cur)
        testcase.assertEqual(step.dual_after, dual_count(cur))


class PlannerTests(unittest.TestCase):
    def test_default_topology_cap4_optimal_shape(self):
        plan = make_plan(DEFAULT_SELECTED_KEYS, 4)
        assert_plan_invariants(self, plan, 4)
        self.assertEqual(plan.reload_count, 8)
        self.assertEqual(plan.peak_dual, 4)
        self.assertEqual(plan.required_cap, 4)
        # The first two reloads only extend trust; the clever steps combine
        # cert + trust changes in one reload.
        self.assertEqual(plan.steps[0].changes, ["trust"])
        self.assertIn("cert", plan.steps[2].changes)
        self.assertIn("trust", plan.steps[2].changes)

    def test_default_topology_caps_below4_unsolvable(self):
        for cap in (0, 1, 2, 3):
            plan = make_plan(DEFAULT_SELECTED_KEYS, cap)
            self.assertFalse(plan.feasible, f"cap={cap} should be infeasible")
            self.assertEqual(plan.required_cap, 4)
            self.assertIn("不存在满足约束", plan.reason)
            self.assertIn("≥ 4", plan.reason)
            self.assertEqual(set(plan.peak_nodes),
                             {"代理 A", "代理 B", "网关 X", "网关 Y"})
        # The diagnostic witness cap really is feasible.
        self.assertTrue(make_plan(DEFAULT_SELECTED_KEYS, 4).feasible)

    def test_single_edge_needs_two_dual_nodes(self):
        keys = ["proxy-a->gw-x"]
        ok = make_plan(keys, 2)
        assert_plan_invariants(self, ok, 2)
        self.assertEqual(ok.peak_dual, 2)
        self.assertEqual(ok.required_cap, 2)
        bad = make_plan(keys, 1)
        self.assertFalse(bad.feasible)
        self.assertEqual(bad.required_cap, 2)

    def test_empty_links_cap0_direct_cutover(self):
        plan = make_plan([], 0)
        assert_plan_invariants(self, plan, 0)
        self.assertEqual(plan.reload_count, 4)  # each isolated node A->D once
        self.assertEqual(plan.peak_dual, 0)

    def test_all_twelve_links(self):
        plan4 = make_plan(ALL_KEYS, 4)
        assert_plan_invariants(self, plan4, 4)
        self.assertEqual(len(plan4.edges), 6)  # undirected pairs collapse
        plan3 = make_plan(ALL_KEYS, 3)
        self.assertFalse(plan3.feasible)
        self.assertEqual(plan3.required_cap, 4)

    def test_random_subsets_are_consistent(self):
        import random
        rng = random.Random(20261205)
        for trial in range(80):
            keys = [k for k in ALL_KEYS if rng.random() < 0.45]
            if not keys:
                keys = [rng.choice(ALL_KEYS)]
            cap = rng.randint(0, 4)
            plan = make_plan(keys, cap)
            if plan.feasible:
                assert_plan_invariants(self, plan, cap)
            else:
                self.assertGreater(plan.required_cap, cap)
                witness = make_plan(keys, plan.required_cap)
                self.assertTrue(witness.feasible,
                                f"required_cap witness failed for {keys}")
                assert_plan_invariants(self, witness, plan.required_cap)

    def test_invalid_link_rejected(self):
        with self.assertRaises(ValueError):
            make_plan(["proxy-a->ghost"], 4)


class LiveMtlsTests(unittest.TestCase):
    world: DrillWorld
    engine: DrillEngine
    data_dir: Path

    @classmethod
    def setUpClass(cls):
        cls.data_dir = Path(tempfile.mkdtemp(prefix="drill-selftest-"))
        cls.world = DrillWorld(cls.data_dir)
        cls.engine = DrillEngine(cls.world)

    @classmethod
    def tearDownClass(cls):
        cls.world.shutdown()
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def _run_full(self, keys, cap, inject_at=None, inject_retry=True):
        """Create a session and execute all steps; optionally inject one failure.

        Returns the final session.  If ``inject_at`` is given (step index),
        a failure is injected on the first attempt of that step and then the
        step is retried normally (when inject_retry).
        """
        session = self.engine.create_session(keys, cap)
        self.assertTrue(session.plan.feasible)
        # baseline real probes
        baseline = self.world.probe_all(keys)
        self.assertTrue(all(p.ok for p in baseline),
                        [ (p.key, p.error) for p in baseline if not p.ok])
        injected = False
        while session.status != "completed":
            next_index = session.index
            inject = (inject_at == next_index and not injected)
            session = self.engine.execute_next(inject_failure=inject)
            if inject:
                injected = True
                self.assertEqual(session.status, "failed")
                self.assertEqual(session.index, inject_at)
                ev = session.events[-1]
                self.assertFalse(ev["ok"])
                self.assertTrue(ev["rollback_check"]["ok"], ev["rollback_check"])
                # Preserved previous config: every selected link still works.
                self.assertTrue(all(p["ok"] for p in ev["post_failure_probes"]),
                                [(p["key"], p["error"]) for p in ev["post_failure_probes"] if not p["ok"]])
                self.assertEqual(self.world.state_tuple(),
                                 tuple(session.plan.states_path[inject_at]))
                if not inject_retry:
                    return session
                session = self.engine.execute_next(inject_failure=False)
                self.assertEqual(session.status, "ready" if session.index < len(session.plan.steps) else "completed")
            ev = session.events[-1]
            self.assertTrue(ev["ok"], ev.get("error"))
            for p in ev["probes"]:
                self.assertTrue(p["ok"], p)
        self.assertEqual(session.status, "completed")
        return session

    def test_01_baseline_real_mtls_old_ca(self):
        probes = self.world.probe_all(DEFAULT_SELECTED_KEYS)
        self.assertEqual(len(probes), 4)
        for p in probes:
            self.assertTrue(p.ok, p.error)
            self.assertEqual(p.server_issuer, "DRILL-OLD-CA")
            self.assertEqual(p.client_issuer, "DRILL-OLD-CA")
            self.assertIn("TLSv1.3", p.tls_version or "")

    def test_02_default_plan_all_steps_real_probes_and_final_state(self):
        session = self._run_full(DEFAULT_SELECTED_KEYS, 4)
        self.assertEqual(session.plan.reload_count, 8)
        # Every successful event carried four passing probes.
        success_events = [e for e in session.events if e["ok"]]
        self.assertEqual(len(success_events), 8)
        for ev in success_events:
            self.assertEqual(len(ev["probes"]), 4)
            for p in ev["probes"]:
                self.assertTrue(p["ok"], p)
        # Final live states are all D.
        self.assertEqual(self.world.state_dict(),
                         {nid: 3 for nid in NODE_ORDER})
        # Final probes prove NEW-on-NEW mutual auth.
        final_probes = self.world.probe_all(DEFAULT_SELECTED_KEYS)
        for p in final_probes:
            self.assertTrue(p.ok, p.error)
            self.assertEqual(p.server_issuer, "DRILL-NEW-CA")
            self.assertEqual(p.client_issuer, "DRILL-NEW-CA")
        # On-disk trust bundles contain exactly the NEW root.
        new_ca_pem = self.world.pki.new_ca.cert_pem
        old_ca_pem = self.world.pki.old_ca.cert_pem
        for nid in NODE_ORDER:
            trust = (self.data_dir / "runtime" / nid / "live" / "trust.pem").read_bytes()
            self.assertEqual(trust, new_ca_pem)
            cert_pem = (self.data_dir / "runtime" / nid / "live" / "cert.pem").read_bytes()
            # PEM is base64, so parse the leaf and inspect its issuer CN.
            from cryptography import x509
            leaf = x509.load_pem_x509_certificate(cert_pem)
            issuer_cn = leaf.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
            subject_cn = leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
            self.assertEqual(issuer_cn, "DRILL-NEW-CA")
            self.assertEqual(subject_cn, nid)

    def test_03_failure_on_first_step_then_retry(self):
        session = self._run_full(DEFAULT_SELECTED_KEYS, 4, inject_at=0)
        # Two attempts recorded for step 0; the first failed, the retry succeeded.
        step0_events = [e for e in session.events if e["step_index"] == 0]
        self.assertEqual(len(step0_events), 2)
        self.assertFalse(step0_events[0]["ok"])
        self.assertTrue(step0_events[0]["inject_failure"])
        self.assertTrue(step0_events[1]["ok"])
        self.assertFalse(step0_events[1]["inject_failure"])

    def test_04_failure_on_middle_step_rolls_back_and_continues(self):
        session = self._run_full(DEFAULT_SELECTED_KEYS, 4, inject_at=3)
        self.assertEqual(session.status, "completed")
        failed = [e for e in session.events if not e["ok"]]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["step_index"], 3)

    def test_05_repeated_failure_keeps_step_waiting(self):
        session = self.engine.create_session(DEFAULT_SELECTED_KEYS, 4)
        s1 = self.engine.execute_next(inject_failure=True)
        self.assertEqual(s1.status, "failed")
        self.assertEqual(s1.index, 0)
        s2 = self.engine.execute_next(inject_failure=True)
        self.assertEqual(s2.status, "failed")
        self.assertEqual(s2.index, 0)
        self.assertEqual([e["attempt"] for e in s2.events if e["step_index"] == 0], [1, 2])
        # Retry for real completes.
        s3 = self.engine.execute_next(inject_failure=False)
        self.assertEqual(s3.status, "ready")
        self.assertEqual(s3.index, 1)
        while s3.status != "completed":
            s3 = self.engine.execute_next(False)
        self.assertEqual(s3.status, "completed")

    def test_06_negative_old_client_rejected_at_final_new_only_nodes(self):
        self._run_full(["proxy-a->gw-x"], 2)
        for nid in NODE_ORDER:
            r = self.world.negative_old_client_probe(nid)
            self.assertFalse(r.ok)
            self.assertIn("UNKNOWN_CA", (r.error or "").upper().replace(" ", "_"))

    def test_07_single_edge_plan_executes(self):
        session = self._run_full(["proxy-a->gw-x"], 2)
        self.assertEqual(session.plan.reload_count, 6)
        for ev in session.events:
            if ev["ok"]:
                self.assertEqual(len(ev["probes"]), 1)
                self.assertTrue(ev["probes"][0]["ok"])


class VolumePersistenceTests(unittest.TestCase):
    """Preserved-volume rebuild semantics.

    Covers the task's startup contract: empty volume initializes; a rebuilt
    container reuses both CAs (stable fingerprints) and every valid node/generation
    leaf; old-layout volumes adopt the round-end NEW live certificate; CA
    defects name the generation and abort without touching files; a single
    defective leaf is re-signed (or adopted) in place and the node stays able
    to complete real mTLS.
    """

    FP_RE = r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="drill-volume-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _manifest(root: Path) -> dict[str, str]:
        return {
            str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()
        }

    def _run_full_plan_to_completion(self, world: DrillWorld, keys=None, cap=4):
        engine = DrillEngine(world)
        session = engine.create_session(keys or DEFAULT_SELECTED_KEYS, cap)
        self.assertTrue(session.plan.feasible)
        while session.status != "completed":
            session = engine.execute_next()
        self.assertEqual(session.status, "completed")
        return session

    def test_01_empty_volume_generates_both_cas_and_eight_leaves(self):
        pki = Pki(self.tmp / "pki")
        self.assertEqual(pki.volume_mode, "empty")
        status = pki.status_dict()
        self.assertEqual(status["counts"]["ca_generated"], 2)
        self.assertEqual(status["counts"]["issued"], 8)
        for gen in ("old", "new"):
            ca = pki._ca(gen)
            self.assertEqual(ca.source, "generated")
            self.assertTrue((self.tmp / "pki" / gen / "ca.cert.pem").is_file())
            self.assertTrue((self.tmp / "pki" / gen / "ca.key.pem").is_file())
            self.assertRegex(ca.info()["fingerprint_sha256"], self.FP_RE)
        for nid in NODE_ORDER:
            for gen in ("old", "new"):
                entry = pki.leaf_inventory[nid][gen]
                self.assertEqual(entry["status"], "issued")
                self.assertRegex(entry["fingerprint_sha256"], self.FP_RE)
                cert_pem, key_pem = pki.leaf(nid, gen)
                self.assertTrue(cert_pem.startswith(b"-----BEGIN CERTIFICATE-----"))
                self.assertTrue(key_pem.startswith(b"-----BEGIN PRIVATE KEY-----"))

    def test_02_reopen_same_volume_reuses_ca_fingerprints_and_all_leaves(self):
        first = Pki(self.tmp / "pki")
        ca_fp = {g: first._ca(g).info()["fingerprint_sha256"] for g in ("old", "new")}
        leaf_pem = {
            (nid, g): first.leaf(nid, g)[0]
            for nid in NODE_ORDER for g in ("old", "new")
        }
        second = Pki(self.tmp / "pki")
        self.assertEqual(second.volume_mode, "existing")
        for gen in ("old", "new"):
            self.assertEqual(second._ca(gen).info()["fingerprint_sha256"], ca_fp[gen])
            self.assertEqual(second._ca(gen).source, "volume")
        for (nid, gen), pem in leaf_pem.items():
            self.assertEqual(second.leaf(nid, gen)[0], pem)
            self.assertEqual(second.leaf_inventory[nid][gen]["status"], "reused")
        self.assertEqual(second.status_dict()["counts"]["reused"], 8)
        self.assertEqual(second.repairs, [])

    def test_03_world_reboot_starts_at_old_root_a_with_reused_identity(self):
        world1 = DrillWorld(self.tmp)
        try:
            old_fp = world1.pki.old_ca.info()["fingerprint_sha256"]
            old_leaf_fp = world1.pki.leaf_inventory["proxy-a"]["old"]["fingerprint_sha256"]
            baseline = world1.probe_all(DEFAULT_SELECTED_KEYS)
            self.assertTrue(all(p.ok for p in baseline),
                            [(p.key, p.error) for p in baseline if not p.ok])
            self._run_full_plan_to_completion(world1)
            self.assertEqual(world1.state_tuple(), (3, 3, 3, 3))
            # End-of-round active NEW leaf for proxy-a (the cert still in use).
            new_live_cert = (self.tmp / "runtime" / "proxy-a" / "live" / "cert.pem").read_bytes()
        finally:
            world1.shutdown()

        # Simulate "rebuild container, keep the named volume": a brand-new
        # DrillWorld against the same data directory.
        world2 = DrillWorld(self.tmp)
        try:
            self.assertEqual(world2.pki.old_ca.info()["fingerprint_sha256"], old_fp)
            # A new round begins from the old-root baseline A.
            self.assertEqual(world2.state_tuple(), (0, 0, 0, 0))
            self.assertEqual(
                world2.pki.leaf_inventory["proxy-a"]["old"]["fingerprint_sha256"],
                old_leaf_fp,
            )
            self.assertEqual(world2.pki.leaf_inventory["proxy-a"]["new"]["status"], "reused")
            self.assertEqual(world2.pki.leaf("proxy-a", "new")[0], new_live_cert)
            probes = world2.probe_all(DEFAULT_SELECTED_KEYS)
            self.assertEqual(len(probes), 4)
            for p in probes:
                self.assertTrue(p.ok, p.error)
                self.assertEqual(p.server_issuer, "DRILL-OLD-CA")
                self.assertEqual(p.client_issuer, "DRILL-OLD-CA")
        finally:
            world2.shutdown()

    def test_04_legacy_volume_without_leaf_store_adopts_round_end_new_live(self):
        world1 = DrillWorld(self.tmp)
        try:
            ca_fp = {g: world1.pki._ca(g).info()["fingerprint_sha256"]
                     for g in ("old", "new")}
            # Single-edge plan still moves all four isolated-ish nodes to D.
            self._run_full_plan_to_completion(world1, ["proxy-a->gw-x"], cap=2)
            self.assertEqual(world1.state_tuple(), (3, 3, 3, 3))
        finally:
            world1.shutdown()

        # Build an "old-version volume": same CA files + runtime live bundles,
        # but no pki/leaves store (the old app only kept live/ material).
        legacy = Path(tempfile.mkdtemp(prefix="drill-legacy-"))
        self.addCleanup(shutil.rmtree, legacy, ignore_errors=True)
        shutil.copytree(self.tmp, legacy, dirs_exist_ok=True)
        shutil.rmtree(legacy / "pki" / "leaves")

        pki = Pki(legacy / "pki")
        self.assertEqual(pki.volume_mode, "existing")
        for gen in ("old", "new"):
            self.assertEqual(pki._ca(gen).info()["fingerprint_sha256"], ca_fp[gen])
            self.assertEqual(pki._ca(gen).source, "volume")
        for nid in NODE_ORDER:
            new_entry = pki.leaf_inventory[nid]["new"]
            self.assertEqual(new_entry["status"], "adopted", nid)
            live_cert = (legacy / "runtime" / nid / "live" / "cert.pem").read_bytes()
            self.assertEqual(pki.leaf(nid, "new")[0], live_cert)
            # The OLD generation has no surviving per-gen material in the old
            # layout and live/ currently carries NEW -> it is signed afresh.
            self.assertEqual(pki.leaf_inventory[nid]["old"]["status"], "reissued", nid)

        # The migrated legacy volume boots a real world and the new baseline
        # (A, OLD-only) mTLS links all verify under the preserved OLD CA.
        world = DrillWorld(legacy)
        try:
            self.assertEqual(world.state_tuple(), (0, 0, 0, 0))
            probes = world.probe_all(DEFAULT_SELECTED_KEYS)
            self.assertTrue(all(p.ok for p in probes),
                            [(p.key, p.error) for p in probes if not p.ok])
            self.assertTrue(all(p.server_issuer == "DRILL-OLD-CA" for p in probes))
        finally:
            world.shutdown()

    def test_05_ca_corrupt_cert_stops_names_generation_and_preserves_files(self):
        pki_dir = self.tmp / "pki"
        Pki(pki_dir)
        target = pki_dir / "new" / "ca.cert.pem"
        target.write_bytes(b"this is not a pem certificate\n")
        manifest = self._manifest(pki_dir)
        with self.assertRaises(VolumeMaterialError) as ctx:
            Pki(pki_dir)
        err = ctx.exception
        self.assertEqual(err.generation, "new")
        self.assertIn("NEW CA", str(err))
        self.assertIn("损坏", str(err))
        # Failed validation path must not rewrite anything.
        self.assertEqual(self._manifest(pki_dir), manifest)

    def test_06_ca_missing_old_key_names_generation(self):
        pki_dir = self.tmp / "pki"
        Pki(pki_dir)
        (pki_dir / "old" / "ca.key.pem").unlink()
        with self.assertRaises(VolumeMaterialError) as ctx:
            Pki(pki_dir)
        err = ctx.exception
        self.assertEqual(err.generation, "old")
        self.assertIn("OLD CA", str(err))
        self.assertIn("ca.key.pem", err.reason)
        self.assertTrue((pki_dir / "old" / "ca.cert.pem").is_file())

    def test_07_ca_cert_key_mismatch_names_generation(self):
        pki_dir = self.tmp / "pki"
        Pki(pki_dir)
        # Install the OLD private key next to the NEW certificate.
        shutil.copyfile(pki_dir / "old" / "ca.key.pem",
                        pki_dir / "new" / "ca.key.pem")
        with self.assertRaises(VolumeMaterialError) as ctx:
            Pki(pki_dir)
        err = ctx.exception
        self.assertEqual(err.generation, "new")
        self.assertIn("不配对", err.reason)

    def test_08_drill_world_construction_also_refuses_bad_ca(self):
        Pki(self.tmp / "pki")
        (self.tmp / "pki" / "old" / "ca.cert.pem").write_bytes(b"broken")
        with self.assertRaises(VolumeMaterialError):
            DrillWorld(self.tmp)

    def test_09_corrupt_leaf_only_that_slot_is_reissued_and_still_serves_mtls(self):
        pki_dir = self.tmp / "pki"
        Pki(pki_dir)
        slot_rel = Path("leaves/proxy-a/old")
        target = pki_dir / slot_rel / "cert.pem"
        excluded = {str(slot_rel / "cert.pem"), str(slot_rel / "key.pem")}
        others_before = {
            k: v for k, v in self._manifest(pki_dir).items() if k not in excluded
        }
        target.write_bytes(b"garbage leaf certificate")

        pki = Pki(pki_dir)
        entry = pki.leaf_inventory["proxy-a"]["old"]
        self.assertEqual(entry["status"], "reissued")
        self.assertIn("损坏", entry["defect"])
        cert_pem, key_pem = pki.leaf("proxy-a", "old")
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        issuer_cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        self.assertEqual(cn, "proxy-a")
        self.assertEqual(issuer_cn, "DRILL-OLD-CA")
        self.assertEqual(
            cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
            key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
        others_after = {
            k: v for k, v in self._manifest(pki_dir).items() if k not in excluded
        }
        self.assertEqual(others_before, others_after)

        # The repaired leaf is staged before any node uses it and the live
        # baseline links really complete mTLS with the repaired identity.
        world = DrillWorld(self.tmp)
        try:
            probes = world.probe_all(DEFAULT_SELECTED_KEYS)
            self.assertTrue(all(p.ok for p in probes),
                            [(p.key, p.error) for p in probes if not p.ok])
            self.assertTrue(all(p.server_issuer == "DRILL-OLD-CA" for p in probes))
        finally:
            world.shutdown()

    def test_10_leaf_wrong_issuer_and_key_mismatch_are_repaired(self):
        pki_dir = self.tmp / "pki"
        Pki(pki_dir)

        # (a) OLD slot receives a complete NEW-generation leaf pair for the
        #     same node: key matches the planted cert, so the issuer/root
        #     check is the one that rejects it -> the slot is re-signed.
        new_slot = pki_dir / "leaves/proxy-a/new"
        old_slot = pki_dir / "leaves/proxy-a/old"
        shutil.copyfile(new_slot / "cert.pem", old_slot / "cert.pem")
        shutil.copyfile(new_slot / "key.pem", old_slot / "key.pem")
        pki = Pki(pki_dir)
        entry = pki.leaf_inventory["proxy-a"]["old"]
        self.assertEqual(entry["status"], "reissued")
        self.assertIn("签发根", entry["defect"])

        # (b) Valid OLD certificate but a foreign private key -> mismatch.
        foreign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        (pki_dir / "leaves/proxy-b/old/key.pem").write_bytes(
            foreign_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        pki2 = Pki(pki_dir)
        entry2 = pki2.leaf_inventory["proxy-b"]["old"]
        self.assertEqual(entry2["status"], "reissued")
        self.assertIn("不配对", entry2["defect"])

    def test_11_leaf_repair_events_are_reported_to_status_dict(self):
        pki_dir = self.tmp / "pki"
        Pki(pki_dir)
        (pki_dir / "leaves/gw-x/new/key.pem").unlink()
        pki = Pki(pki_dir)
        self.assertEqual(pki.leaf_inventory["gw-x"]["new"]["status"], "reissued")
        actions = {(r["node_id"], r["generation"], r["action"]) for r in pki.repairs}
        self.assertIn(("gw-x", "new", "reissued"), actions)
        status = pki.status_dict()
        self.assertEqual(status["counts"]["reissued"], 1)
        self.assertEqual(status["counts"]["reused"], 7)

    def test_12_legacy_volume_at_baseline_adopts_old_live_leaves(self):
        # A previous run that only ever sat at baseline A leaves OLD bundles
        # in runtime/<node>/live (the other likely old-version volume state).
        world1 = DrillWorld(self.tmp)
        try:
            ca_fp = {g: world1.pki._ca(g).info()["fingerprint_sha256"]
                     for g in ("old", "new")}
            old_live_cert = {
                nid: (self.tmp / "runtime" / nid / "live" / "cert.pem").read_bytes()
                for nid in NODE_ORDER
            }
        finally:
            world1.shutdown()

        legacy = Path(tempfile.mkdtemp(prefix="drill-legacy-a-"))
        self.addCleanup(shutil.rmtree, legacy, ignore_errors=True)
        shutil.copytree(self.tmp, legacy, dirs_exist_ok=True)
        shutil.rmtree(legacy / "pki" / "leaves")

        pki = Pki(legacy / "pki")
        for gen in ("old", "new"):
            self.assertEqual(pki._ca(gen).info()["fingerprint_sha256"], ca_fp[gen])
        for nid in NODE_ORDER:
            old_entry = pki.leaf_inventory[nid]["old"]
            self.assertEqual(old_entry["status"], "adopted", nid)
            self.assertEqual(pki.leaf(nid, "old")[0], old_live_cert[nid])
            # live carries OLD only -> the NEW slot has no matching survivor
            # and is re-signed under the preserved NEW CA.
            self.assertEqual(pki.leaf_inventory[nid]["new"]["status"], "reissued", nid)

        world = DrillWorld(legacy)
        try:
            self.assertEqual(world.state_tuple(), (0, 0, 0, 0))
            probes = world.probe_all(DEFAULT_SELECTED_KEYS)
            self.assertTrue(all(p.ok for p in probes),
                            [(p.key, p.error) for p in probes if not p.ok])
            self.assertTrue(all(p.server_issuer == "DRILL-OLD-CA" for p in probes))
        finally:
            world.shutdown()


class FlaskApiTests(unittest.TestCase):
    app = None
    client = None
    data_dir: Path | None = None

    @classmethod
    def setUpClass(cls):
        from drill.web import create_app
        cls.data_dir = Path(tempfile.mkdtemp(prefix="drill-api-"))
        cls.app = create_app(cls.data_dir)
        cls.app.testing = True
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.app.extensions["drill_world"].shutdown()
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def test_01_page_and_assets(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("双向 TLS 换根演练台".encode(), r.data)
        r2 = self.client.get("/static/app.js")
        self.assertEqual(r2.status_code, 200)
        self.assertIn(b"generatePlan", r2.data)
        r3 = self.client.get("/static/styles.css")
        self.assertEqual(r3.status_code, 200)
        self.assertIn(b"state-badge", r3.data)

    def test_02_health_and_topology(self):
        r = self.client.get("/api/healthz")
        self.assertEqual(r.status_code, 200)
        health = r.get_json()
        self.assertTrue(health["ok"])
        self.assertEqual(set(health["ca_fingerprints"]), {"old", "new"})
        t = self.client.get("/api/topology").get_json()
        self.assertEqual(len(t["nodes"]), 4)
        self.assertEqual(len(t["candidate_links"]), 12)
        p = self.client.get("/api/pki")
        self.assertEqual(p.status_code, 200)
        pj = p.get_json()
        self.assertTrue(pj["ok"])
        self.assertEqual(pj["volume_mode"], "empty")
        self.assertEqual(set(pj["ca"]), {"old", "new"})
        for gen in ("old", "new"):
            self.assertRegex(pj["ca"][gen]["fingerprint_sha256"], VolumePersistenceTests.FP_RE)
        self.assertEqual(len(pj["leaves"]), 4)
        self.assertEqual(pj["counts"]["issued"], 8)
        # The server-rendered page already carries the fingerprints/ledger.
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("CA 指纹核对与证书复用台账", page)
        self.assertIn(pj["ca"]["old"]["fingerprint_sha256"], page)
        self.assertIn(pj["ca"]["new"]["fingerprint_sha256"], page)

    def test_03_plan_then_failure_retry_and_complete(self):
        r = self.client.post("/api/plan", json={"links": DEFAULT_SELECTED_KEYS, "cap": 4})
        self.assertEqual(r.status_code, 200, r.data)
        body = r.get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["session"]["plan"]["reload_count"], 8)

        r = self.client.post("/api/step", json={"inject_failure": True})
        s = r.get_json()["session"]
        self.assertEqual(s["status"], "failed")
        self.assertEqual(s["index"], 0)
        self.assertIn("模拟重载失败", s["last_error"])

        r = self.client.post("/api/step", json={"inject_failure": False})
        s = r.get_json()["session"]
        self.assertEqual(s["status"], "ready")
        self.assertEqual(s["index"], 1)

        while s["status"] != "completed":
            r = self.client.post("/api/step", json={})
            self.assertEqual(r.status_code, 200)
            s = r.get_json()["session"]
        self.assertEqual(s["status"], "completed")
        self.assertEqual(s["index"], 8)
        failed_events = [e for e in s["events"] if not e["ok"]]
        self.assertEqual(len(failed_events), 1)
        self.assertTrue(failed_events[0]["inject_failure"])
        # Every successful step has all four probes ok.
        for e in s["events"]:
            if e["ok"]:
                self.assertTrue(all(p["ok"] for p in e["probes"]))

        state = self.client.get("/api/state").get_json()
        self.assertEqual(state["live_states"], {n: 3 for n in NODE_ORDER})

    def test_04_unsolvable_plan_api_reports_reason(self):
        r = self.client.post("/api/plan", json={"links": DEFAULT_SELECTED_KEYS, "cap": 1})
        self.assertEqual(r.status_code, 200)
        plan = r.get_json()["session"]["plan"]
        self.assertFalse(plan["feasible"])
        self.assertEqual(plan["required_cap"], 4)
        self.assertTrue(plan["reason"])
        # Executing an infeasible plan is rejected.
        r = self.client.post("/api/step", json={})
        self.assertEqual(r.status_code, 409)

    def test_05_validation_errors(self):
        self.assertEqual(self.client.post("/api/plan", json={"links": DEFAULT_SELECTED_KEYS, "cap": 9}).status_code, 400)
        self.assertEqual(self.client.post("/api/plan", json={"links": [], "cap": 4}).status_code, 400)
        self.assertEqual(self.client.post("/api/plan", json={"links": ["nope->x"], "cap": 4}).status_code, 400)
        self.assertEqual(self.client.post("/api/plan", json={"links": DEFAULT_SELECTED_KEYS, "cap": "x"}).status_code, 400)

    def test_06_probe_and_reset(self):
        self.client.post("/api/plan", json={"links": ["proxy-a->gw-x"], "cap": 2})
        r = self.client.post("/api/probe", json={})
        self.assertEqual(r.status_code, 200)
        probes = r.get_json()["probes"]
        self.assertEqual(len(probes), 1)
        self.assertTrue(probes[0]["ok"])
        r = self.client.post("/api/reset")
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(r.get_json()["session"])
        self.assertEqual(r.get_json()["live_states"], {n: 0 for n in NODE_ORDER})
        # Manual probe with explicit links works without a session.
        r = self.client.post("/api/probe", json={"links": DEFAULT_SELECTED_KEYS})
        self.assertTrue(all(p["ok"] for p in r.get_json()["probes"]))


class FrontendSyntaxTests(unittest.TestCase):
    def test_app_js_passes_node_syntax_check(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available; skipping JS syntax check")
        result = subprocess.run(
            [node, "--check", str(ROOT / "drill" / "static" / "app.js")],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class ComposeFileTests(unittest.TestCase):
    def test_compose_and_dockerfile_present_and_coherent(self):
        import yaml
        compose_path = ROOT / "docker-compose.yml"
        self.assertTrue(compose_path.exists())
        doc = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        svc = doc["services"]["mtls-drill"]
        self.assertIn("build", svc)
        self.assertEqual(svc["ports"], ["8000:8000"])
        self.assertTrue((ROOT / "Dockerfile").exists())
        reqs = (ROOT / "requirements.txt").read_text()
        self.assertIn("Flask", reqs)
        self.assertIn("cryptography", reqs)
        # Compose references the package entrypoint used by the Dockerfile CMD.
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("drill.web", dockerfile)
        self.assertIn("/api/healthz", dockerfile)


if __name__ == "__main__":
    unittest.main(verbosity=2)
