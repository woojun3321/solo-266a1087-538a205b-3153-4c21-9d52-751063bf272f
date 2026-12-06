/* jsdom walkthrough for the PKI ledger + drill console UI.
 * Usage: node scripts/dom_walk.js http://127.0.0.1:8000
 *
 * Requires jsdom (not a runtime dependency of the app):
 *   mkdir -p /tmp/jsdom-env && cd /tmp/jsdom-env && npm install jsdom@26
 * then run with NODE_PATH=/tmp/jsdom-env/node_modules, or rely on the
 * sandbox bootstrap path baked into the fallback require below.
 */
"use strict";
let JSDOM, VirtualConsole;
try {
  ({ JSDOM, VirtualConsole } = require("jsdom"));
} catch (_) {
  ({ JSDOM, VirtualConsole } = require("/tmp/jsdom-env/node_modules/jsdom"));
}

const BASE = process.argv[2] || "http://127.0.0.1:18088";
const failures = [];
const pageErrors = [];

function check(name, cond, detail) {
  console.log(`[${cond ? "PASS" : "FAIL"}] ${name}${detail ? " — " + detail : ""}`);
  if (!cond) failures.push(name + (detail ? " (" + detail + ")" : ""));
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitFor(win, predicate, timeout = 20000, label = "condition") {
  const deadline = Date.now() + timeout;
  let last = "";
  while (Date.now() < deadline) {
    try {
      const r = predicate(win.document);
      if (r) return r;
      last = String(r);
    } catch (e) { last = e.message; }
    await sleep(150);
  }
  throw new Error(`timed out waiting for ${label}; last=${last}`);
}

async function main() {
  const vc = new VirtualConsole();
  vc.on("jsdomError", (e) => pageErrors.push("jsdomError: " + (e.message || e)));
  vc.on("error", (...a) => pageErrors.push("console.error: " + a.map(String).join(" ")));

  const dom = await JSDOM.fromURL(BASE + "/", {
    runScripts: "dangerously",
    resources: "usable",
    pretendToBeVisual: true,
    virtualConsole: vc,
    beforeParse(window) {
      // Bridge fetch to Node's global fetch, resolving relative API paths.
      window.fetch = (input, init) => {
        const url = typeof input === "string" && input.startsWith("/") ? BASE + input : input;
        return globalThis.fetch(url, init);
      };
      window.confirm = () => true;
      window.scrollTo = () => {};
      try {
        Object.defineProperty(window.navigator, "clipboard", {
          value: { writeText: async () => {} }, configurable: true,
        });
      } catch (_) { /* jsdom may already define it */ }
      window.addEventListener("error", (e) => pageErrors.push("window.error: " + e.message));
    },
  });
  const { window } = dom;
  const doc = window.document;

  // ---- initial PKI rendering ------------------------------------------------
  await waitFor(window, (d) => d.querySelectorAll("#pkiLedgerBody tr").length === 4,
                20000, "ledger rows");
  await waitFor(window, (d) => d.querySelectorAll("#caFpGrid .ca-fp-panel").length === 2,
                5000, "ca panels");
  await sleep(500); // let node cards / header badges settle

  const banner = doc.querySelector("#pkiStartupBanner .pki-banner");
  check("initial banner is empty-volume info", !!banner && banner.textContent.includes("空数据卷"),
        banner ? banner.textContent.slice(0, 60) : "no banner");

  const fpOld = doc.querySelector("#caFpGrid .ca-fp-old .cfp-fp").textContent;
  const fpNew = doc.querySelector("#caFpGrid .ca-fp-new .cfp-fp").textContent;
  check("OLD/NEW full fingerprints rendered",
        /SHA256\s*([0-9A-F]{2}:){31}[0-9A-F]{2}/.test(fpOld) &&
        /SHA256\s*([0-9A-F]{2}:){31}[0-9A-F]{2}/.test(fpNew));

  const ledgerChips = [...doc.querySelectorAll("#pkiLedgerBody .leaf-chip")];
  check("ledger has 8 leaf chips all '空卷首次签发'",
        ledgerChips.length === 8 &&
        ledgerChips.every((c) => c.textContent.includes("空卷首次签发")),
        `chips=${ledgerChips.map((c) => c.textContent.trim()).join("|")}`);

  const headerOld = doc.getElementById("caBadgeOld").textContent;
  const headerNew = doc.getElementById("caBadgeNew").textContent;
  check("header badges show short fingerprints",
        headerOld.includes("OLD CA") && headerOld.includes("…") &&
        headerNew.includes("NEW CA") && headerNew.includes("…"),
        `${headerOld} || ${headerNew}`);

  const nodeLeaves = doc.querySelectorAll(".node-card .nc-leaf");
  check("4 node cards show current leaf provenance", nodeLeaves.length === 4,
        `count=${nodeLeaves.length}`);
  check("node cards show state A badges",
        [...doc.querySelectorAll(".node-card .state-badge")].every((b) => b.textContent.includes("A ·")));

  // Copy button delegation works without page errors.
  const copyBtn = doc.querySelector("#caFpGrid [data-copy]");
  copyBtn.click();
  await sleep(200);
  check("fingerprint copy button gives feedback",
        copyBtn.textContent.includes("已复制") || copyBtn.textContent.includes("复制失败"),
        copyBtn.textContent);

  // ---- generate plan + execute one step -------------------------------------
  doc.getElementById("btnPlan").click();
  await waitFor(window, (d) => d.querySelectorAll("#planBody table tbody tr").length === 8,
                20000, "plan rows");
  const planStatus = doc.getElementById("planStatus").textContent;
  check("plan rendered feasible with 8 reloads", planStatus.includes("可行") && planStatus.includes("8"),
        planStatus);

  doc.getElementById("btnStep").click();
  await waitFor(window, (d) => d.querySelectorAll("#eventLog .event.ev-ok").length >= 1,
                30000, "first successful event");
  await sleep(300);
  const firstEventProbes = doc.querySelectorAll("#eventLog .event.ev-ok .probe-row");
  check("first step shows 4 real probe rows", firstEventProbes.length === 4,
        `probes=${firstEventProbes.length}`);
  check("first step probes all green",
        [...firstEventProbes].every((r) => r.classList.contains("pr-ok")));

  // Refresh PKI ledger button works and keeps 4 rows.
  doc.getElementById("btnRefreshPki").click();
  await sleep(1500);
  check("refresh PKI ledger still renders 4 rows",
        doc.querySelectorAll("#pkiLedgerBody tr").length === 4);

  // ---- fault injection path still wired -------------------------------------
  const inject = doc.getElementById("injectFailure");
  inject.checked = true;
  doc.getElementById("btnStep").click();
  await waitFor(window, (d) => d.querySelector("#runAlert.alert-bad") !== null,
                30000, "failure alert");
  await sleep(200);
  check("failure injection shows halt panel",
        doc.getElementById("runAlert").textContent.includes("重载失败") ||
        doc.getElementById("runAlert").textContent.includes("失败"),
        doc.getElementById("runAlert").textContent.slice(0, 80));
  check("retry button visible after failure",
        doc.getElementById("btnRetry").hidden === false);

  await sleep(500);
  dom.window.close();

  if (pageErrors.length) {
    // jsdom sometimes emits unrelated resource noise; only fail on script errors.
    const serious = pageErrors.filter((e) => !/Could not load|ERR_|favicon|Not implemented/i.test(e));
    if (serious.length) {
      failures.push("page errors: " + serious.join(" ;; "));
      console.log("\nPAGE ERRORS:\n" + pageErrors.join("\n"));
    }
  }

  console.log("\n" + (failures.length ? "DOM SMOKE FAILED:\n - " + failures.join("\n - ")
                                      : "DOM SMOKE OK (no page script errors)"));
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error("HARNESS ERROR", e); process.exit(2); });
