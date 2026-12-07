/**
 * Org roll-up scale + the member-free summary endpoint.
 *
 * Run with:  npm test        (from server/)
 *
 * Covers two things that were broken:
 *
 * 1. The roll-up only understood Yes/No/Partial/In Progress and treated every
 *    other status as "Not Assessed". A "Fully" answer on any MIL-2/3 practice
 *    (or ASD action) vanished from the Executive Summary, and Partial vs In
 *    Progress had equal rank so the "worst" of two groups was arbitrary.
 *
 * 2. The read-only `dashboard` role got HTTP 403 on everything the Executive
 *    Summary reads. The fix is a purpose-built endpoint that carries NO member
 *    identities, evidence or ungrouped users; the privileged endpoints must
 *    stay closed to that role.
 */
import { spawn } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";

const SERVER_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "aescsf-orgsum-test-"));
const PORT = Number(process.env.TEST_PORT_ORG || 3993);
const BASE = `http://127.0.0.1:${PORT}`;

/* Real practice ids, picked by MIL so each scale is exercised on the kind of
   practice that actually uses it. */
const REPO = path.resolve(SERVER_DIR, "..");
const mainSrc = fs.readFileSync(path.join(REPO, "src/main.js"), "utf8");
const PRACTICES = JSON.parse(/const PRACTICES = (\[.*?\]);\n/s.exec(mainSrc)[1]);
const access = PRACTICES.filter(p => p.domain === "ACCESS");
const isAP = p => /-AP\d/.test(p.practiceId);
const mil1 = access.filter(p => p.mil === "MIL-1" && !isAP(p)).map(p => p.practiceId);
const mil2 = access.filter(p => p.mil === "MIL-2" && !isAP(p)).map(p => p.practiceId);
const aps  = access.filter(isAP).map(p => p.practiceId);
const ASD_A = "ASDE-EIT-CAP-GOV-01-1", ASD_B = "ASDE-EIT-CAP-GOV-04-1", ASD_C = "ASDE-EIT-CAP-GOV-04-2";

const b64 = o => Buffer.from(JSON.stringify(o)).toString("base64url");
const mkU = (n, tid = "tenant-A") => ({ oid: `oid-${n}`, tid, email: `${n}@${tid.toLowerCase()}.example` });
const U = {
  alice: mkU("alice"), bob: mkU("bob"), carol: mkU("carol"), dave: mkU("dave"),
  eve: mkU("eve"), frank: mkU("frank"), gina: mkU("gina"), zed: mkU("zed", "tenant-B"),
};
const hdr = u => ({
  "X-Auth-Request-User": u.email,
  "X-Auth-Request-Access-Token": `x.${b64({ oid: u.oid, tid: u.tid, name: u.email, preferred_username: u.email })}.y`,
  "Content-Type": "application/json",
});
const call = (u, method, url, body) =>
  fetch(`${BASE}${url}`, { method, headers: u ? hdr(u) : {}, body: body ? JSON.stringify(body) : undefined })
    .then(async r => ({ status: r.status, text: await r.text() }))
    .then(r => ({ ...r, json: (() => { try { return JSON.parse(r.text); } catch { return null; } })() }));

const srv = spawn("node", ["server.js"], {
  cwd: SERVER_DIR,
  env: { ...process.env, DATA_DIR, PORT: String(PORT), AESCSF_SSO_ENABLED: "true",
         AESCSF_ADMIN_OIDS: `${U.alice.oid},${U.zed.oid}`, AESCSF_AUTO_SNAPSHOT: "off" },
  stdio: ["ignore", "pipe", "pipe"],
});
let serverLog = ""; srv.stdout.on("data", d => (serverLog += d)); srv.stderr.on("data", d => (serverLog += d));

const results = [];
const check = (name, pass, detail = "") => {
  results.push({ name, pass });
  console.log(`${pass ? "ok  " : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
};
const mk = (status, extra = {}) => ({ status, owner: "", targetDate: "", lastReviewed: "", evidence: "", notes: "", gap: "", attachments: "", ...extra });

try {
  for (let i = 0; i < 40; i++) { try { if ((await fetch(`${BASE}/api/health`)).ok) break; } catch { /* booting */ } await sleep(250); }
  for (const u of Object.values(U)) await call(u, "GET", "/api/me");     // register everyone (alice & zed -> admin)
  await call(U.alice, "PUT", `/api/admin/users/${U.eve.oid}/role`, { role: "dashboard" });
  /* frank is an ASSESSOR in no group: assessors may write anywhere, so he is a
     genuine "ungrouped" source. (A plain user with no assignment cannot write at
     all, which would leave nothing for the summary to leak.) */
  await call(U.alice, "PUT", `/api/admin/users/${U.frank.oid}/role`, { role: "assessor" });

  const g1 = (await call(U.alice, "POST", "/api/groups", { name: "G1" })).json.id;
  const g2 = (await call(U.alice, "POST", "/api/groups", { name: "G2" })).json.id;
  await call(U.alice, "PUT", `/api/groups/${g1}/members`, { members: [U.bob.oid, U.carol.oid] });
  await call(U.alice, "PUT", `/api/groups/${g1}/domains`, { domains: ["ACCESS", "ASDE-EIT"] });
  await call(U.alice, "PUT", `/api/groups/${g2}/members`, { members: [U.dave.oid] });
  await call(U.alice, "PUT", `/api/groups/${g2}/domains`, { domains: ["ACCESS"] });
  /* frank (assessor) is in no group; gina is a plain user with no access */

  /* practice -> what each user answered */
  const P = {
    yes:        mil1[0], no:        mil1[1],
    fully:      mil2[0], largely:   mil2[1], partially: mil2[2], not: mil2[3],
    mixedFP:    mil2[4], mixedLP:   mil2[5], unanswered: mil2[6], na: mil2[7],
    notPresent: aps[0],  present:   aps[1],
    onlyUngrouped: mil1[2],                      // answered ONLY by the ungrouped assessor
  };
  const CANARY = "SECRET-EVIDENCE-CANARY", UNGROUPED = "UNGROUPED-CANARY";
  const bob = {
    [P.yes]: mk("Yes"), [P.no]: mk("No"),
    [P.fully]: mk("Fully", { evidence: CANARY, notes: CANARY, gap: CANARY }),
    [P.largely]: mk("Largely"), [P.partially]: mk("Partially"), [P.not]: mk("Not"),
    [P.mixedFP]: mk("Fully"), [P.mixedLP]: mk("Largely"), [P.unanswered]: mk("Fully"), [P.na]: mk("N/A"),
    [P.notPresent]: mk("Not Present"), [P.present]: mk("Present"),
    [ASD_A]: mk("Fully"), [ASD_B]: mk("Fully"), [ASD_C]: mk("Largely"),
  };
  const carol = {
    [P.mixedFP]: mk("Partially"), [P.mixedLP]: mk("Partially"), [P.unanswered]: mk("Not Assessed"),
    [ASD_B]: mk("Not"), [ASD_C]: mk("Partially"),
  };
  const dave = { [P.fully]: mk("Partially") };                 // a second group disagrees on the same practice
  const frank = {
    [P.yes]: mk("Fully", { evidence: UNGROUPED, notes: UNGROUPED }),
    [P.onlyUngrouped]: mk("Fully", { evidence: UNGROUPED, notes: UNGROUPED }),
  };
  for (const [n, a] of Object.entries({ bob, carol, dave, frank })) await call(U[n], "PUT", "/api/assessment", { assessments: a });
  await call(U.alice, "PUT", "/api/admin/org-goals", [{ goalName: "Reach SP-2 by 2029", targetSp: "SP-2", targetDate: "2029-06-30" }]);

  const grp = (data, id, gid) => data[id]?.groups?.find(g => g.group_id === gid);
  const want = (id, label, level, gid = g1) => ({ id, label, level, gid });
  const expected = [
    want(P.yes, "Yes", "Fully"),            want(P.no, "No", "Not"),
    want(P.fully, "Yes", "Fully"),          want(P.largely, "In Progress", "Largely"),
    want(P.partially, "Partial", "Partially"), want(P.not, "No", "Not"),
    want(P.mixedFP, "Partial", "Partially"),   // Fully + Partially -> worst
    want(P.mixedLP, "Partial", "Partially"),   // Largely + Partially -> Partial (strict order; used to be a tie)
    want(P.unanswered, "Yes", "Fully"),        // an unanswered member must not drag the group down
    want(P.na, "Not Assessed", "N/A"),         // coarse label unchanged so tile arithmetic is unchanged
    want(P.notPresent, "Yes", "Fully"),        // anti-pattern: Not Present is good
    want(P.present, "No", "Not"),              // anti-pattern: Present is bad
    want(ASD_A, "Yes", "Fully"),
    want(ASD_B, "No", "Not"),                  // Fully + Not -> Not
    want(ASD_C, "Partial", "Partially"),       // Largely + Partially -> Partially
    want(P.fully, "Partial", "Partially", g2), // the OTHER group's own, separate status
  ];

  /* ---------- 1. the scale: admin endpoint (also guards backwards compatibility) ---------- */
  const adminData = (await call(U.alice, "GET", "/api/admin/group-responses")).json;
  const bad = expected.filter(e => { const g = grp(adminData, e.id, e.gid); return g?.aggregate_status !== e.label || g?.level !== e.level; });
  check("roll-up: every status in the app's vocabulary maps correctly", bad.length === 0,
    bad.length ? bad.map(e => { const g = grp(adminData, e.id, e.gid); return `${e.id}: got ${g?.aggregate_status}/${g?.level}, want ${e.label}/${e.level}`; }).join(" | ")
               : `${expected.length} cases incl. MIL-2 Fully, Largely, Partially, Not, anti-patterns, N/A, mixed members, ASD`);
  check("regression: a MIL-2 'Fully' is no longer reported as Not Assessed", grp(adminData, P.fully, g1)?.aggregate_status === "Yes");
  check("admin endpoint still returns members and ungrouped users (shape unchanged)",
    Array.isArray(grp(adminData, P.fully, g1)?.members) && grp(adminData, P.fully, g1).members.length === 1 &&
    Array.isArray(adminData[P.yes]?.ungrouped) && adminData[P.yes].ungrouped.length === 1 &&
    adminData[P.onlyUngrouped]?.ungrouped?.[0]?.assessment?.evidence === UNGROUPED,
    "the canaries really are stored and visible to admins");

  /* ---------- 2. the member-free summary ---------- */
  const sumA = await call(U.alice, "GET", "/api/summary/org");
  check("summary: admin gets 200", sumA.status === 200, `HTTP ${sumA.status}`);
  const badSum = expected.filter(e => { const g = grp(sumA.json, e.id, e.gid); return g?.aggregate_status !== e.label || g?.level !== e.level; });
  check("summary carries the same roll-up as the admin endpoint", badSum.length === 0);
  check("group metadata carries the true membership count (G1 has 2 members, G2 has 1)",
    sumA.json._groups_meta?.[g1]?.member_count === 2 && sumA.json._groups_meta?.[g2]?.member_count === 1,
    JSON.stringify(Object.values(sumA.json._groups_meta).map(g => [g.name, g.member_count])));
  check("summary reports member_count without identities", grp(sumA.json, P.mixedFP, g1)?.member_count === 2 && grp(sumA.json, P.fully, g1)?.member_count === 1);
  const noMembersAnywhere = Object.entries(sumA.json).every(([k, v]) => k === "_groups_meta" || (!("members" in (v || {})) && !("ungrouped" in (v || {})) && v.groups.every(g => !("members" in g))));
  check("summary has no 'members' or 'ungrouped' anywhere", noMembersAnywhere);
  const leaked = [U.bob.email, U.carol.email, U.dave.email, U.frank.email, U.bob.oid, CANARY, UNGROUPED, "evidence", "display_name", "username"].filter(t => sumA.text.includes(t));
  check("summary body contains no emails, oids, evidence or notes", leaked.length === 0, leaked.length ? "LEAKED: " + leaked.join(", ") : "scanned the raw response text");
  check("summary omits a practice that only an ungrouped user answered", !(P.onlyUngrouped in sumA.json),
    "present in the admin endpoint (above), absent here");

  /* ---------- 3. who may read what ---------- */
  const sumE = await call(U.eve, "GET", "/api/summary/org");
  check("dashboard role: summary 200 with the same data as the admin", sumE.status === 200 && grp(sumE.json, P.fully, g1)?.aggregate_status === "Yes", `HTTP ${sumE.status}`);
  const goalsE = await call(U.eve, "GET", "/api/org-goals");
  check("dashboard role can read the org goals", goalsE.status === 200 && goalsE.json?.[0]?.goalName === "Reach SP-2 by 2029", `HTTP ${goalsE.status}`);
  check("dashboard role is STILL denied the member-level endpoint",
    (await call(U.eve, "GET", "/api/admin/group-responses")).status === 403);
  check("dashboard role is STILL denied the admin goals endpoint and cannot edit goals",
    (await call(U.eve, "GET", "/api/admin/org-goals")).status === 403 &&
    (await call(U.eve, "PUT", "/api/admin/org-goals", [{ goalName: "pwned" }])).status === 403);
  check("plain user is denied the summary and goals",
    (await call(U.gina, "GET", "/api/summary/org")).status === 403 && (await call(U.gina, "GET", "/api/org-goals")).status === 403);
  check("unauthenticated requests are rejected",
    (await call(null, "GET", "/api/summary/org")).status === 401 && (await call(null, "GET", "/api/org-goals")).status === 401);
  const goalsAfter = (await call(U.alice, "GET", "/api/admin/org-goals")).json;
  check("goal was not altered by the denied edit", goalsAfter?.length === 1 && goalsAfter[0].goalName === "Reach SP-2 by 2029");

  /* ---------- 4. completion: one definition, including anti-patterns ---------- */
  const snap = await call(U.alice, "POST", "/api/snapshots/golden", { label: "completion-def", data: { assessments: {
    "A-1": mk("Fully"), "A-2": mk("Yes"), "A-3": mk("Not Present"),   // all three are "complete"
    "A-4": mk("Present"),                                              // the bad anti-pattern answer: a gap
    "A-5": mk("Not Assessed"),                                         // in the denominator, not complete, not a gap
  } } });
  const trend = (await call(U.alice, "GET", "/api/snapshots/trend")).json?.at(-1);
  check("trend completion counts Not Present as complete: 3 of 5 = 60% (was 2 of 5 = 40%)",
    snap.status === 201 && trend?.total === 5 && trend?.fully === 3 && trend?.completion === 60, JSON.stringify(trend));
  check("trend counts Present (not Not Present) as the gap", trend?.gaps === 1, `gaps=${trend?.gaps}`);

  /* ---------- 5. tenant isolation ---------- */
  const sumZ = await call(U.zed, "GET", "/api/summary/org");
  check("tenant B admin sees none of tenant A's roll-up",
    sumZ.status === 200 && Object.keys(sumZ.json).filter(k => k !== "_groups_meta").length === 0 && Object.keys(sumZ.json._groups_meta).length === 0,
    `keys: ${Object.keys(sumZ.json).join(",")}`);
  const goalsZ = await call(U.zed, "GET", "/api/org-goals");
  check("tenant B cannot read tenant A's goals", goalsZ.status === 200 && Array.isArray(goalsZ.json) && goalsZ.json.length === 0);
} catch (err) {
  check("test harness", false, err.stack);
} finally {
  srv.kill("SIGTERM");
  await sleep(400);
  fs.rmSync(DATA_DIR, { recursive: true, force: true });
}

const failed = results.filter(r => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
if (failed.length) {
  console.log("\nLast server output:\n" + serverLog.split("\n").slice(-20).join("\n"));
  process.exit(1);
}
