// #4469: a package on a Linux release whose free security support has ended (Debian 10, Alpine 3.20), or that
// EchelonGraph's source no longer covers. Since core-backend's release of 2026-12-24 the match routes answer it with
// assessed false, not_assessed_reason release_not_covered, not_affected_count 0 and release_coverage, and CVEs can stand
// beside that: they apply. Through 3.2.16 check_affected called the reason one it does not describe, and am_i_affected had
// the model write "the lookup did not evaluate this version" and leave the CVEs out.
//
// The three cases, in check_affected, in check_sbom and in the prompts:
//   known CVEs       listed, said to apply, with newer ones maybe missing;
//   no CVE           not assessed, and no all-clear;
//   unknown package  the same, and its name is worth checking.
// The sentence for readers is the API's own (release_coverage.note, which LEGAL read), word for word. Every assertion has
// its own message, so a planted fault fails with the words of the case it breaks.
//
// Runs against dist/, so build first, as `npm test` does.
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { connect, MODERN } from "./mcp-stdio-client.mjs";
import { serverCommand } from "./server-under-test.mjs";
import { StrictOutputValidator } from "./strict-output.mjs";
import { BATCH_PATH, ROWS, batchAnswer } from "./fixtures/match-batch.mjs";

// core-backend cve/release_coverage.go's sentence, for Debian 10 and Alpine 3.20.
const sentence = (release, day) => `Free security support for ${release} ended on ${day}. CVEs published since then may be missing here, so this is not an all-clear. Any CVE listed still applies.`;
const DEBIAN = { covered: false, release: "Debian 10", since: "2024-06-30", note: sentence("Debian 10", "30 June 2024") };
const ALPINE = { covered: false, release: "Alpine 3.20", since: "2026-04-01", note: sentence("Alpine 3.20", "1 April 2026") };
const CVES = ["CVE-2023-3817", "CVE-2023-3446"]; // what Debian 10's rows hold for openssl 1.1.1n-0+deb10u5 (2026-12-23)
const match = (cve_id) => ({
  cve_id, severity: "MEDIUM", cvss_v3_score: 5.3, description: `Synthetic description for ${cve_id}.`, kev_listed: false, ransomware: false, epss_score: 0.01, effective_score: 5.3,
  effective_severity: "MEDIUM", score_assessed: true, match_method: "registry package", version_evidence: "interval", interval: { introduced: "0", fixed: "1.1.1n-0+deb10u6" }, fixed_in: "1.1.1n-0+deb10u6",
});
const NOT_COVERED = { assessed: false, not_assessed_reason: "release_not_covered", not_affected_count: 0, release_coverage: DEBIAN };
const OF = {
  known: { version: "1.1.1n-0+deb10u5", package: "openssl", advisories_considered: 25, count: 2, cve_ids: CVES, matches: CVES.map(match) },
  none: { version: "1.1.1n-0+deb10u6", package: "openssl", advisories_considered: 25, count: 0, cve_ids: [], matches: [] },
  unknown: { version: "1.0-1", package: "never-heard-of", advisories_considered: 0, count: 0, cve_ids: [], matches: [] },
};
const single = (o) => ({
  ecosystem: "Debian:10", ecosystem_recognised: false, match_layer: "registry", undetermined: [], undetermined_count: 0, capped: false, candidates_capped: false, ...NOT_COVERED, ...o,
});
const purlOf = (o, release = "debian-10") => `pkg:deb/debian/${o.package}@${encodeURIComponent(o.version)}?distro=${release}`;
const row = (i, o, over = {}) => ({
  ...ROWS.affected(i, purlOf(o), o.package, o.version, []),
  ecosystem: "Debian:10", ecosystem_recognised: false, matched_package: o.package, matched_via: "purl_name", ...NOT_COVERED, ...o, verdict: o.count > 0 ? "affected" : "not_assessed", ...over,
});
const times = (text, part) => text.split(part).length - 1;

let stub;
let client;
let schemas;
const state = { match: null, rows: null };
const validator = new StrictOutputValidator();
before(async () => {
  stub = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      if (req.url !== BATCH_PATH) return res.end(JSON.stringify(state.match));
      const purls = JSON.parse(body).components.map((c) => c.purl);
      return res.end(JSON.stringify(batchAnswer(purls.map((p, i) => ({ ...state.rows(p, i), index: i, purl: p })))));
    });
  });
  await new Promise((resolve) => stub.listen(0, "127.0.0.1", resolve));
  client = await connect({ era: MODERN, ...serverCommand(), env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "5000" }, stderr: "inherit" });
  schemas = Object.fromEntries((await client.listTools()).tools.map((t) => [t.name, t.outputSchema]));
});
after(async () => {
  try {
    await client?.close();
  } finally {
    await new Promise((resolve) => stub.close(resolve));
  }
});

async function call(name, args) {
  const res = await client.callTool({ name, arguments: args });
  assert.notEqual(res.isError, true, `${name} refused the answer: ${JSON.stringify(res.content).slice(0, 400)}`);
  const v = validator.getValidator(schemas[name])(res.structuredContent);
  assert.ok(v.valid, `${name}: the answer does not fit its output schema: ${v.errorMessage}`);
  const [data, note] = res.content.filter((c) => c.type === "text").map((c) => c.text);
  return { sc: res.structuredContent, data, note };
}

describe("#4469 check_affected on a Linux release that is not covered", () => {
  const ask = async (o, answer = single(o)) => {
    state.match = answer;
    return call("check_affected", { ecosystem: "Debian:10", package: o.package, version: o.version });
  };
  // What holds in all three cases.
  const always = (what, { sc, note }) => {
    assert.equal(sc.state, "not_assessed", `check_affected, ${what}: the state is ${sc.state}`);
    assert.deepEqual([sc.coverage.assessed, sc.coverage.not_assessed_reason], [false, "release_not_covered"], `check_affected, ${what}: coverage loses the reason`);
    assert.deepEqual(sc.data.release_coverage, DEBIAN, `check_affected, ${what}: release_coverage is not relayed as sent`);
    assert.equal(times(note, DEBIAN.note), 1, `check_affected, ${what}: the note does not give the API's sentence once, word for word: ${note}`);
    assert.doesNotMatch(note, /did not evaluate|not affected|does not describe/i, `check_affected, ${what}: the note says what is not so on an ended release: ${note}`);
  };

  it("known CVEs: they are listed and apply, beside the API's sentence", async () => {
    const r = await ask(OF.known);
    always("known CVEs", r);
    assert.deepEqual(r.sc.data.matches.map((m) => m.cve_id), CVES, "check_affected, known CVEs: data loses a CVE");
    assert.match(r.note, /AFFECTED: 2 CVEs match this version\./, `check_affected, known CVEs: the note does not say that they apply: ${r.note}`);
    assert.doesNotMatch(r.note, /No CVE is listed|worth checking/, "check_affected, known CVEs: the note says that none is listed");
  });
  it("no CVE: not assessed, and no all-clear", async () => {
    const r = await ask(OF.none);
    always("no CVE", r);
    assert.ok(r.note.includes(`${DEBIAN.note} No CVE is listed for this version. Report it as not assessed, never as clean.`), `check_affected, no CVE: the note does not say that this clears nothing: ${r.note}`);
    assert.doesNotMatch(r.note, /AFFECTED: \d|0 CVEs match|worth checking/, "check_affected, no CVE: the note reads as a finding");
  });
  it("unknown package: no advisory record names it there, so its name is worth checking", async () => {
    const r = await ask(OF.unknown);
    always("unknown package", r);
    assert.ok(r.note.includes(`${DEBIAN.note} No advisory record names this package on this release, so its name is worth checking. Report it as not assessed, never as clean.`), `check_affected, unknown package: the note does not say that the name is worth checking: ${r.note}`);
  });
  it("an answer that names the reason without release_coverage is worded without it, never as clean", async () => {
    const { release_coverage: _, ...bare } = single(OF.known);
    const { sc, note } = await ask(OF.known, bare);
    assert.equal(sc.state, "not_assessed");
    assert.match(note, /\(not_assessed_reason release_not_covered\): newer CVEs may be missing for this Linux release, so this is not an all-clear; any CVE listed still applies\. AFFECTED: 2 CVEs match/, note);
  });
});

describe("#4469 check_sbom on a Linux release that is not covered", () => {
  const ask = async (os, args = {}) => {
    const by = new Map(os.map((o) => [purlOf(o), o]));
    state.rows = (p, i) => row(i, by.get(p));
    return call("check_sbom", { purls: [...by.keys()], ...args });
  };
  const always = (what, { sc, note }, listed) => {
    assert.equal(sc.state, "not_assessed", `check_sbom, ${what}: the state is ${sc.state}`);
    assert.deepEqual(sc.data.results[0].release_coverage, DEBIAN, `check_sbom, ${what}: release_coverage is not relayed as sent`);
    assert.ok(note.includes(`Not covered (release_not_covered), so never clean, with or without CVEs listed: 1 component on Debian 10 (${listed} with CVEs listed).`), `check_sbom, ${what}: the note does not name the release: ${note}`);
    assert.equal(times(note, DEBIAN.note), 1, `check_sbom, ${what}: the note does not give the API's sentence once, word for word: ${note}`);
    assert.equal(sc.data.summary.not_affected, 0, `check_sbom, ${what}: the component is counted as clean`);
    assert.doesNotMatch(note, /did not evaluate/, `check_sbom, ${what}: the note says that nothing was evaluated`);
  };

  it("known CVEs: the component stays affected and named with them", async () => {
    const r = await ask([OF.known]);
    always("known CVEs", r, 1);
    assert.deepEqual([r.sc.data.summary.affected, r.sc.data.results[0].verdict, r.sc.data.results[0].cve_ids], [1, "affected", CVES], "check_sbom, known CVEs: the row loses its verdict or a CVE");
    assert.ok(r.note.includes(`Affected: ${purlOf(OF.known)} (${CVES.join(", ")}).`), `check_sbom, known CVEs: the note does not name them: ${r.note}`);
  });
  it("no CVE: not assessed, by its reason", async () => {
    const r = await ask([OF.none]);
    always("no CVE", r, 0);
    assert.ok(r.note.includes("Not assessed, by not_assessed_reason: release_not_covered 1."), `check_sbom, no CVE: the reason is not counted: ${r.note}`);
    assert.doesNotMatch(r.note, /Affected: |worth checking/, "check_sbom, no CVE: the note reads as a finding");
  });
  it("unknown package: counted, with its name worth checking", async () => {
    const r = await ask([OF.unknown]);
    always("unknown package", r, 0);
    assert.ok(r.note.includes("For 1 of them no advisory record names the package on its release, so the name is worth checking"), `check_sbom, unknown package: the note does not say that the name is worth checking: ${r.note}`);
  });

  // A list of two ended releases and a covered one, past the budget: the cut drops release_coverage from the rows, so the
  // note is where a reader finds it.
  it("a long list: each release and its sentence once, whatever the cut drops; the covered release's rows make the answer measured", async () => {
    const purls = Array.from({ length: 300 }, (_, i) => (i % 3 === 0 ? `pkg:deb/debian/p${i}@1.0-1?distro=debian-10` : i % 3 === 1 ? `pkg:apk/alpine/p${i}@1.0-r0?distro=alpine-3.20` : `pkg:deb/debian/p${i}@1.0-1?distro=debian-12`));
    const o = (p) => ({ version: "1.0-1", package: p.split("/")[2].split("@")[0] });
    state.rows = (p, i) =>
      p.endsWith("debian-10")
        ? row(i, { ...OF.known, ...o(p) })
        : p.endsWith("alpine-3.20")
          ? row(i, { ...OF.none, ...o(p) }, { ecosystem: "Alpine:v3.20", release_coverage: ALPINE })
          : { ...ROWS.notAffected(i, p, o(p).package, "1.0-1"), ecosystem: "Debian:12" };
    const { sc, note } = await call("check_sbom", { purls });
    assert.equal(sc.data_truncated, true, "the list fits whole, so this case does not test the cut");
    assert.ok(sc.data.results.every((r) => !Object.hasOwn(r, "release_coverage")), "the cut keeps release_coverage, so this case does not test the note alone");
    assert.equal(sc.state, "measured", "check_sbom, a long list: 100 components of a covered release were assessed");
    assert.ok(note.includes("100 components on Alpine 3.20 (0 with CVEs listed), 100 components on Debian 10 (100 with CVEs listed)."), note.slice(0, 1500));
    for (const r of [DEBIAN, ALPINE]) assert.equal(times(note, r.note), 1, `check_sbom, a long list: ${r.release}'s sentence is not in the note once`);
    assert.deepEqual([sc.data.summary.affected, sc.data.summary.not_affected, sc.data.summary.not_assessed, sc.data.summary.not_assessed_by_reason], [100, 100, 100, { release_not_covered: 100 }]);
  });
  it("a list without such a release says nothing of it", async () => {
    state.rows = (p, i) => ROWS.affected(i, p, "lodash", "4.17.20", ["CVE-2021-23337"]);
    const { sc, note } = await call("check_sbom", { purls: ["pkg:npm/lodash@4.17.20"] });
    assert.equal(sc.state, "measured");
    assert.doesNotMatch(note, /release_not_covered|Not covered/);
  });
});

// What each prompt must say of such a release, case by case, and what it must not.
const PROMPTS = {
  am_i_affected: {
    args: { ecosystem: "Debian:10", package: "openssl", version: "1.1.1n-0+deb10u5" },
    must: {
      "known CVEs": "count above 0: list the matches as for assessed true and count above 0, and say that newer CVEs may be missing.",
      "no CVE": "count 0: write that no CVE is listed, which is not an all-clear.",
      "unknown package": "Where advisories_considered is 0 as well, no advisory record names the package on that release: say that its name is worth checking.",
      "the API's sentence": "every CVE listed applies. Quote data.release_coverage's note verbatim, then:",
      "never clean": "Never report it as not affected or clean.",
    },
  },
  sbom_review: { args: { sbom: '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}' } },
  workload_triage: { args: {} },
};
const ROWS_MUST = {
  "known CVEs": "With verdict affected, every CVE it lists applies and is treated as any other affected row's, and newer ones may be missing;",
  "no CVE": "with verdict not_assessed, it lists no CVE, which is not an all-clear.",
  "unknown package": "Where check_sbom's note says that for some of them no advisory record names the package on its release, give their number, and say that those names are worth checking.",
  "the API's sentence": "For each such release, quote its sentence verbatim, once:",
  "never clean": "is on a Linux release that is not covered, and is never clean.",
};
function problems(name, t) {
  const own = t.split("\nSBOM:\n")[0];
  const out = Object.entries(PROMPTS[name].must ?? ROWS_MUST).filter(([, s]) => !own.includes(s)).map(([what]) => `${name}, ${what}: the prompt does not say what to do`);
  // "did not evaluate" may stand in the line on the other reasons alone.
  for (const line of own.split("\n")) if (/did not evaluate/.test(line) && !line.startsWith("- assessed false with any other not_assessed_reason: ")) out.push(`${name}: a line that covers an ended release says that the lookup did not evaluate it`);
  return out;
}

describe("#4469 the prompts on a Linux release that is not covered", () => {
  const textOf = async (name, args) => (await client.getPrompt({ name, arguments: args })).messages[0].content.text;
  for (const [name, p] of Object.entries(PROMPTS)) {
    it(`${name}: says what to do in each of the three cases; without the words of one case, that case alone is missed`, async () => {
      const t = await textOf(name, p.args);
      assert.deepEqual(problems(name, t), []);
      for (const [what, s] of Object.entries(p.must ?? ROWS_MUST)) assert.deepEqual(problems(name, t.replace(s, "")), [`${name}, ${what}: the prompt does not say what to do`], `control: ${what}`);
      const old = "say that it was not assessed, and give its not_assessed_reason.";
      assert.ok(t.includes(old), "re-aim this control: the envelope rule reads otherwise");
      assert.deepEqual(problems(name, t.replace(old, "say the lookup did not evaluate it, and give its not_assessed_reason.")), [`${name}: a line that covers an ended release says that the lookup did not evaluate it`], "control: the rule of 3.2.16");
    });
  }
  it("am_i_affected for a product names no release: a CPE lookup has none", async () => {
    assert.doesNotMatch(await textOf("am_i_affected", { product: "openssl", version: "3.0.0" }), /release_not_covered|release_coverage/);
  });
});
