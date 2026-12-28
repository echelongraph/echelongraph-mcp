// #4411: every answer of check_affected's registry path, of check_sbom and of scan_manifest carries the credit of the
// databases its ranges come from, once, with or without a match: LEGAL's two lines of 2026-12-23, word for word, one for
// language packages, one for Alpine and Debian packages, both where a list holds both. check_affected's CPE path carries
// none: it answers from NVD's CPE criteria. The lines are written out here, not imported, so a change of one is a change
// of this file, which LEGAL's words then have to allow.
//
// Runs against dist/, so build first — `npm test` does.
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { connect, MODERN } from "./mcp-stdio-client.mjs";
import { serverCommand } from "./server-under-test.mjs";
import { BATCH_PATH, ROWS, batchAnswer } from "./fixtures/match-batch.mjs";

const LANGUAGE =
  "Advisory data converted by EchelonGraph from OSV.dev (https://osv.dev) and these databases: GitHub Advisory Database (https://github.com/advisories), PyPI Advisory Database (https://github.com/pypa/advisory-database), Go Vulnerability Database (https://pkg.go.dev/vuln/), Erlang Ecosystem Foundation CNA (https://cna.erlef.org), all CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); RustSec Advisory Database (https://rustsec.org), CC0 1.0; Drupal Advisory Database (https://github.com/DrupalSecurityTeam/drupal-advisory-database), MIT; Gradle Advisory Database (https://github.com/gradle/advisory-database), Apache License 2.0.";
const DISTRO =
  "Package data converted by EchelonGraph from OSV.dev, the Alpine Linux security database (https://secdb.alpinelinux.org), CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/), and Debian's security data (https://security-tracker.debian.org).";

const registry = (o) => ({
  advisories_considered: 1, assessed: true, candidates_capped: false, capped: false, count: 0, cve_ids: [], ecosystem: "npm", ecosystem_recognised: true, match_layer: "registry",
  matches: [], not_affected_count: 1, not_assessed_reason: "", package: "p", undetermined: [], undetermined_count: 0, version: "1.0.0", ...o,
});
const hit = { matches: [{ cve_id: "CVE-2099-0001", match_method: "registry package", fixed_in: "2.0.0", kev_listed: false }], count: 1, cve_ids: ["CVE-2099-0001"], not_affected_count: 0 };

let stub;
let client;
const state = { match: null, batch: null };
before(async () => {
  stub = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const send = (o) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(o));
      };
      if (req.url === BATCH_PATH) {
        const purls = JSON.parse(body).components.map((c) => c.purl);
        const answer = batchAnswer(purls.map((p, i) => (p.includes("hit") ? ROWS.affected(i, p, "hit", "1.0.0", ["CVE-2099-0001"]) : ROWS.notAffected(i, p, "p", "1.0.0"))));
        return send(state.batch ? { ...answer, ...state.batch(purls) } : answer);
      }
      return send(state.match);
    });
  });
  await new Promise((resolve) => stub.listen(0, "127.0.0.1", resolve));
  client = await connect({ era: MODERN, ...serverCommand(), env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "5000" }, stderr: "inherit" });
});
after(async () => {
  try {
    await client?.close();
  } finally {
    await new Promise((resolve) => stub.close(resolve));
  }
});

// Which of the two lines an answer carries, in its structured notes and in its text, each once.
async function credits(name, args) {
  const res = await client.callTool({ name, arguments: args });
  assert.notEqual(res.isError, true, JSON.stringify(res.content));
  const text = res.content.filter((c) => c.type === "text").map((c) => c.text).join("\n");
  const out = [];
  for (const [label, line] of [["language", LANGUAGE], ["distro", DISTRO]]) {
    const inNotes = res.structuredContent.notes.filter((n) => n === line).length;
    const inText = text.split(JSON.stringify(line).slice(1, -1)).length - 1;
    assert.equal(inText, inNotes, `${name} ${JSON.stringify(args)}: the ${label} line is ${inNotes} times in notes and ${inText} times in the text`);
    assert.ok(inNotes <= 1, `${name}: the ${label} line ${inNotes} times`);
    if (inNotes) out.push(label);
  }
  // No half line, and no other wording of one.
  const said = res.structuredContent.notes.join(" ").split("converted by EchelonGraph").length - 1;
  assert.equal(said, out.length, `${name}: ${said} credits, ${out.length} of them LEGAL's lines`);
  return out;
}

describe("#4411: the credit in every answer", () => {
  it("check_affected, registry path: the line of the package's ecosystem, matched, not matched or not assessed", async () => {
    for (const [ecosystem, want] of [["npm", "language"], ["PyPI", "language"], ["Packagist:https://packages.drupal.org/8", "language"], ["Debian:12", "distro"], ["debian:12", "distro"], ["Alpine:v3.20", "distro"], ["Alpine", "distro"], ["Debianish", "language"]]) {
      for (const [what, o] of [["a match", hit], ["no match", {}], ["not assessed", { assessed: false, not_assessed_reason: "package_not_in_advisory_corpus", not_affected_count: 0, advisories_considered: 0 }]]) {
        state.match = registry({ ecosystem, ...o });
        assert.deepEqual(await credits("check_affected", { ecosystem, package: "p", version: "1.0.0" }), [want], `${ecosystem}, ${what}`);
      }
    }
  });
  it("check_affected goes by the ecosystem the API answered for, and by the one asked for where it names none", async () => {
    state.match = registry({ ecosystem: "Debian:12" });
    assert.deepEqual(await credits("check_affected", { ecosystem: " DEBIAN:12 ", package: "p", version: "1" }), ["distro"]);
    state.match = registry({ ecosystem: "" });
    assert.deepEqual(await credits("check_affected", { ecosystem: "Alpine:v3.20", package: "p", version: "1" }), ["distro"]);
  });
  it("check_affected, CPE path: none, as nothing of OSV.dev's is in it", async () => {
    state.match = { ...registry({}), match_layer: "cpe", product: "openssl" };
    delete state.match.ecosystem;
    assert.deepEqual(await credits("check_affected", { product: "openssl", version: "3.0.0" }), []);
  });
  it("check_sbom: the line of every kind of package in the list, matched or not", async () => {
    const npm = "pkg:npm/p@1.0.0", deb = "pkg:deb/debian/curl@7.88.1-10?distro=debian-12", apk = "pkg:apk/alpine/curl@8.5.0-r0?distro=alpine-3.20";
    for (const [purls, want] of [
      [[npm], ["language"]], [["pkg:npm/hit@1.0.0"], ["language"]], [[deb], ["distro"]], [[apk], ["distro"]], [["pkg:alpine/curl@8.5.0-r0?distro=alpine-3.20"], ["distro"]],
      [[deb, apk], ["distro"]], [[npm, deb], ["language", "distro"]], [["pkg:deb/ubuntu/curl@1?distro=ubuntu-22.04"], ["language"]],
    ]) {
      assert.deepEqual(await credits("check_sbom", { purls }), want, purls.join(" "));
    }
    const sbom = JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ type: "library", name: "p", purl: npm }, { type: "library", name: "curl", purl: deb }] });
    assert.deepEqual(await credits("check_sbom", { sbom }), ["language", "distro"]);
  });
  it("check_sbom: an answer cut to fit keeps both lines whole", async () => {
    const purls = Array.from({ length: 900 }, (_, i) => (i % 2 ? `pkg:npm/hit-${i}@1.0.0` : `pkg:deb/debian/hit-${i}@1.0-1?distro=debian-12`));
    const res = await client.callTool({ name: "check_sbom", arguments: { purls } });
    assert.equal(res.structuredContent.data_truncated, true, "CONTROL: this list is not cut");
    assert.deepEqual(await credits("check_sbom", { purls }), ["language", "distro"]);
  });
  it("scan_manifest: the languages' line, also where no entry could be sent", async () => {
    assert.deepEqual(await credits("scan_manifest", { files: [{ filename: "requirements.txt", content: "hit==1.0.0\n" }] }), ["language"]);
    assert.deepEqual(await credits("scan_manifest", { files: [{ filename: "requirements.txt", content: "p==1.0.0\n" }] }), ["language"]);
    assert.deepEqual(await credits("scan_manifest", { files: [{ filename: "requirements.txt", content: "p>=1.0.0\n" }] }), ["language"]);
  });

  // The API's own field (its release of 2026-12-30, behind a switch): its lines stand in notes in place of ours, and not
  // in data as well. Told apart by a mark the stub adds; counted over the whole answer, structured and text.
  const API = " (as the API words it)";
  const both = (purls) => ({ advisory_credits: [...(purls.some((p) => !p.includes("pkg:deb/debian")) ? [LANGUAGE + API] : []), ...(purls.some((p) => p.includes("pkg:deb/debian")) ? [DISTRO + API] : [])] });
  async function once(name, args, want) {
    const res = await client.callTool({ name, arguments: args });
    assert.notEqual(res.isError, true, JSON.stringify(res.content));
    const { notes, data } = res.structuredContent;
    const text = res.content.filter((c) => c.type === "text").map((c) => c.text).join("\n");
    assert.ok(!("advisory_credits" in data), `${name}: the credit stands in data as well`);
    for (const [label, line] of [["language", LANGUAGE], ["distro", DISTRO]]) {
      const said = notes.filter((n) => n.startsWith(line));
      assert.deepEqual(said, want[label] === "api" ? [line + API] : want[label] === "ours" ? [line] : [], `${name}: the ${label} line`);
      assert.equal(text.split(JSON.stringify(line).slice(1, -1)).length - 1, said.length, `${name}: the ${label} line in the text`);
    }
    return res.structuredContent;
  }
  it("where the API names the credit itself, its line stands in notes once, in place of ours", async () => {
    for (const [ecosystem, line, label] of [["npm", LANGUAGE, "language"], ["Debian:12", DISTRO, "distro"]]) {
      state.match = registry({ ecosystem, advisory_credits: [line + API] });
      await once("check_affected", { ecosystem, package: "p", version: "1.0.0" }, { [label]: "api" });
    }
    // Empty or null is no credit: ours stays.
    for (const none of [[], null, [" "]]) {
      state.match = registry({ advisory_credits: none });
      const res = await client.callTool({ name: "check_affected", arguments: { ecosystem: "npm", package: "p", version: "1.0.0" } });
      assert.equal(res.structuredContent.notes.filter((n) => n === LANGUAGE).length, 1, JSON.stringify(none));
    }
    const npm = "pkg:npm/p@1.0.0", deb = "pkg:deb/debian/curl@7.88.1-10?distro=debian-12";
    state.batch = both;
    try {
      await once("check_sbom", { purls: [npm] }, { language: "api" });
      await once("check_sbom", { purls: [npm, deb] }, { language: "api", distro: "api" });
      await once("scan_manifest", { files: [{ filename: "requirements.txt", content: "django==1.11.0\n" }] }, { language: "api" });
      await once("scan_manifest", { files: [{ filename: "requirements.txt", content: "django>=1.11.0\n" }] }, { language: "ours" }); // nothing sent, so nothing answered
      // Several batches: npm only in the first, Debian only in the last, and the answer cut to fit.
      const long = [...Array.from({ length: 450 }, (_, i) => `pkg:npm/hit-${i}@1.0.0`), ...Array.from({ length: 450 }, (_, i) => `pkg:deb/debian/hit-${i}@1.0-1?distro=debian-12`)];
      const cut = await once("check_sbom", { purls: long }, { language: "api", distro: "api" });
      assert.equal(cut.data_truncated, true, "CONTROL: this list is not cut");
      // The switch turned between two batches: the field goes, and ours covers the whole list.
      let n = 0;
      state.batch = (purls) => (n++ === 0 ? both(purls) : {});
      await once("check_sbom", { purls: long }, { language: "ours", distro: "ours" });
      assert.ok(n > 1, "CONTROL: one batch only");
    } finally {
      state.batch = null;
    }
  });
});
