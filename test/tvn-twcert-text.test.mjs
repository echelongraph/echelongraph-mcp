// #3501: get_cve relays TWCERT/CC's Taiwan Vulnerability Notes of a CVE (tvn_records) and a TVN id
// among its aliases, as core-backend serves them while EchelonGraph displays TWCERT/CC's TVN data
// (core-backend internal/cve/apacadv/tvn read.go). TWCERT/CC's consent (2026-11-24) asks that its
// text be shown as published, with reporters' names masked: the outputSchema says each record
// carries "Source: TWCERT/CC TVN", is in the language of the page it was read from, is not
// translated, and states the mask word for word (TVN_MASKING in src/index.ts, which is core-backend
// tvn.MaskStatement). A TVN id resolved through TWCERT/CC's mapping is followed by its credit.
//
// Both polarities: a record carrying the fields relays them whole, the masked Credit included, in
// structuredContent and content[0]; a record from an API older than the field validates without it.
// The #3501 session decisions of 2026-11-29 (round 6): a record carries its identifiers and
// structured values alone (cve_ids, cvss, credit, dates), never TWCERT/CC's title, vendor,
// Affected Products, prose or a link from its page; the outputSchema says so, and names no title,
// vendor, affected_products, withheld, fields or links key.
// CONTROL: a schema whose description lost the mask sentence is caught by the same check.
//
// Runs against dist/index.js, so build first — `npm test` does.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { basename, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { StrictOutputValidator } from "./strict-output.mjs";
import { connect, MODERN } from "./mcp-stdio-client.mjs";
import { serverCommand } from "./server-under-test.mjs";

const MCP_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = join(MCP_ROOT, "..");
const ERAS = [MODERN, "2025-06-18"];
const ATTRIBUTION = "Source: TWCERT/CC TVN";

// core-backend tvn.MaskStatement: the MCP server must say it word for word. The npm tarball (the release's run
// against the packed tarball) and the public repository carry mcp-server alone, so the statement is this package's
// copy, fixtures/tvn-mask-statement.json, and in EchelonGraph's repository the first test holds the copy to
// core-backend's source (vendor-coverage-fields.test.mjs's way).
const CORE = join(REPO_ROOT, "core-backend");
const IN_MONOREPO = basename(MCP_ROOT) === "mcp-server" || existsSync(CORE);
const OUTSIDE = "no core-backend beside this package (the npm tarball or the public repository): the committed copy of tvn.MaskStatement is used";
const MASK = JSON.parse(readFileSync(join(MCP_ROOT, "test", "fixtures", "tvn-mask-statement.json"), "utf8")).MaskStatement;

/** core-backend tvn.MaskStatement, read from its source (in EchelonGraph's repository only). */
function maskStatement() {
  const f = join(CORE, "internal", "cve", "apacadv", "tvn", "licence.go");
  // In the monorepo the file must be there: a move fails here, it is never skipped.
  assert.ok(existsSync(f), `${f} is gone: find where core-backend declares tvn.MaskStatement now and re-aim this test`);
  const m = readFileSync(f, "utf8").match(/const MaskStatement = "((?:[^"\\]|\\.)*)"/);
  assert.ok(m, "tvn.MaskStatement was not found in licence.go");
  return JSON.parse(`"${m[1]}"`);
}

describe("in EchelonGraph's repository, the mask statement this file checks is core-backend's", () => {
  it("fixtures/tvn-mask-statement.json is tvn.MaskStatement, word for word", { skip: IN_MONOREPO ? false : OUTSIDE }, () => {
    assert.equal(MASK, maskStatement(), "the committed copy of tvn.MaskStatement is not core-backend's: copy it again");
  });
});

const record = (id, extra = {}) => ({
  cve_id: id,
  description: "test record",
  severity: "HIGH",
  cvss_v3_score: 8.8,
  echelongraph_score: 8.1,
  echelongraph_severity: "HIGH",
  score_assessed: true,
  kev_listed: false,
  published: "2026-09-01T00:00:00Z",
  modified: "2026-09-02T00:00:00Z",
  updated_at: "2026-09-03T00:00:00Z",
  references: [],
  cpe_match: [],
  ...extra,
});
// The shape core-backend's tvn read.go serves (Record); the values are illustrative.
const TVN = {
  aliases: [{ id: "TVN-209911001", namespace: "tvn", source: "twcert_tvn", first_seen_at: "2099-01-02T03:04:05Z", attribution: ATTRIBUTION }],
  tvn_records: [
    {
      authority: "twcert_tvn",
      authority_name: "TWCERT/CC Taiwan Vulnerability Note (TVN)",
      id: "TVN-209911001",
      url: "https://www.twcert.org.tw/en/cp-139-99001-abcde-2.html",
      language: "en",
      translated: false,
      cve_ids: ["CVE-2099-31001"],
      cvss: [
        { score: 5.1, severity: "Medium", version: "4.0", vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N" },
        { score: 4.7, severity: "Medium", version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N" },
      ],
      public_date: "2099-01-02",
      page_date: "2099-01-02",
      credit: "K*** T***",
      record_read: true,
      credit_masked: true,
      masking: MASK,
      revision: 0,
      page_read_at: "2099-01-02T03:04:05Z",
      read_at: "2099-01-02T03:04:05Z",
      first_seen_at: "2099-01-02T03:04:05Z",
      attribution: ATTRIBUTION,
    },
  ],
};
const resolved = (cve, id, namespace, source, attribution) =>
  record(cve, { resolved_from: { id, namespace, source, ...(attribution ? { attribution } : {}) } });
const ANSWERS = {
  "/api/v1/public/cves/CVE-2099-31001": record("CVE-2099-31001", TVN),
  "/api/v1/public/cves/CVE-2099-31002": record("CVE-2099-31002"), // an API older than the field
  "/api/v1/public/cves/TVN-209911001": resolved("CVE-2099-31001", "TVN-209911001", "tvn", "twcert_tvn", ATTRIBUTION),
  // An API that sends no attribution field: the note carries TWCERT/CC's credit all the same.
  "/api/v1/public/cves/TVN-209911002": resolved("CVE-2099-31001", "TVN-209911002", "tvn", "twcert_tvn"),
};

let stub;
before(async () => {
  stub = http.createServer((req, res) => {
    const a = ANSWERS[req.url];
    res.writeHead(a ? 200 : 404, { "content-type": "application/json" });
    res.end(JSON.stringify(a ?? { error: "not found" }));
  });
  await new Promise((resolve) => stub.listen(0, "127.0.0.1", resolve));
});
after(() => new Promise((resolve) => stub.close(resolve)));

const validator = new StrictOutputValidator();
const textBlocks = (res) => (res.content ?? []).filter((c) => c.type === "text").map((c) => c.text);

function recordProps(s) {
  if (s === null || typeof s !== "object") return undefined;
  if (s.properties && "cve_id" in s.properties && "kev_listed" in s.properties) return s.properties;
  for (const v of Array.isArray(s) ? s : Object.values(s)) {
    const found = recordProps(v);
    if (found) return found;
  }
  return undefined;
}

/** The properties of a TVN record in the tvn_records schema (wherever opt() and the array put them). */
function tvnItemProps(s) {
  if (s === null || typeof s !== "object") return undefined;
  if (s.properties && "id" in s.properties && "url" in s.properties && "attribution" in s.properties) return s.properties;
  for (const v of Array.isArray(s) ? s : Object.values(s)) {
    const found = tvnItemProps(v);
    if (found) return found;
  }
  return undefined;
}

/** What an outputSchema's CVE record fails to say of TWCERT/CC's data: [] when it says all of it. */
function missingTVNText(outputSchema) {
  const props = recordProps(outputSchema) ?? {};
  const missing = [];
  const d = props.tvn_records?.description ?? "";
  if (!d.includes(MASK)) missing.push("tvn_records: the mask statement");
  if (!d.includes("Source: TWCERT/CC TVN")) missing.push("tvn_records: the attribution");
  if (!d.includes("translated (false)") || !d.includes("en or zh-Hant")) missing.push("tvn_records: the language");
  // #3501 final review, blocker 1: what is shown was read within seven days, and read_at says when.
  if (!d.includes("Only what was read from TWCERT/CC in the last seven days is shown.") || !d.includes("read_at (when what is shown was read from TWCERT/CC"))
    missing.push("tvn_records: the read bound and read_at");
  // The #3501 session decisions of 2026-11-29: identifiers and structured values alone, and the record's own page.
  if (!d.includes("No title, vendor, Affected Products, description, solution or link taken from TWCERT/CC's page is served;") || !d.includes("where TWCERT/CC's full advisory is"))
    missing.push("tvn_records: what is not served, and where the full advisory is");
  const keys = Object.keys(tvnItemProps(props.tvn_records) ?? {});
  for (const k of ["cve_ids", "cvss", "credit", "public_date", "page_date"]) {
    if (!keys.includes(k)) missing.push(`tvn_records: the ${k} field`);
  }
  for (const k of ["title", "vendor", "affected_products", "withheld", "description", "solution", "fields", "links"]) {
    if (keys.includes(k)) missing.push(`tvn_records: a ${k} key (TWCERT/CC's text and page links are not served)`);
  }
  if (!props.aliases?.description?.includes("a TVN id Source: TWCERT/CC TVN")) missing.push("aliases: the TVN attribution");
  if (!props.resolved_from?.description?.includes("with source twcert_tvn, Source: TWCERT/CC TVN")) missing.push("resolved_from: twcert_tvn and its attribution");
  return missing;
}

for (const era of ERAS) {
  describe(`#3501 get_cve relays TWCERT/CC's TVN records with its attribution, the Credit masked [${era}]`, () => {
    let client;
    let getCve;
    before(async () => {
      client = await connect({
        era,
        ...serverCommand(),
        env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "2000" },
        stderr: "ignore",
      });
      const { tools } = await client.listTools();
      getCve = tools.find((t) => t.name === "get_cve");
    });
    after(() => client?.close());
    const call = (cve_id) => client.callTool({ name: "get_cve", arguments: { cve_id } });
    const valid = (res) => {
      const v = validator.getValidator(getCve.outputSchema)(res.structuredContent);
      assert.ok(v.valid, v.errorMessage);
    };

    it("the outputSchema says TVN records carry TWCERT/CC's credit, their language, and the mask word for word", () => {
      assert.deepEqual(missingTVNText(getCve.outputSchema), []);
      assert.ok(getCve.inputSchema.properties.cve_id.description.includes("A TWCERT/CC TVN ID (TVN-202611010) is accepted only while EchelonGraph displays TWCERT/CC's TVN data."));
    });

    it("control: a schema whose description lost the mask statement or the attribution, or that serves a title, is caught", () => {
      for (const cut of [MASK, "Source: TWCERT/CC TVN", "Only what was read from TWCERT/CC in the last seven days is shown.", "No title, vendor, Affected Products, description, solution or link taken from TWCERT/CC's page is served;"]) {
        const edited = structuredClone(getCve.outputSchema);
        const p = recordProps(edited).tvn_records;
        p.description = p.description.split(cut).join("");
        assert.notDeepEqual(missingTVNText(edited), [], `tvn_records without "${cut.slice(0, 30)}" passes`);
      }
      const titled = structuredClone(getCve.outputSchema);
      tvnItemProps(recordProps(titled).tvn_records).title = { type: "string" };
      assert.notDeepEqual(missingTVNText(titled), [], "a tvn_records schema with a title key passes");
    });

    it("a record with TWCERT/CC's data: relayed whole, the masked Credit and the attribution in structuredContent and content[0]", async () => {
      const res = await call("CVE-2099-31001");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      valid(res);
      const data = res.structuredContent.data;
      assert.deepEqual(data.tvn_records, TVN.tvn_records);
      assert.deepEqual(data.aliases, TVN.aliases);
      const first = textBlocks(res)[0];
      assert.ok(first.includes("K*** T***"), "content[0] lost the masked Credit");
      assert.ok(first.includes(TVN.tvn_records[0].cve_ids[0]) && first.includes(TVN.tvn_records[0].public_date), "content[0] lost the record's CVE id or date");
      assert.ok(first.includes(TVN.tvn_records[0].cvss[0].vector), "content[0] lost TWCERT/CC's CVSS vector");
      assert.equal(first.split(ATTRIBUTION).length - 1, 2, "content[0] does not carry the attribution on the record and the alias");
    });

    it("a TVN id resolved through TWCERT/CC's mapping: the note says so and ends with its credit, attribution field or none", async () => {
      for (const id of ["TVN-209911001", "TVN-209911002"]) {
        const res = await call(id);
        assert.notEqual(res.isError, true, JSON.stringify(res.content));
        const text = textBlocks(res).join("\n");
        assert.ok(text.includes(`Resolved ${id} (tvn) to CVE-2099-31001 through EchelonGraph's alias table (source twcert_tvn). Source: TWCERT/CC TVN.`), text);
      }
    });

    it("control: a record from an API older than the field validates and carries none of it", async () => {
      const res = await call("CVE-2099-31002");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      valid(res);
      assert.equal(res.structuredContent.data.tvn_records, undefined);
    });
  });
}

// docs/tools.md says what the schema says of TVN records: the mask, word for word, and the credit.
describe("#3501 docs/tools.md states the TVN mask and credit", () => {
  it("names tvn_records, its attribution and the mask statement", () => {
    const flat = readFileSync(join(MCP_ROOT, "docs", "tools.md"), "utf8").replace(/\s+/g, " ");
    assert.ok(flat.includes("`tvn_records`") && flat.includes('"Source: TWCERT/CC TVN"'), "docs/tools.md does not name tvn_records and its credit");
    assert.ok(flat.includes(MASK), "docs/tools.md does not state the mask word for word");
    // #3501 final review, blocker 1.
    assert.ok(flat.includes("Only what was read from TWCERT/CC in the last seven days is shown, and `read_at` says when"), "docs/tools.md does not state the read bound");
    // The #3501 session decisions of 2026-11-29 (round 6).
    assert.ok(flat.includes("No title, vendor, Affected Products, description, solution or link taken from the page is served or stored;") && flat.includes("where TWCERT/CC's full advisory is"),
      "docs/tools.md does not say what is not served, and where the full advisory is");
    for (const k of ["`cve_ids`", "`cvss`", "`credit`", "`public_date`", "`page_date`"]) {
      assert.ok(flat.includes(k), `docs/tools.md does not name ${k}`);
    }
    const raw = readFileSync(join(MCP_ROOT, "docs", "tools.md"), "utf8");
    const start = raw.indexOf("While EchelonGraph displays TWCERT/CC's TVN data");
    const para = raw.slice(start, raw.indexOf("\n\n", start));
    assert.ok(start >= 0 && para.includes("`tvn_records`"), "docs/tools.md's TVN paragraph was not found");
    for (const k of ["`vendor`", "`affected_products`", "`withheld`", "`title`"]) {
      assert.ok(!para.includes(k), `docs/tools.md's TVN paragraph still names ${k}`);
    }
    assert.ok(!/`fields` is the record's table|`links` the record's sources/.test(flat), "docs/tools.md still describes the page's prose fields or links");
  });
});
