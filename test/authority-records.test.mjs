// #3793, #3801, #3500: get_cve relays JPCERT/CC's alerts and Weekly Report items (jpcert_records), CERT.at's
// warnings (cert_at_records) and KISA KNVD's posts (kisa_knvd_records) as core-backend serves them while EchelonGraph
// displays each authority's data (core-backend internal/cve jpcert_display.go, certat_display.go,
// knvd_display.go), and a JPCERT/CC alert id's resolution (vuln_ids.go resolveJPCERTAlert).
//
// 1. THE CREDITS ARE CORE-BACKEND'S: src/authorityRecords.ts's attributions are vulnalias.JPCERTAttribution,
//    certat.Attribution and knvd.Attribution, read from their sources.
// 2. THE OUTPUTSCHEMA SAYS IT: each key's description names its credit, its language, that it is never
//    translated, its link, the authority's time and ours; CERT.at's that nothing of ours stands in its title;
//    KNVD's that a post without its link is never served and that credits are masked names only.
//    CONTROL: a description that lost any of it is caught.
// 3. RELAYED WHOLE: a record carrying all three validates (strict) and relays each array exactly, in
//    structuredContent and content[0]; one from an API older than the fields validates without them.
// 4. A JPCERT/CC ALERT ID: the note says it was resolved from JPCERT/CC's own alert (not the alias table),
//    names its title and link, and ends with JPCERT/CC's credit, attribution field or none.
// 5. docs/tools.md names the three keys and their credits.
// 6. PARITY (#4023's shape, this lane's keys): every *_records key of core-backend's CVE type is in get_cve's
//    outputSchema.
// 7. OUR RECORD PAGE (#3878): get_vendor_advisory with vendor jpcert, cert-at or knvd declares authority_record,
//    relays it whole (strict), and its method and text call it a national authority's record, not a vendor
//    advisory, the text naming the authority's credit and the original link. CONTROL: a record of another
//    authority under the slug is answered as an advisory (fail closed), never with that authority's credit.
// 8. TWCERT/CC TVN (#3501, #3878): get_cve's tvn_records carry echelongraph_url, declared in the schema and said in
//    the description (with 1-2's checks); get_vendor_advisory with vendor twcert relays authority_record and
//    authority_records (every record under a TVN id TWCERT/CC used for two) whole, its text credits "Source:
//    TWCERT/CC TVN" and TWCERT/CC's record link, never the record's masked Credit field as a credit line, and says
//    how many records the id names. CONTROL: a record not credited to TWCERT/CC TVN under twcert is an advisory.
// 9. JVN iPedia (#3496, #3878): get_cve's authority_records carry echelongraph_url, declared in the schema and said in
//    the description (with 1-2's checks); get_vendor_advisory with vendor jvn relays authority_record whole, its text
//    credits "Source: JVN iPedia (IPA)" and IPA's record link, and names our page. CONTROL: a record not credited to
//    JVN iPedia under jvn is an advisory.
// 10. EchelonGraph's page of every vendor-advisory row (the founder's bar, #3878): vendor_advisories_for_cve,
//    search_vendor_advisories, get_vendor_advisory and cve_remediation give each row echelongraph_url, derived from its
//    vendor and vendor_advisory_id as the site's route writes it (NCSC-NL's and every vendor's), declared in each
//    outputSchema. The derivation is core-backend's too: ourPageURL of each authority record's slug and id is the
//    echelongraph_url get_cve relays for it. CONTROL: a row whose id the site's route refuses carries none.
// 11. get_vendor_advisory takes an authority's record id in the shapes core-backend and the site take: a CERT.at key
//    of 210 characters is asked for; CONTROL: one of 221, or a JPCERT/CC id outside its shape, is refused unasked.
// 12. A JPCERT/CC alert id naming several CVEs (the API's 300, ALIAS_AMBIGUOUS): invalid_input listing the candidates
//    and the alert's credit, never "Retry later". CONTROL: an alert naming one CVE resolves (4.).
// 13. NCSC (Korea) (#4054): get_cve relays ncsc_kr_records (1-3, 5, 6 with the others: credited "Source: National Cyber
//    Security Center (NCSC)", read from ncsckr.Attribution), and get_vendor_advisory reads its record page (7, 11).
//    NO DERIVATIVE WORKS, THE TEXT BUDGET: past 30,000 characters, the first text block keeps each NCSC-KR record whole,
//    exactly as sent, or leaves it out whole and says so; it never cuts a string of one (no "…" in NCSC's text), at
//    every level of the cut, through get_cve, the cve:// resource and get_vendor_advisory. The structured cut never
//    shortens a string: each record it keeps is the API's, whole. CONTROL: the same text under another key IS cut at
//    that level, so the cut was reached.
//
// Runs against dist/index.js, so build first — `npm test` does.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { StrictOutputValidator } from "./strict-output.mjs";
import { connect, MODERN } from "./mcp-stdio-client.mjs";
import { serverCommand } from "./server-under-test.mjs";

const MCP_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = join(MCP_ROOT, "..");
const ERAS = [MODERN, "2025-06-18"];
// core-backend's sources are read only where the package sits in EchelonGraph's repository. The npm tarball (the
// release's run against the packed tarball) and the public repository carry mcp-server alone, so those parts are
// skipped there (id-resolution.test.mjs's way), and the credits below are this file's copies, which the first test
// holds to core-backend's constants in the repository.
const CORE = join(REPO_ROOT, "core-backend");
const IN_MONOREPO = basename(MCP_ROOT) === "mcp-server" || existsSync(CORE);
const OUTSIDE = "no core-backend beside this package (the npm tarball or the public repository): its sources are not here, and this file's copies of its credits are used";
const goConst = (rel, name) => {
  const f = join(CORE, "internal", "cve", ...rel.split("/"));
  // In the monorepo the file must be there: a move fails here, it is never skipped.
  assert.ok(existsSync(f), `${f} is gone: find where core-backend declares ${name} now and re-aim this test`);
  const m = readFileSync(f, "utf8").match(new RegExp(`const ${name} = "((?:[^"\\\\]|\\\\.)*)"`));
  assert.ok(m, `${name} was not found in ${rel}`);
  return JSON.parse(`"${m[1]}"`);
};
// The credits core-backend serves (vulnalias JPCERTAttribution, certat Attribution, knvd Attribution, vulnalias
// TVNAttribution and JVNAttribution), word for word.
const JPCERT = "Source: JPCERT/CC";
const CERTAT = "Source: CERT.at";
const KNVD = "Source: KISA KNVD";
const TVN = "Source: TWCERT/CC TVN";
const JVN = "Source: JVN iPedia (IPA)";
const NCSC = "Source: National Cyber Security Center (NCSC)";
// core-backend ncsckr.Conditions: NCSC's conditions for its materials, word for word.
const NCSC_CONDITIONS = "For non-commercial purposes only; Cite the source; No derivative works (modifications) allowed";

describe("in EchelonGraph's repository, the credits this file relays are core-backend's", () => {
  it("each is its core-backend constant, word for word", { skip: IN_MONOREPO ? false : OUTSIDE }, () => {
    assert.equal(goConst("vulnalias/types.go", "JPCERTAttribution"), JPCERT);
    assert.equal(goConst("certat/licence.go", "Attribution"), CERTAT);
    assert.equal(goConst("apacadv/knvd/licence.go", "Attribution"), KNVD);
    assert.equal(goConst("vulnalias/types.go", "TVNAttribution"), TVN);
    assert.equal(goConst("vulnalias/types.go", "JVNAttribution"), JVN);
    assert.equal(goConst("apacadv/ncsckr/licence.go", "Attribution"), NCSC);
    assert.equal(goConst("apacadv/ncsckr/licence.go", "AuthorityName"), "NCSC (Korea)");
    assert.equal(goConst("apacadv/ncsckr/statement.go", "Conditions"), NCSC_CONDITIONS);
    // ncsckr.Statement (string literals and the constants it names, Conditions, joined by +), word for word in
    // ncsc_kr_records' description.
    const go = readFileSync(join(CORE, "internal", "cve", "apacadv", "ncsckr", "statement.go"), "utf8");
    const at = go.indexOf("const Statement = ");
    const end = go.indexOf("\n\n", at);
    const decl = go.slice(at + "const Statement = ".length, end < 0 ? go.length : end);
    const statement = [...decl.matchAll(/"((?:[^"\\]|\\.)*)"|\b([A-Z]\w*)\b/g)].map((m) => (m[1] !== undefined ? JSON.parse(`"${m[1]}"`) : goConst("apacadv/ncsckr/statement.go", m[2]))).join("");
    assert.ok(statement.startsWith(`${NCSC}. `) && statement.endsWith("read the advisory on NCSC's website.") && statement.includes(`'${NCSC_CONDITIONS}'`), `ncsckr.Statement was not read: ${statement.slice(0, 80)}`);
    MUST.ncsc_kr_records.push(statement);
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
  published: "2099-09-01T00:00:00Z",
  modified: "2099-09-02T00:00:00Z",
  updated_at: "2099-09-03T00:00:00Z",
  references: [],
  cpe_match: [],
  ...extra,
});
// The shapes core-backend serves (jpcert.Record, certat.Record, cve.KNVDRecord); the values are illustrative,
// no person named in them, the KNVD credit in the masked form core-backend serves.
const jpTitle = "注意喚起: PHPにおける複数の脆弱性に関する注意喚起 (公開)";
const jpURL = "https://www.jpcert.or.jp/at/2099/at990035.html";
const certURL = "https://www.cert.at/de/warnungen/2099/11/sicherheitsupdate-fur-exim";
const knvdURL = "https://knvd.krcert.or.kr/info/vuln/public/detail?id=0123456789abcdef01234567";
// NCSC (Korea)'s advisory BBSCTT00107186 as core-backend's reader builds it from NCSC's board answer (ncsckr testdata):
// its link NCSC's own token for the id, its text NCSC's Korean whole, line breaks and non-breaking spaces kept.
const ncscURL = "https://www.ncsc.go.kr/ko/main/PageLink.html?token=MDEyMzQ1Njc4OWFiY2RlZrBvBnCd4cC_Aqu-HrYk1bjpjPS4eEiyyOGCrV6YF7qbpQS6JPUiIr96T8eJNSYb5clWxtn-hGdg28ihJkqsssivOLnwTBfy9fkpYO-0oEt-";
const ncscTitle = "Citrix社취약점 보안권고문";
const ncscText = "Citrix社 제품 보안업데이트 권고\n\n\u00a0 \u00a0\u00a0\n\n□ 개요\n\n\u00a0최근 국내외에서 ‘Citrix Bleed’ 취약점(CVE-2099-41001)을 악용한 사이버공격이 발생, 국내 피해발생 가능성에 대비 취약점 업데이트 등 보안조치를 권고\n\n\u00a0\n\n□ 세부내용은 첨부파일 참조. 끝.";
const RECORDS = {
  jpcert_records: [
    {
      authority: "jpcert-alerts", authority_name: "JPCERT/CC", kind: "alert", id: "at990035", url: jpURL, title: jpTitle, title_withheld: false,
      summary: null, summary_withheld: true, status: "published", language: "ja", translated: false, date: "2099-11-11T02:20:00Z",
      published_at: "2099-11-11T02:20:00Z", first_seen_at: null, first_seen_backlog: true, cve_ids: ["CVE-2099-41001"], attribution: JPCERT,
      document_title: jpTitle, credit: `${JPCERT}, 「${jpTitle}」, ${jpURL}`, echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/jpcert/at990035",
    },
  ],
  cert_at_records: [
    {
      authority: "cert-at", authority_name: "CERT.at", kind: "warning", id: "2099/11/sicherheitsupdate-fur-exim", url: certURL, title: null,
      title_withheld: true, title_withheld_by: "EchelonGraph", text: [{ kind: "p", segments: ["Ein Update ist verfügbar.", null] }, { kind: "omitted" }],
      text_published: true, text_withheld: false, text_complete: false, text_served: true, language: "de", translated: false,
      published_at: "2099-11-19T15:53:12Z", published_on: "2099-11-19", first_published_at: "2099-11-19T15:53:12Z", first_seen_at: "2099-11-19T16:00:00Z", first_seen_backlog: false,
      cve_ids: ["CVE-2099-41001"], attribution: CERTAT, document_title: null, credit: `${CERTAT}, warning of 2099-11-19 (title withheld by EchelonGraph), ${certURL}`,
      echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/cert-at/2099%2F11%2Fsicherheitsupdate-fur-exim",
    },
  ],
  kisa_knvd_records: [
    {
      authority: "kisa-knvd", authority_name: "KISA KNVD", kind: "vulnerability_info", feed: "info", post_id: "0123456789abcdef01234567", url: knvdURL,
      title: "CVE-2099-41001 | 아파치 제품 취약점", title_withheld: false, summary: "원격 코드 실행 취약점", summary_withheld: false, details: null,
      details_withheld: false, text_served: true, scores: [{ cve: "CVE-2099-41001", cvss: "9.8", severity: "Critical", cwe: ["CWE-94"] }],
      products: [{ cve: "CVE-2099-41001", product: "Apache 제품", affected: "1.0 ~ 1.4", fixed: "1.5" }], products_withheld: 0,
      credits: [{ kind: "reported", count: 1, masked: ["K*** T***"], via_withheld: false }], credits_withheld: false, language: "ko", translated: false,
      date: "2099-11-29T01:00:00Z", published_at: "2099-11-29T01:00:00Z", published_on: "2099-11-29", published_time_known: true, first_seen_at: "2099-11-29T01:04:00Z", first_seen_backlog: false,
      cve_ids: ["CVE-2099-41001"], attribution: KNVD, document_title: "CVE-2099-41001 | 아파치 제품 취약점", credit: `${KNVD}, 「CVE-2099-41001 | 아파치 제품 취약점」, ${knvdURL}`,
      echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/knvd/info-0123456789abcdef01234567",
    },
  ],
  // #4054: the shape core-backend's cve.NCSCKRRecord serves (ncsckr.Record and echelongraph_url).
  ncsc_kr_records: [
    {
      authority: "ncsc-kr", authority_name: "NCSC (Korea)", id: "BBSCTT00107186", url: ncscURL, title: ncscTitle, title_withheld: false,
      text: ncscText, text_withheld: false, text_withheld_reason: null, text_served: true, language: "ko", translated: false,
      published_on: "2099-12-29", published_time_known: false, first_seen_at: "2099-12-29T01:00:00Z", first_seen_backlog: false,
      cve_ids: ["CVE-2099-41001"], attachments: [{ name: "Citrix社취약점 보안권고문.pdf", name_withheld: false, ext: "pdf", size: 73288 }],
      attribution: NCSC, document_title: ncscTitle, credit: `${NCSC}, 「${ncscTitle}」, ${ncscURL}`,
      echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/BBSCTT00107186", conditions: NCSC_CONDITIONS,
    },
  ],
  // The shape core-backend's cve.TVNRecord serves (tvn.Record and echelongraph_url); the Credit field masked, no person
  // named.
  tvn_records: [
    {
      authority: "twcert_tvn", authority_name: "TWCERT/CC Taiwan Vulnerability Note (TVN)", id: "TVN-209911041",
      url: "https://www.twcert.org.tw/en/cp-139-99041-abcde-2.html", language: "en", translated: false, cve_ids: ["CVE-2099-41001"],
      cvss: [{ score: 6.1, severity: "Medium", version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }],
      public_date: "2099-11-26", page_date: "2099-11-27", credit: "K*** T***", record_read: true, credit_masked: true, masking: "(the mask statement)",
      revision: 0, page_read_at: "2099-11-28T18:20:00Z", read_at: "2099-11-28T18:20:00Z", first_seen_at: "2099-11-28T18:20:00Z", attribution: TVN,
      echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/twcert/TVN-209911041",
    },
  ],
  // The shape core-backend's cve.JVNRecord serves (apacadv.AuthorityRecord and echelongraph_url); every name invented.
  authority_records: [
    {
      authority: "jvn_ipedia", authority_name: "JVN iPedia (IPA)", id: "JVNDB-2099-000401", url: "https://jvndb.jvn.jp/en/contents/2099/JVNDB-2099-000401.html",
      title: "Quarnex Viewer vulnerable to cross-site scripting", description: "Quarnex Viewer provided by Quarnex Inc. contains a cross-site scripting vulnerability.",
      description_excerpted: false, title_excerpted: false, description_withheld: false, title_withheld: false, language: "en", translated: false,
      issued_at: "2099-11-12T03:21:00Z", modified_at: "2099-11-13T00:10:00Z",
      cvss: [{ version: "3.0", score: 6.1, score_text: "6.1", severity: "Medium", vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", type: "Base" }],
      products: [{ vendor: "Quarnex Inc.", product: "Quarnex Viewer", cpe: "cpe:/a:quarnex:quarnex_viewer", cpe_version: "2.2" }],
      references: [{ url: "https://jvn.jp/en/jp/JVN99000401/" }], cve_count: 1, first_seen_at: "2099-11-12T04:00:00Z",
      provenance: { agency: "JVN iPedia (IPA)", surface_url: "https://jvndb.jvn.jp/en/rss/jvndb_new.rdf", fields: { title: "agency_published" } },
      attribution: JVN, echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/jvn/JVNDB-2099-000401",
    },
  ],
};
// The second record TWCERT/CC published under the same TVN id, served as its list row.
const TVN2 = {
  ...RECORDS.tvn_records[0], url: "https://www.twcert.org.tw/en/cp-139-99046-abcde-2.html", cve_ids: ["CVE-2099-41003"], cvss: [], public_date: "",
  page_date: "", credit: "", record_read: false, credit_masked: false, page_read_at: undefined,
};
delete TVN2.page_read_at;
const resolved = (cve, extra) => record(cve, { resolved_from: { id: "at990035", namespace: "jpcert_at", source: "jpcert-alerts", document_title: jpTitle, url: jpURL, credit: `${JPCERT}, 「${jpTitle}」, ${jpURL}`, ...extra } });
// GET /vendor-advisories/{slug}/{id} as core-backend's vendoradv authority_records.go answers it.
const recordPage = (vendor, id, rec) => ({
  advisory_id: id, vendor, vendor_display_name: rec.authority_name, vendor_advisory_id: id, cve_ids: rec.cve_ids,
  known_cve_ids: rec.cve_ids, vendor_text_withheld: false, authority_record: rec,
});
const PAGES = [
  ["jpcert", "at990035", RECORDS.jpcert_records[0], JPCERT, jpURL],
  ["cert-at", "2099/11/sicherheitsupdate-fur-exim", RECORDS.cert_at_records[0], CERTAT, certURL],
  ["knvd", "info-0123456789abcdef01234567", RECORDS.kisa_knvd_records[0], KNVD, knvdURL],
  ["ncsc-kr", "BBSCTT00107186", RECORDS.ncsc_kr_records[0], NCSC, ncscURL],
];
const TVN_PAGE = {
  ...recordPage("twcert", "TVN-209911041", RECORDS.tvn_records[0]),
  cve_ids: ["CVE-2099-41001", "CVE-2099-41003"],
  authority_records: [RECORDS.tvn_records[0], TVN2],
};
const ANSWERS = {
  ...Object.fromEntries(PAGES.map(([v, id, rec]) => [`/api/v1/public/vendor-advisories/${v}/${encodeURIComponent(id)}`, recordPage(v, id, rec)])),
  "/api/v1/public/vendor-advisories/twcert/TVN-209911041": TVN_PAGE,
  "/api/v1/public/vendor-advisories/jvn/JVNDB-2099-000401": { ...recordPage("jvn", "JVNDB-2099-000401", RECORDS.authority_records[0]), cve_ids: ["CVE-2099-41001"] },
  // CONTROL: a JVN record not credited to JVN iPedia (IPA).
  "/api/v1/public/vendor-advisories/jvn/JVNDB-2099-000402": recordPage("jvn", "JVNDB-2099-000402", { ...RECORDS.authority_records[0], id: "JVNDB-2099-000402", attribution: "Source: IPA", cve_ids: ["CVE-2099-41001"] }),
  // CONTROL: a TVN record not credited to TWCERT/CC TVN.
  "/api/v1/public/vendor-advisories/twcert/TVN-209911042": recordPage("twcert", "TVN-209911042", { ...RECORDS.tvn_records[0], id: "TVN-209911042", attribution: "Source: TWCERT/CC" }),
  // CONTROL: CERT.at's record under JPCERT/CC's slug.
  "/api/v1/public/vendor-advisories/jpcert/at990037": recordPage("jpcert", "at990037", RECORDS.cert_at_records[0]),
  "/api/v1/public/cves/CVE-2099-41001": record("CVE-2099-41001", RECORDS),
  "/api/v1/public/cves/CVE-2099-41002": record("CVE-2099-41002"), // an API older than the fields
  "/api/v1/public/cves/at990035": resolved("CVE-2099-41001", { attribution: JPCERT }),
  // An API that sends no attribution field: the note carries JPCERT/CC's credit all the same.
  "/api/v1/public/cves/at990036": resolved("CVE-2099-41001", { id: "at990036" }),
};

// 10. Vendor-advisory rows: a vendor's, NCSC-NL's, a Microsoft id that is free text, and (CONTROL) an id the site's route
// refuses, which no row's page is given for.
const ROW = (vendor, vendor_advisory_id, extra = {}) => ({
  advisory_id: "a68d033b-5d1e-4537-8190-5e37897a27e8", vendor, vendor_display_name: vendor, vendor_advisory_id, cve_ids: ["CVE-2099-41001"],
  title: "Example security update", severity: "High", cvss_v3_score: 8.8, vendor_published_at: "2099-09-01T00:00:00Z",
  our_first_seen_at: "2099-09-01T01:00:00Z", withdrawn: false, rejected_cve_ids: [], remediation_kinds: [], remediation_state: "not_parsed", ...extra,
});
const ROWS = [
  ROW("redhat", "RHSA-2099:1234"),
  ROW("ncsc-nl", "NCSC-2099-0401", { source_attribution: { text: "Source: NCSC-NL", url: "https://advisories.ncsc.nl/advisory?id=NCSC-2099-0401", language: "nl", translated: false, excerpt: true } }),
  ROW("microsoft", "CVE-2099-41001 mariner - do not use"),
  ROW("github", "javascript:alert(1)"),
];
const ROW_PAGES = [
  "https://echelongraph.io/pulse/vendor-advisories/redhat/RHSA-2099%3A1234",
  "https://echelongraph.io/pulse/vendor-advisories/ncsc-nl/NCSC-2099-0401",
  "https://echelongraph.io/pulse/vendor-advisories/microsoft/CVE-2099-41001%20mariner%20-%20do%20not%20use",
  undefined,
];
Object.assign(ANSWERS, {
  "/api/v1/public/vendor-advisories/by-cve/CVE-2099-41001": { cve_id: "CVE-2099-41001", advisories: ROWS, total: ROWS.length, cve_rejected: false },
  "/api/v1/public/vendor-advisories?limit=20&offset=0": { advisories: ROWS, total: ROWS.length, limit: 20, offset: 0, search_applied: false, search_match: null, total_capped: false },
  "/api/v1/public/vendor-advisories/redhat/RHSA-2099%3A1234": { ...ROWS[0], description: "An update is available.", known_cve_ids: ["CVE-2099-41001"], remediation: "", remediations: [], references: [] },
  "/api/v1/public/cves/CVE-2099-41001/remediation": {
    cve_id: "CVE-2099-41001", state: "assessed", not_assessed_reason: null, fix_status: { state: "available", basis: "vendor_fix", unread_inputs: [] },
    cisa: { kev_listed: false, required_action: null, due_date: null, short_description: null, notes_urls: [] }, fixed_branches: [],
    vendor_remediations: ROWS.map((r) => ({ vendor: r.vendor, vendor_display_name: r.vendor_display_name, vendor_advisory_id: r.vendor_advisory_id, vendor_published_at: r.vendor_published_at, withdrawn: false, remediation_state: "not_parsed", remediation_kinds: [], items: [], items_total: 0, ...(r.source_attribution ? { source_attribution: r.source_attribution } : {}) })),
    fix_references: [], patches: [],
    coverage: { parsed_vendors: ["redhat"], vendors_not_parsed: [], vendor_advisories_listed: ROWS.length, vendor_advisory_limit: 20, item_text_cap: 2000, items_per_advisory_cap: 16 },
    failed_sections: [],
  },
  // 11. A CERT.at key of 210 characters, the record no longer held (core-backend's 404).
  // 12. A JPCERT/CC alert naming two CVEs: core-backend's 300 (vuln_ids.go resolveRequestID).
});
const LONG_CERT_KEY = `2099/11/${"a".repeat(202)}`;
const AMBIGUOUS_ALERT = "at990038";
const STATUS = {
  [`/api/v1/public/cves/${AMBIGUOUS_ALERT}`]: [
    300,
    {
      error: `${AMBIGUOUS_ALERT} names more than one CVE; request one of the candidates by its CVE ID.`, code: "ALIAS_AMBIGUOUS", id: AMBIGUOUS_ALERT,
      candidates: ["CVE-2099-41001", "CVE-2099-41004"],
      resolved_from: { id: AMBIGUOUS_ALERT, namespace: "jpcert_at", source: "jpcert-alerts", attribution: JPCERT, document_title: jpTitle, url: jpURL, credit: `${JPCERT}, 「${jpTitle}」, ${jpURL}` },
    },
  ],
};

let stub;
const asked = [];
before(async () => {
  stub = http.createServer((req, res) => {
    asked.push(req.url);
    const s = STATUS[req.url];
    const a = ANSWERS[req.url];
    res.writeHead(s ? s[0] : a ? 200 : 404, { "content-type": "application/json" });
    res.end(JSON.stringify(s ? s[1] : a ?? { error: "not found" }));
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

/** What each authority's key must say, by key. */
const MUST = {
  jpcert_records: [JPCERT, "language (ja)", "translated (false)", "www.jpcert.or.jp", "published_at (JPCERT/CC's publication time", "first_seen_at (when EchelonGraph first stored it", "never translated"],
  cert_at_records: [CERTAT, "language (de)", "translated (false)", "www.cert.at", "title_withheld_by EchelonGraph", "nothing of EchelonGraph's stands in its place", "published_at (CERT.at's pubDate as last read)", "first_published_at (the pubDate EchelonGraph first read", "first_seen_at (when EchelonGraph first stored it", "not a statement that each CVE the warning names is exploited"],
  kisa_knvd_records: [KNVD, "language (ko)", "translated (false)", "a post without it is never served", "masked names only", "via_withheld true", "published_at (the post's pubDate)", "published_on (the post's day in Korea, YYYY-MM-DD, as ncsc_kr_records give it: for a date-only post the whole of KISA's date)", "published_time_known (false for a post KISA dated without a time of day: its pubDate is exactly midnight in Korea, 00:00:00 KST, and only that day in Korea is KISA's date", "first_seen_at (when EchelonGraph first stored it"],
  // TVN's other words are test/tvn-twcert-text.test.mjs's.
  tvn_records: [TVN, "the one link of TWCERT/CC's served", "https://echelongraph.io/pulse/vendor-advisories/twcert/<TVN id>", "that page answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared TWCERT/CC for it"],
  // JVN iPedia's other words are test/jvn-ipedia-text.test.mjs's.
  authority_records: [JVN, "url (the record on jvndb.jvn.jp)", "https://echelongraph.io/pulse/vendor-advisories/jvn/<JVNDB id>", "that page shows the record as this key does and answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared JVN iPedia for it"],
  // #4054: NCSC's conditions (non-commercial, cite the source, no derivative works) and the Korea label.
  ncsc_kr_records: [NCSC, "NCSC (Korea)", "not the UK's or the Netherlands' NCSC", "language (ko)", "translated (false)", "www.ncsc.go.kr", "an advisory without it is never served", "WHOLE", "never shortened, masked, summarised or translated", "as plain text: its formatting and its links' targets are not reproduced", "which could be a person's name, or something else the gate does not pass", `conditions (NCSC's conditions for its materials, word for word: ${NCSC_CONDITIONS}`, "published_on (NCSC's date, a day: no time of day is served)", "first_seen_at (when EchelonGraph first stored it", "non-commercial purposes only", "free public surfaces only", "relays each record whole or not at all, never a part of NCSC's text", "never translated"],
};
for (const k of Object.keys(MUST)) MUST[k].push("echelongraph_url is EchelonGraph's own page of the record");
// #3878: the four keys' page sentence (src/authorityRecords.ts SHOWN_ONLY), true whichever authorities are cleared for a
// record naming no CVE, and from whenever: KISA KNVD only as an example.
for (const k of ["jpcert_records", "cert_at_records", "kisa_knvd_records", "ncsc_kr_records"]) {
  MUST[k].push("which answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared that authority for it (for example KISA KNVD, whose grant allows it): no list, export or search row carries it");
}
/** What an outputSchema's CVE record fails to say of the three authorities: [] when it says all of it. */
function missingText(outputSchema) {
  const props = recordProps(outputSchema) ?? {};
  const missing = [];
  for (const [key, words] of Object.entries(MUST)) {
    const d = props[key]?.description ?? "";
    for (const w of words) if (!d.includes(w)) missing.push(`${key}: ${w}`);
  }
  const rf = props.resolved_from?.description ?? "";
  if (!rf.includes("JPCERT/CC alert id (at260035, namespace jpcert_at)") || !rf.includes("attribution Source: JPCERT/CC")) missing.push("resolved_from: the JPCERT/CC alert id");
  return missing;
}

for (const era of ERAS) {
  describe(`#3793 #3801 #3500 get_cve relays JPCERT/CC's, CERT.at's and KISA KNVD's records, credited [${era}]`, () => {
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

    it("the outputSchema says each record's credit, language, link and times; the cve_id argument names the alert id", () => {
      assert.deepEqual(missingText(getCve.outputSchema), []);
      assert.ok(getCve.inputSchema.properties.cve_id.description.includes("A JPCERT/CC alert ID (at260035) is accepted only while EchelonGraph displays JPCERT/CC's data."));
    });

    // The shape of #4023's API-to-MCP parity check, for this lane's keys: every national authority's records
    // key core-backend's CVE type carries (store.go, json tags *_records) is a key of get_cve's record.
    it("every *_records key of core-backend's CVE type is in get_cve's outputSchema", { skip: IN_MONOREPO ? false : OUTSIDE }, () => {
      const storeGo = join(CORE, "internal", "cve", "store.go");
      assert.ok(existsSync(storeGo), `${storeGo} is gone: find core-backend's CVE type now and re-aim this test`);
      const store = readFileSync(storeGo, "utf8");
      const keys = [...store.matchAll(/json:"([a-z_]+_records)(?:,omitempty)?"/g)].map((m) => m[1]);
      for (const k of ["authority_records", "tvn_records", "jpcert_records", "cert_at_records", "kisa_knvd_records", "ncsc_kr_records"]) assert.ok(keys.includes(k), `CONTROL: store.go does not carry ${k}`);
      const props = recordProps(getCve.outputSchema) ?? {};
      assert.deepEqual(keys.filter((k) => !(k in props)), [], "core-backend serves a records key get_cve's outputSchema does not hold");
    });

    it("control: a description that lost a credit, a language or the link rule is caught", () => {
      for (const [key, words] of Object.entries(MUST)) {
        for (const cut of words) {
          const edited = structuredClone(getCve.outputSchema);
          const p = recordProps(edited)[key];
          p.description = p.description.split(cut).join("");
          assert.notDeepEqual(missingText(edited), [], `${key} without "${cut}" passes`);
        }
      }
    });

    it("a record with all three: relayed whole, each credit in structuredContent and content[0]", async () => {
      const res = await call("CVE-2099-41001");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      valid(res);
      const data = res.structuredContent.data;
      for (const k of Object.keys(RECORDS)) assert.deepEqual(data[k], RECORDS[k], `${k} is not relayed whole`);
      // #3878: every record of the three carries our record page's URL, and the schema declares it.
      for (const k of Object.keys(RECORDS)) {
        for (const r of data[k]) assert.match(r.echelongraph_url, /^https:\/\/echelongraph\.io\/pulse\/vendor-advisories\/(jpcert|cert-at|knvd|twcert|jvn|ncsc-kr)\//, `${k}: a record without echelongraph_url`);
        assert.ok(JSON.stringify(recordProps(getCve.outputSchema)[k]).includes('"echelongraph_url"'), `${k}: the schema does not declare echelongraph_url`);
      }
      const first = textBlocks(res)[0];
      for (const s of [jpTitle, jpURL, certURL, knvdURL, "Ein Update ist verfügbar.", "K*** T***", JPCERT, CERTAT, KNVD, ncscURL, NCSC, JSON.stringify(ncscText)]) {
        assert.ok(first.includes(s), `content[0] lost ${s}`);
      }
    });

    it("a JPCERT/CC alert id: resolved from JPCERT/CC's own alert, its title and link named, its credit last", async () => {
      for (const id of ["at990035", "at990036"]) {
        const res = await call(id);
        assert.notEqual(res.isError, true, JSON.stringify(res.content));
        valid(res);
        const text = textBlocks(res).join("\n");
        assert.ok(text.includes(`Resolved ${id} (jpcert_at) to CVE-2099-41001 from JPCERT/CC's own alert as EchelonGraph holds it (${jpTitle}, ${jpURL}). Source: JPCERT/CC.`), text);
        const note = text.slice(text.indexOf(`Resolved ${id}`)).split(". Source: JPCERT/CC.")[0];
        assert.ok(!note.includes("「"), `the note quotes a title it cannot tell from EchelonGraph's label: ${note}`);
        assert.ok(!text.includes("through EchelonGraph's alias table (source jpcert-alerts)"), "the note says the alias table resolved it");
      }
    });

    it("control: a record from an API older than the fields validates and carries none of them", async () => {
      const res = await call("CVE-2099-41002");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      valid(res);
      for (const k of Object.keys(RECORDS)) assert.equal(res.structuredContent.data[k], undefined);
    });
  });
}

for (const era of ERAS) {
  describe(`#3878 get_vendor_advisory answers our record page as the authority's record, credited [${era}]`, () => {
    let client;
    let tool;
    before(async () => {
      client = await connect({
        era,
        ...serverCommand(),
        env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "2000" },
        stderr: "ignore",
      });
      tool = (await client.listTools()).tools.find((t) => t.name === "get_vendor_advisory");
    });
    after(() => client?.close());
    const call = (vendor, advisory_id) => client.callTool({ name: "get_vendor_advisory", arguments: { vendor, advisory_id } });

    const propOf = (s, key) => {
      if (s === null || typeof s !== "object") return undefined;
      if (s.properties && key in s.properties) return s.properties[key];
      for (const v of Array.isArray(s) ? s : Object.values(s)) {
        const found = propOf(v, key);
        if (found) return found;
      }
      return undefined;
    };

    it("the outputSchema declares authority_record, a national authority's record, not a vendor advisory", () => {
      const ar = propOf(tool.outputSchema, "authority_record");
      assert.ok(ar, "get_vendor_advisory's data does not declare authority_record");
      for (const w of ["not a vendor advisory", JPCERT, CERTAT, KNVD, TVN, JVN, NCSC, "never translated", "answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared that authority for it (for example KISA KNVD, whose grant allows it), cve_page_ids then empty", "info-<post id>", "TVN-202611010", "JVNDB-2026-000172", "BBSCTT00223476", "ncsc_kr_records", "NCSC (Korea)'s title and text are NCSC's Korean whole, or null where withheld, never a part of them", "for TWCERT/CC TVN credit is the record's Credit field, masked", "(for JVN iPedia) authority_records"]) {
        assert.ok((ar.description ?? "").includes(w), `authority_record's description lost "${w}"`);
      }
      // The slugs are said here, in the outputSchema: the description has no headroom under the client cut
      // (#2924) and the inputSchemas are the published ones, byte for byte (#3015).
      assert.ok(ar.description.includes("Present only when vendor is jpcert, cert-at, knvd, twcert, jvn or ncsc-kr"), "authority_record does not say the slugs");
      const ars = propOf(tool.outputSchema, "authority_records");
      assert.ok(ars && (ars.description ?? "").includes("Present only when vendor is twcert") && JSON.stringify(ars).includes('"echelongraph_url"'), "get_vendor_advisory's data does not declare authority_records");
      assert.ok(ars.description.includes("(one naming no such CVE only where EchelonGraph has cleared TWCERT/CC for it)"), "authority_records does not bound a TVN record naming no CVE by TWCERT/CC's clearance");
      // #3878: data's description says which records the page answers for, naming no cleared authority but an example.
      const schema = JSON.stringify(tool.outputSchema);
      assert.ok(schema.includes("measured_at is the record's first_seen_at, and the page answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared that authority for it (for example KISA KNVD, whose grant allows it): cve_page_ids holds those of known_cve_ids that are not rejected, empty for a record naming no such CVE."), "get_vendor_advisory's data does not say which records the page answers for");
      assert.ok(propOf(tool.outputSchema, "cve_page_ids"), "get_vendor_advisory's data does not declare cve_page_ids");
    });

    for (const [vendor, id, rec, credit, url] of PAGES) {
      it(`${vendor}/${id}: relayed whole; method and text say the authority's record, its credit and original link`, async () => {
        const res = await call(vendor, id);
        assert.notEqual(res.isError, true, JSON.stringify(res.content));
        const v = validator.getValidator(tool.outputSchema)(res.structuredContent);
        assert.ok(v.valid, v.errorMessage);
        const sc = res.structuredContent;
        assert.deepEqual(sc.data.authority_record, rec, "authority_record is not relayed whole");
        assert.ok(sc.method.includes("A national authority's record") && sc.method.includes("Not a vendor advisory.") && !/vendor-advisory feed|advisories as each vendor published/.test(sc.method), sc.method);
        assert.equal(sc.coverage.vendor_window, null);
        const text = textBlocks(res).join("\n");
        for (const w of [rec.credit, `The original: ${url}.`, rec.echelongraph_url, "a national authority's record, not a vendor advisory", credit]) {
          assert.ok(text.includes(w), `the text lost ${w}: ${text.slice(0, 600)}`);
        }
        assert.ok(!text.includes("Returned the advisory"), "the text calls the record an advisory");
      });
    }

    it("twcert/TVN-209911041: both records relayed whole; credited Source: TWCERT/CC TVN and TWCERT/CC's link, never the masked Credit as the credit", async () => {
      const res = await call("twcert", "TVN-209911041");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      const v = validator.getValidator(tool.outputSchema)(res.structuredContent);
      assert.ok(v.valid, v.errorMessage);
      const sc = res.structuredContent;
      assert.deepEqual(sc.data.authority_record, RECORDS.tvn_records[0], "authority_record is not relayed whole");
      assert.deepEqual(sc.data.authority_records, [RECORDS.tvn_records[0], TVN2], "authority_records is not relayed whole");
      assert.ok(sc.method.includes("TWCERT/CC's TVN records") && sc.method.includes("Not a vendor advisory."), sc.method);
      const text = textBlocks(res).join("\n");
      const url = RECORDS.tvn_records[0].url;
      for (const w of [
        `Returned TWCERT/CC's record TVN-209911041: a national authority's record, not a vendor advisory. ${TVN}, ${url}.`,
        `The original: ${url}.`,
        RECORDS.tvn_records[0].echelongraph_url,
        "EchelonGraph shows 2 records TWCERT/CC published under this id; data.authority_records holds each, this one the first.",
        "It is TWCERT/CC's identifiers and structured values as published, the Credit field's personal names masked, not translated, and not EchelonGraph's claim.",
      ]) {
        assert.ok(text.includes(w), `the text lost ${w}: ${text.slice(0, 700)}`);
      }
      assert.ok(!text.includes("not a vendor advisory. K*** T***") && !text.includes("in English as published"), "the masked Credit is given as the record's credit, or TVN's values as text");
      assert.ok(!text.includes("TWCERT/CC published 2"), "the count EchelonGraph serves is given as TWCERT/CC's");
    });

    it("jvn/JVNDB-2099-000401: relayed whole; credited Source: JVN iPedia (IPA) and IPA's record link, our page named", async () => {
      const res = await call("jvn", "JVNDB-2099-000401");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      const v = validator.getValidator(tool.outputSchema)(res.structuredContent);
      assert.ok(v.valid, v.errorMessage);
      const sc = res.structuredContent;
      const rec = RECORDS.authority_records[0];
      assert.deepEqual(sc.data.authority_record, rec, "authority_record is not relayed whole");
      assert.equal(sc.data.authority_records, undefined, "a JVNDB id names one record");
      assert.ok(sc.method.includes("JVN iPedia's records") && sc.method.includes("Not a vendor advisory."), sc.method);
      assert.equal(sc.coverage.vendor_window, null);
      const text = textBlocks(res).join("\n");
      for (const w of [
        `Returned JVN iPedia's record JVNDB-2099-000401: a national authority's record, not a vendor advisory. ${JVN}, ${rec.url}.`,
        `The original: ${rec.url}.`,
        `EchelonGraph's page of it: ${rec.echelongraph_url}.`,
        "It is IPA's English as EchelonGraph's closed templates leave it (get_cve's authority_records states the rules), not translated, and not EchelonGraph's claim.",
      ]) {
        assert.ok(text.includes(w), `the text lost ${w}: ${text.slice(0, 700)}`);
      }
      assert.ok(!text.includes("Returned the advisory"), "the text calls the record an advisory");
    });

    it("control: a JVN record not credited Source: JVN iPedia (IPA) under jvn is no authority answer (fail closed)", async () => {
      const res = await call("jvn", "JVNDB-2099-000402");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      const text = textBlocks(res).join("\n");
      assert.ok(text.includes("Returned the advisory jvn/JVNDB-2099-000402") && !text.includes("a national authority's record, not a vendor advisory"), text.slice(0, 400));
    });

    it("control: a TVN record not credited Source: TWCERT/CC TVN under twcert is no authority answer (fail closed)", async () => {
      const res = await call("twcert", "TVN-209911042");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      const text = textBlocks(res).join("\n");
      assert.ok(text.includes("Returned the advisory twcert/TVN-209911042") && !text.includes("a national authority's record, not a vendor advisory"), text.slice(0, 400));
    });

    it("control: another authority's record under the slug is no authority answer (fail closed)", async () => {
      const res = await call("jpcert", "at990037");
      assert.notEqual(res.isError, true, JSON.stringify(res.content));
      const text = textBlocks(res).join("\n");
      assert.ok(text.includes("Returned the advisory jpcert/at990037") && !text.includes("a national authority's record, not a vendor advisory"), text.slice(0, 400));
      assert.ok(!res.structuredContent.method.includes("A national authority's record"), res.structuredContent.method);
    });
  });
}

describe("#3793 #3801 #3500 #4054 docs/tools.md names the four keys and their credits", () => {
  it("names jpcert_records, cert_at_records, kisa_knvd_records and ncsc_kr_records, each with its credit", () => {
    const flat = readFileSync(join(MCP_ROOT, "docs", "tools.md"), "utf8").replace(/\s+/g, " ");
    for (const [key, credit] of [["jpcert_records", JPCERT], ["cert_at_records", CERTAT], ["kisa_knvd_records", KNVD], ["ncsc_kr_records", NCSC]]) {
      assert.ok(flat.includes(`\`${key}\``) && flat.includes(`"${credit}"`), `docs/tools.md does not name ${key} and "${credit}"`);
    }
    assert.ok(flat.includes("a post without it is never served") && flat.includes("nothing of EchelonGraph's stands in CERT.at's title"), "docs/tools.md lost KNVD's link rule or CERT.at's title rule");
    assert.ok(!flat.includes("on the CVE's own record only"), "docs/tools.md says the records are on the CVE's own record only");
    assert.ok(flat.includes("`get_vendor_advisory` reads that page too") && flat.includes("not a vendor advisory"), "docs/tools.md does not say get_vendor_advisory reads our record page");
    // #3878: TVN's records carry our page too, and get_vendor_advisory reads TVN's page.
    assert.ok(flat.includes("`echelongraph_url`, EchelonGraph's own page of the record (`https://echelongraph.io/pulse/vendor-advisories/twcert/<TVN id>`") &&
      flat.includes("`data.authority_records` holds every TVN record served under the id"), "docs/tools.md does not say TVN's records link our page, or that get_vendor_advisory reads it");
    // #3878: JVN iPedia's records carry our page too, and get_vendor_advisory reads JVN iPedia's page.
    assert.ok(flat.includes("`echelongraph_url`, EchelonGraph's own page of the record (`https://echelongraph.io/pulse/vendor-advisories/jvn/<JVNDB id>`") &&
      flat.includes("`jpcert`, `cert-at`, `knvd`, `twcert`, `jvn` or `ncsc-kr`") && flat.includes("for `jvn`, a JVNDB id"), "docs/tools.md does not say JVN iPedia's records link our page, or that get_vendor_advisory reads it");
    // #4054: NCSC (Korea)'s records: whole or not at all, our page, and get_vendor_advisory's ncsc-kr page.
    assert.ok(flat.includes("`https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/<id>`") && flat.includes("whole or not at all") && flat.includes("for `ncsc-kr`, a board id"), "docs/tools.md does not say NCSC (Korea)'s records are relayed whole or not at all, or name its page");
  });
});

// #3878: WHICH RECORDS A RECORD PAGE ANSWERS FOR, IN WORDS THAT STAY TRUE. Whether a national authority's record naming
// no CVE EchelonGraph holds (that is not rejected) has a page is a licence decision per authority (core-backend
// authorityslugs.Clearances): one cleared by a grant, others cleared from a date that passes with no deploy, one closed by
// a decision, any of them changed later, and none read by this server. A published npm version cannot be corrected, so
// a text that bounds a record page by the CVEs it names (a sentence with "naming at least one CVE" or "names at least one
// CVE") must say in that same sentence that a record naming none has a page "only where EchelonGraph has cleared" that
// authority for it, and name no date; 3.2.11's first wordings ("only answers for a record naming at least one CVE", KNVD
// named as the one exception) never come back. Read in tools/list (every string of every tool: what a client is given,
// in this checkout or the packed tarball alike), docs/ and README.md, and src/ where it is here (not in the tarball).
// CONTROL: each of 3.2.11's first wordings is caught, and so is the qualifier beside a date.
const PAGE_BOUND = /\bnam(?:ing|es) at least one CVE\b/g;
const CLEARED = "only where EchelonGraph has cleared";
const RETIRED = [
  "only answers for a record naming at least one CVE",
  "only answers for an advisory naming at least one CVE",
  "for knvd also for a post naming none",
  "whose grant allows it, also for a post naming none",
  "for vendor knvd, also for a post naming no such CVE",
  "for `knvd` (cleared by",
];
const A_DATE = /\b20\d\d-\d\d-\d\d\b|\b\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\b|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{1,2}\b/;
/** What `text` (named `where`) says of a record page that would go false when a clearance starts or ends: [] when nothing. */
function pageBoundFindings(where, text) {
  const flat = text.replace(/\s+/g, " ");
  const out = [];
  for (const r of RETIRED) if (flat.includes(r)) out.push(`${where}: "${r}"`);
  for (const m of flat.matchAll(PAGE_BOUND)) {
    const end = flat.slice(m.index).search(/\.(?:\s|$)/);
    const sentence = flat.slice(m.index, end < 0 ? undefined : m.index + end + 1);
    if (!sentence.includes(CLEARED)) out.push(`${where}: "${sentence.slice(0, 160)}…" bounds a record page with no "${CLEARED}"`);
    else if (A_DATE.test(sentence)) out.push(`${where}: "${sentence.slice(0, 160)}…" names a date`);
  }
  return out;
}
const pageBounds = (text) => [...text.replace(/\s+/g, " ").matchAll(PAGE_BOUND)].length;
/** Every string in v, depth first. */
const stringsOf = (v) => (typeof v === "string" ? [v] : v && typeof v === "object" ? Object.values(v).flatMap(stringsOf) : []);
/** Every .ts file under dir, recursively. */
const tsFiles = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? tsFiles(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : []));

describe("#3878 a record page's bound by the CVEs a record names is said only with its clearance, in tools/list, docs/, README.md and src/", () => {
  let client;
  before(async () => {
    client = await connect({
      era: MODERN,
      ...serverCommand(),
      env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "2000" },
      stderr: "ignore",
    });
  });
  after(() => client?.close());

  it("tools/list: every such sentence of every tool says \"only where EchelonGraph has cleared\" and names no date", async () => {
    const { tools } = await client.listTools();
    const findings = [];
    const seen = {};
    for (const t of tools) {
      for (const s of stringsOf(t)) {
        findings.push(...pageBoundFindings(`tools/list ${t.name}`, s));
        seen[t.name] = (seen[t.name] ?? 0) + pageBounds(s);
      }
    }
    assert.deepEqual(findings, []);
    // Not vacuous: get_cve's six keys and get_vendor_advisory's data, authority_record and authority_records say it.
    assert.ok((seen.get_cve ?? 0) >= 6, `get_cve: ${seen.get_cve ?? 0} sentences bound a record page; re-aim this test`);
    assert.ok((seen.get_vendor_advisory ?? 0) >= 3, `get_vendor_advisory: ${seen.get_vendor_advisory ?? 0} sentences bound a record page; re-aim this test`);
  });

  it("docs/ and README.md: every such sentence says it and names no date", () => {
    const docs = readdirSync(join(MCP_ROOT, "docs")).filter((f) => f.endsWith(".md")).map((f) => join("docs", f));
    const findings = [];
    let n = 0;
    for (const rel of [...docs, "README.md"]) {
      const text = readFileSync(join(MCP_ROOT, rel), "utf8");
      findings.push(...pageBoundFindings(rel, text));
      n += pageBounds(text);
    }
    assert.deepEqual(findings, []);
    assert.ok(n >= 4, `docs/: ${n} sentences bound a record page (JVN iPedia's, TVN's, the three authorities', TVN's ids); re-aim this test`);
  });

  it("src/: every such sentence says it, written out, and names no date", (t) => {
    const SRC = join(MCP_ROOT, "src");
    if (!existsSync(SRC)) return t.skip("no src/ beside this package (the npm tarball): tools/list above holds what it builds");
    const findings = [];
    let n = 0;
    for (const f of tsFiles(SRC)) {
      const text = readFileSync(f, "utf8");
      findings.push(...pageBoundFindings(f.slice(MCP_ROOT.length + 1), text));
      n += pageBounds(text);
    }
    assert.deepEqual(findings, []);
    assert.ok(n >= 2, `src/: ${n} sentences bound a record page; re-aim this test`);
  });

  it("CONTROL: each of 3.2.11's first wordings is caught, and so is the qualifier beside a date; the new wordings pass", () => {
    for (const old of [
      // src/authorityRecords.ts SHOWN_ONLY, AUTHORITY_RECORD_FIELD; src/index.ts JVN iPedia's and TVN's; get_vendor_advisory's data; docs/tools.md.
      "on each record's own EchelonGraph page (https://echelongraph.io/pulse/vendor-advisories/<slug>/<id>), which answers for a record naming at least one CVE (for KISA KNVD, whose grant allows it, also for a post naming none): no list, export or search row carries it.",
      "echelongraph_url (this page), which answers for a record naming at least one CVE (for knvd also for a post naming none); advisory_id and vendor_advisory_id are the record's id.",
      "echelongraph_url is EchelonGraph's own page of the record, beside IPA's url, which only answers for a record naming at least one CVE, and shows the record as this key does), title.",
      "echelongraph_url is EchelonGraph's own page of the record, beside TWCERT/CC's url, which only answers for a record naming at least one CVE), language.",
      "measured_at is the record's first_seen_at, and the page answers for a record naming at least one CVE EchelonGraph holds that is not rejected (cve_page_ids: those of known_cve_ids that are not rejected) and, for vendor knvd, also for a post naming no such CVE (cve_page_ids empty).",
      "which answers\nfor a record naming at least one CVE EchelonGraph holds that is not rejected and, for `knvd` (cleared by\nKISA's grant, #3878), also for a post naming no such CVE, its `cve_page_ids` then empty.",
      "every TWCERT/CC TVN record EchelonGraph serves under the TVN id that names at least one CVE EchelonGraph holds that is not rejected, each as tvn_records serves it.",
    ]) {
      assert.ok(pageBoundFindings("control", old).length > 0, `not caught: ${old}`);
    }
    assert.ok(pageBoundFindings("control", "which answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared JVN iPedia for it, from 2026-12-14.").length > 0, "a date beside the qualifier is not caught");
    assert.ok(pageBoundFindings("control", "and for a record naming no such CVE only where EchelonGraph has cleared JVN iPedia for it from 14 Dec 2026; which answers for a record naming at least one CVE EchelonGraph holds, only where EchelonGraph has cleared it from 14 December.").length > 0, "a written-out date is not caught");
    for (const now of [
      "which answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared that authority for it (for example KISA KNVD, whose grant allows it): no list, export or search row carries it.",
      "every TWCERT/CC TVN record EchelonGraph serves under the TVN id that names at least one CVE EchelonGraph holds that is not rejected (one naming no such CVE only where EchelonGraph has cleared TWCERT/CC for it), each as tvn_records serves it.",
    ]) {
      assert.deepEqual(pageBoundFindings("control", now), []);
    }
  });
});

for (const era of ERAS) {
  describe(`#3878 every vendor-advisory row carries EchelonGraph's own page; authority ids in their own shapes; an alert naming several CVEs [${era}]`, () => {
    let client;
    let tools;
    before(async () => {
      client = await connect({
        era,
        ...serverCommand(),
        env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "2000" },
        stderr: "ignore",
      });
      tools = Object.fromEntries((await client.listTools()).tools.map((t) => [t.name, t]));
    });
    after(() => client?.close());
    const call = (name, args) => client.callTool({ name, arguments: args });
    const valid = (name, res) => {
      const v = validator.getValidator(tools[name].outputSchema)(res.structuredContent);
      assert.ok(v.valid, `${name}: ${v.errorMessage}`);
    };
    const pages = (rows) => rows.map((r) => r.echelongraph_url);

    it("vendor_advisories_for_cve, search_vendor_advisories and cve_remediation: each row's echelongraph_url, as the site's route writes it; none for an id the route refuses (CONTROL)", async () => {
      for (const [name, args, rowsOf] of [
        ["vendor_advisories_for_cve", { cve_id: "CVE-2099-41001" }, (d) => d.advisories],
        ["search_vendor_advisories", {}, (d) => d.advisories],
        ["cve_remediation", { cve_id: "CVE-2099-41001" }, (d) => d.vendor_remediations],
      ]) {
        const res = await call(name, args);
        assert.notEqual(res.isError, true, `${name}: ${JSON.stringify(res.content).slice(0, 600)}`);
        valid(name, res);
        assert.deepEqual(pages(rowsOf(res.structuredContent.data)), ROW_PAGES, `${name}: the rows' pages`);
        assert.ok(JSON.stringify(tools[name].outputSchema).includes('"echelongraph_url"'), `${name}: the outputSchema does not declare echelongraph_url`);
      }
    });

    it("get_vendor_advisory: a vendor's advisory carries its page; an authority's record carries the page get_cve's record links", async () => {
      const res = await call("get_vendor_advisory", { vendor: "redhat", advisory_id: "RHSA-2099:1234" });
      assert.notEqual(res.isError, true, JSON.stringify(res.content).slice(0, 600));
      valid("get_vendor_advisory", res);
      assert.equal(res.structuredContent.data.echelongraph_url, ROW_PAGES[0]);
      // The same derivation as core-backend's: each authority record's page, as get_cve relays it.
      for (const [vendor, id, rec] of [...PAGES, ["twcert", "TVN-209911041", RECORDS.tvn_records[0]], ["jvn", "JVNDB-2099-000401", RECORDS.authority_records[0]]]) {
        const r = await call("get_vendor_advisory", { vendor, advisory_id: id });
        assert.notEqual(r.isError, true, `${vendor}/${id}: ${JSON.stringify(r.content).slice(0, 400)}`);
        valid("get_vendor_advisory", r);
        assert.equal(r.structuredContent.data.echelongraph_url, rec.echelongraph_url, `${vendor}/${id}: our page is not the one get_cve's record links`);
      }
    });

    it("get_vendor_advisory: a CERT.at key of 210 characters is asked for (core-backend and the site take 220); CONTROL: 221, or a JPCERT/CC id outside its shape, is refused unasked", async () => {
      assert.equal(LONG_CERT_KEY.length, 210);
      const before = asked.length;
      const res = await call("get_vendor_advisory", { vendor: "cert-at", advisory_id: LONG_CERT_KEY });
      assert.ok(asked.slice(before).includes(`/api/v1/public/vendor-advisories/cert-at/${encodeURIComponent(LONG_CERT_KEY)}`), "a 210-character CERT.at key was not asked for");
      assert.notEqual(res.structuredContent.state, "invalid_input", JSON.stringify(res.content).slice(0, 400));
      for (const [vendor, id] of [["cert-at", `2099/11/${"a".repeat(213)}`], ["jpcert", "AT990035"], ["jpcert", "at990035 x"], ["ncsc-kr", "BBSCTT0010718"], ["ncsc-kr", "bbsctt00107186"], ["ncsc-kr", "107186"]]) {
        const b = asked.length;
        const r = await call("get_vendor_advisory", { vendor, advisory_id: id });
        assert.equal(r.structuredContent.state, "invalid_input", `${vendor}/${id.slice(0, 40)}: ${JSON.stringify(r.content).slice(0, 300)}`);
        assert.equal(asked.length, b, `${vendor}/${id.slice(0, 40)} was asked for`);
      }
    });

    it("get_cve: a JPCERT/CC alert naming several CVEs is invalid_input listing them with the alert's credit, never 'Retry later'", async () => {
      const res = await call("get_cve", { cve_id: AMBIGUOUS_ALERT });
      assert.equal(res.isError, true);
      valid("get_cve", res);
      const sc = res.structuredContent;
      assert.equal(sc.state, "invalid_input");
      assert.deepEqual({ kind: sc.error.kind, status: sc.error.status }, { kind: "http", status: 300 });
      const text = textBlocks(res).join("\n");
      for (const w of ["CVE-2099-41001, CVE-2099-41004", "ALIAS_AMBIGUOUS", `${JPCERT}, 「${jpTitle}」, ${jpURL}`, "Call get_cve again with one of them by its CVE ID", "the same ID does not resolve on a retry"]) {
        assert.ok(text.includes(w), `the answer lost ${w}: ${text.slice(0, 600)}`);
      }
      assert.ok(!text.includes("Retry later"), "a 300 is answered as a failure to retry");
    });
  });
}

// ── 13. NCSC (Korea): no derivative works, through the text budget (#4054) ──
// A record past the text budget (a 40,000-character description, as no real CVE has, so step 4 reaches its levels
// that shorten strings), carrying a short NCSC-KR advisory, a long one, and a KNVD post whose summary is as long as the
// long advisory's text (the CONTROL: at the same level, its summary IS cut, "…").
// Its words share no run of 24 characters with the short advisory's text or the CONTROL's summary.
// #4054 review: the long advisory is past the budget on its own (step 4 keeps an NCSC-KR record whole while it fits,
// so a long one that fits is kept: the test below of a ~1,000-character record holds that), so it must leave whole.
const longNcscText = `${"□ 주요 내용\n\n\u00a0- 공개된 제품의 원격 명령 실행 결함에 대해 기관별 점검과 패치 적용을 요청\n\n\u00a0\n\n".repeat(520)}□ 상세 내용은 붙임 문서를 참고. 끝.`;
const longNcsc = {
  ...RECORDS.ncsc_kr_records[0], id: "BBSCTT00143551", text: longNcscText,
  echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/BBSCTT00143551",
};
// The CONTROL's summary: as long as the long advisory's text, none of its words (so a run of NCSC's text found in the
// cut is NCSC's).
const longKnvd = { ...RECORDS.kisa_knvd_records[0], summary: "아파치 제품에서 원격 코드 실행 결함이 확인됨. ".repeat(Math.ceil(longNcscText.length / 26)).slice(0, longNcscText.length) };
const HUGE = record("CVE-2099-41005", {
  description: "x".repeat(40_000),
  references: Array.from({ length: 300 }, (_, i) => ({ url: `https://example.com/ref/${i}`, source: "example", tags: ["Third Party Advisory"] })),
  ncsc_kr_records: [RECORDS.ncsc_kr_records[0], longNcsc],
  kisa_knvd_records: [longKnvd],
});
// get_vendor_advisory's record page of an advisory whose text alone is past the budget.
const hugeNcsc = { ...RECORDS.ncsc_kr_records[0], id: "BBSCTT00143552", text: "가".repeat(40_000), echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/BBSCTT00143552" };
Object.assign(ANSWERS, {
  "/api/v1/public/cves/CVE-2099-41005": HUGE,
  "/api/v1/public/vendor-advisories/ncsc-kr/BBSCTT00143552": recordPage("ncsc-kr", "BBSCTT00143552", hugeNcsc),
});

// #4054 review: a ~1,000-character advisory beside a 60,000-character description: the cut clips the description's
// string, and the advisory, which fits whole, is kept whole (through the first 3.2.9 build it left with the clipping).
const kText = `${"□ 개요\n\n\u00a0최근 취약점을 악용한 사이버공격이 발생, 보안 업데이트 적용을 권고\n\n\u00a0\n\n".repeat(22)}□ 세부내용은 첨부파일 참조. 끝.`;
const kNcsc = { ...RECORDS.ncsc_kr_records[0], id: "BBSCTT00200001", text: kText, echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/BBSCTT00200001" };
const tooBig = { ...RECORDS.ncsc_kr_records[0], id: "BBSCTT00200002", text: "가".repeat(31_000), echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/BBSCTT00200002" };
const FITS = record("CVE-2099-41006", { description: "x".repeat(60_000), ncsc_kr_records: [kNcsc] });
// #4054 review: an advisory whose title holds U+00A0 and ". " (as NCSC's titles may): the note never carries it.
const nbspTitle = "Citrix社\u00a0제품 보안업데이트 권고. 상세\u00a0\u00a0내용";
const nbspNcsc = { ...RECORDS.ncsc_kr_records[0], id: "BBSCTT00200003", title: nbspTitle, document_title: nbspTitle, credit: `${NCSC}, 「${nbspTitle}」, ${ncscURL}`, echelongraph_url: "https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/BBSCTT00200003" };
Object.assign(ANSWERS, {
  "/api/v1/public/cves/CVE-2099-41006": FITS,
  "/api/v1/public/vendor-advisories/ncsc-kr/BBSCTT00200003": recordPage("ncsc-kr", "BBSCTT00200003", nbspNcsc),
});

/** Whether `text` holds NCSC's string `s` whole (as JSON writes it) or none of it: no run of 24 of its characters. */
function wholeOrNone(text, s) {
  const j = JSON.stringify(s).slice(1, -1);
  if (text.includes(j)) return "whole";
  for (let i = 0; i + 24 <= j.length; i += 12) if (text.includes(j.slice(i, i + 24))) return `cut: "${j.slice(i, i + 24)}" is in it`;
  return "none";
}

describe("#4054 NCSC (Korea)'s records: whole or not at all, at every level of the text budget's cut", () => {
  let client;
  before(async () => {
    client = await connect({
      era: MODERN,
      ...serverCommand(),
      env: { ...process.env, ECHELONGRAPH_API_BASE: `http://127.0.0.1:${stub.address().port}`, ECHELONGRAPH_API_TIMEOUT_MS: "2000" },
      stderr: "ignore",
    });
  });
  after(() => client?.close());

  it("the step-4 cut itself (dist/textBudget.js): an NCSC-KR record kept exactly or left out whole, said; CONTROL: the same text under KNVD is cut", async () => {
    const { dataText, DATA_TEXT_BUDGET, wholeOrNothing } = await import(new URL("../dist/textBudget.js", import.meta.url).href);
    const cut = dataText(HUGE);
    assert.ok(cut.text.length <= DATA_TEXT_BUDGET, `the text is ${cut.text.length} characters`);
    const shown = JSON.parse(cut.text);
    // The cut reached the level that shortens strings: the KNVD summary (CONTROL) and the description end in "…".
    assert.ok(shown.kisa_knvd_records?.[0]?.summary?.endsWith("…") && shown.description.endsWith("…"), "CONTROL: the cut did not reach the level that shortens strings, so the check is vacuous");
    for (const r of shown.ncsc_kr_records ?? []) assert.ok([RECORDS.ncsc_kr_records[0], longNcsc].some((o) => JSON.stringify(o) === JSON.stringify(r)), `an NCSC-KR record was changed: ${JSON.stringify(r).slice(0, 200)}`);
    for (const t of [ncscText, longNcscText, ncscTitle]) {
      const w = wholeOrNone(cut.text, t);
      assert.ok(w === "whole" || w === "none", `NCSC's text is ${w}`);
    }
    assert.ok(!/NCSC[^"]*…/.test(cut.text), "a shortened string beside NCSC's credit");
    assert.match(cut.said, /NCSC \(Korea\)'s records are kept whole or left out whole, never cut, since NCSC's text is relayed whole or not at all: ncsc_kr_records keeps \d of its 2/);
    // The short one fits, so it is kept whole; the long one (past the budget alone) is left out whole, and named.
    assert.ok(JSON.stringify(longNcsc).length > DATA_TEXT_BUDGET, "CONTROL: the long advisory fits the budget");
    assert.deepEqual(shown.ncsc_kr_records, [RECORDS.ncsc_kr_records[0]], "the short advisory is not kept whole beside the cut");
    assert.ok(cut.said.includes("ncsc_kr_records keeps 1 of its 2 (BBSCTT00143551 does not fit whole)"), cut.said);
    assert.deepEqual(cut.capped?.ncsc_kr_records?.total, 2, JSON.stringify(cut.capped));
    // Every level, not only the last: each of step 4's levels leaves an NCSC-KR record whole or out.
    for (const n of [128, 64, 32, 16, 8, 4, 2, 1]) {
      const big = { ...HUGE, description: "x".repeat(29_000 - n * 50), references: HUGE.references.slice(0, n * 2) };
      const t = dataText(big).text;
      for (const s of [ncscText, longNcscText]) assert.ok(["whole", "none"].includes(wholeOrNone(t, s)), `at ${n}: NCSC's text is ${wholeOrNone(t, s)}`);
    }
    // get_vendor_advisory's record page: the record is the authority_record key's, kept whole or out whole.
    const page = dataText(recordPage("ncsc-kr", "BBSCTT00143552", hugeNcsc));
    assert.ok(page.text.length <= DATA_TEXT_BUDGET && !("authority_record" in JSON.parse(page.text)) && wholeOrNone(page.text, hugeNcsc.text) === "none", page.text.slice(0, 300));
    assert.match(page.said, /authority_record keeps 0 of its 1/);
    // CONTROL: the same record of another authority is cut inside, "…".
    const other = dataText(recordPage("knvd", "info-0123456789abcdef01234567", { ...hugeNcsc, authority: "kisa-knvd" }));
    assert.ok(JSON.parse(other.text).authority_record?.text?.endsWith("…"), "CONTROL: another authority's record is not cut inside, so the rule is not what keeps NCSC's whole");
    assert.ok(wholeOrNothing("ncsc_kr_records[]", {}) && wholeOrNothing("authority_record", { authority: "ncsc-kr" }) && !wholeOrNothing("authority_record", { authority: "kisa-knvd" }));
  });

  it("get_cve past the budget: content[0] holds each NCSC-KR record whole or none of it; the structured data never a part of one", async () => {
    const res = await client.callTool({ name: "get_cve", arguments: { cve_id: "CVE-2099-41005" } });
    assert.notEqual(res.isError, true, JSON.stringify(res.content).slice(0, 400));
    const [first, note] = textBlocks(res);
    assert.ok(first.length <= 30_000, `content[0] is ${first.length} characters`);
    for (const t of [ncscText, longNcscText]) assert.ok(["whole", "none"].includes(wholeOrNone(first, t)), `content[0]: NCSC's text is ${wholeOrNone(first, t)}`);
    assert.ok(note.includes("NCSC (Korea)'s records are kept whole or left out whole, never cut"), note.slice(0, 2000));
    // The structured data: cut by its own rule, which shortens no string: every NCSC-KR record it keeps is the API's.
    const data = res.structuredContent.data;
    for (const r of data.ncsc_kr_records ?? []) assert.ok([RECORDS.ncsc_kr_records[0], longNcsc].some((o) => JSON.stringify(o) === JSON.stringify(r)), "the structured data changed an NCSC-KR record");
    // With full: true, all of it, whole.
    const full = await client.callTool({ name: "get_cve", arguments: { cve_id: "CVE-2099-41005", full: true } });
    assert.deepEqual(full.structuredContent.data.ncsc_kr_records, [RECORDS.ncsc_kr_records[0], longNcsc]);
  });

  it("the cve:// resource past the budget: each NCSC-KR record whole or out, and its truncated names the list", async () => {
    const r = await client.readResource({ uri: "cve://CVE-2099-41005" });
    const text = r.contents[0].text;
    for (const t of [ncscText, longNcscText]) assert.ok(["whole", "none"].includes(wholeOrNone(text, t)), `cve://: NCSC's text is ${wholeOrNone(text, t)}`);
    const parsed = JSON.parse(text);
    assert.ok(parsed.data_truncated === true && parsed.truncated.ncsc_kr_records?.total === 2, JSON.stringify(parsed.truncated));
    for (const x of parsed.data.ncsc_kr_records ?? []) assert.ok([RECORDS.ncsc_kr_records[0], longNcsc].some((o) => JSON.stringify(o) === JSON.stringify(x)), "cve:// changed an NCSC-KR record");
  });

  it("get_vendor_advisory ncsc-kr past the budget: the record out of content[0] whole, never cut; structuredContent.data holds it whole", async () => {
    const res = await client.callTool({ name: "get_vendor_advisory", arguments: { vendor: "ncsc-kr", advisory_id: "BBSCTT00143552" } });
    assert.notEqual(res.isError, true, JSON.stringify(res.content).slice(0, 400));
    const [first, note] = textBlocks(res);
    assert.equal(wholeOrNone(first, hugeNcsc.text), "none");
    assert.ok(note.includes("authority_record keeps 0 of its 1 (BBSCTT00143552 does not fit whole)") && note.includes(`${NCSC}, ${ncscURL}.`) && !note.includes(ncscTitle), note.slice(0, 1200));
    assert.deepEqual(res.structuredContent.data.authority_record, hugeNcsc, "the structured data is not the record whole");
  });

  it("#4054 review: an NCSC-KR record that fits is kept whole beside a 60,000-character description the cut clips; only one that does not fit is left out, named", async () => {
    const { dataText, DATA_TEXT_BUDGET } = await import(new URL("../dist/textBudget.js", import.meta.url).href);
    assert.ok(kText.length >= 900 && kText.length <= 1_300, `CONTROL: the advisory's text is ${kText.length} characters`);
    const cut = dataText(FITS);
    const shown = JSON.parse(cut.text);
    assert.ok(cut.text.length <= DATA_TEXT_BUDGET, `the text is ${cut.text.length} characters`);
    // The level reached clips strings (the description ends in "…"), a level at which kText (past the clip) would be
    // changed: the record is kept whole all the same, since it fits.
    assert.ok(shown.description.endsWith("…") && shown.description.length < 1_000, "CONTROL: the cut did not reach the level that clips strings");
    assert.ok(/Every string in it longer than (\d+) characters/.test(cut.said) && kText.length > Number(cut.said.match(/longer than (\d+) characters/)[1]), "CONTROL: the advisory's text is not past the clip");
    assert.deepEqual(shown.ncsc_kr_records, [kNcsc], "the advisory that fits is not kept whole");
    assert.equal(wholeOrNone(cut.text, kText), "whole");
    assert.ok(!cut.said.includes("NCSC (Korea)'s records are kept whole or left out whole"), `a record is said to be left out: ${cut.said}`);
    // Two that fit and one that cannot (31,000 characters), in either order: each that fits kept whole, in order; the
    // one that does not, left out whole and named by its id.
    for (const list of [[kNcsc, tooBig, RECORDS.ncsc_kr_records[0]], [tooBig, kNcsc, RECORDS.ncsc_kr_records[0]]]) {
      const c = dataText({ ...FITS, ncsc_kr_records: list });
      const got = JSON.parse(c.text).ncsc_kr_records;
      assert.deepEqual(got, list.filter((r) => r !== tooBig), `the records kept: ${got.map((r) => r.id)}`);
      assert.equal(wholeOrNone(c.text, tooBig.text), "none");
      assert.ok(c.said.includes("ncsc_kr_records keeps 2 of its 3 (BBSCTT00200002 does not fit whole)"), c.said);
      assert.equal(c.capped?.ncsc_kr_records?.returned, 2);
    }
    // Through get_cve: content[0] holds the record whole beside the clipped description.
    const res = await client.callTool({ name: "get_cve", arguments: { cve_id: "CVE-2099-41006" } });
    assert.notEqual(res.isError, true, JSON.stringify(res.content).slice(0, 400));
    const [first] = textBlocks(res);
    assert.equal(wholeOrNone(first, kText), "whole", "get_cve's first text block does not hold the advisory whole");
  });

  it("#4054 review: get_vendor_advisory ncsc-kr's note names the advisory by its credit's attribution and link, never NCSC's title (sentences() folds U+00A0 and splits at '. ')", async () => {
    const res = await client.callTool({ name: "get_vendor_advisory", arguments: { vendor: "ncsc-kr", advisory_id: "BBSCTT00200003" } });
    assert.notEqual(res.isError, true, JSON.stringify(res.content).slice(0, 400));
    const sc = res.structuredContent;
    // NCSC's title is whole in the data.
    assert.deepEqual(sc.data.authority_record, nbspNcsc);
    assert.equal(sc.data.authority_record.title, nbspTitle);
    // The note and its sentences: the attribution and the link, NCSC's conditions, no word of the title.
    const [, note] = textBlocks(res);
    const notes = sc.notes.join(" ");
    for (const t of [note, notes]) {
      assert.ok(t.includes(`not a vendor advisory. ${NCSC}, ${ncscURL}.`) && t.includes(`The original: ${ncscURL}.`), t.slice(0, 900));
      assert.ok(t.includes(`NCSC (Korea)'s conditions for its materials: ${NCSC_CONDITIONS}.`), "the note does not state NCSC's conditions");
      for (const part of ["Citrix社", "제품 보안업데이트 권고", "상세", "「"]) assert.ok(!t.includes(part), `the note carries NCSC's title (${part}): ${t.slice(0, 900)}`);
    }
    // CONTROL: the note's sentences (sentences(), read from the file this package runs and run here as written:
    // importing dist/index.js would start a stdio server) would change the title: U+00A0 folded to a space, and split
    // at ". ". The source is read where it is (the monorepo), else the shipped dist/index.js (the npm tarball, which
    // ships no src/: the 3.2.9 dry run of 2026-12-06 refused on exactly that), so the control runs in both.
    const tsFile = join(MCP_ROOT, "src", "index.ts");
    const jsFile = join(MCP_ROOT, "dist", "index.js");
    const shipped = existsSync(tsFile) ? tsFile : jsFile;
    assert.ok(existsSync(shipped), `neither ${tsFile} nor ${jsFile} is here`);
    const src = readFileSync(shipped, "utf8");
    // #3375: sentences() no longer splits after "e.g." or "i.e."; the split this control runs is that one, word for word.
    const SPLIT = String.raw`.split(/(?<=[.!?])(?<!\b(?:e\.g|i\.e)\.)\s+/)`;
    assert.ok(
      /export const sentences = \(t(?:: string)?\)(?:: string\[\])? =>\s*t\s*\.replace\(\/\\s\+\/g, " "\)\s*\.trim\(\)\s*\.split\(/.test(src) && src.includes(SPLIT),
      `${shipped}'s sentences() is not the one this control runs`,
    );
    const sentences = (t) => t.replace(/\s+/g, " ").trim().split(/(?<=[.!?])(?<!\b(?:e\.g|i\.e)\.)\s+/).filter(Boolean);
    const folded = sentences(`${NCSC}, 「${nbspTitle}」, ${ncscURL}.`);
    assert.ok(folded.length > 1 && !folded.join(" ").includes(nbspTitle), "CONTROL: the title passes the note's sentences unchanged");
  });
});
