// What every client must hand the model whole (#2842): the server instructions and each tool
// description fit CLIENT_DESCRIPTION_CUT, and the sentences REQUIRED_IN_HEAD names sit inside it.
// test/tools.test.mjs ("client 2,048-character cut") holds both, for every tool tools/list serves:
// a description or the instructions grown past the cut, a required sentence moved past it or
// dropped, a head naming Shodan without SHODAN_OWNERSHIP, or a tool registered with no entry here
// fails it. A tool added later adds its entry here.
//
// The cut. Claude Code from v2.1.280 sent each MCP tool description and each server's instructions
// to the model cut at 2,048 characters, with "… [truncated]" appended:
//   - Claude Code docs, environment variables (code.claude.com/docs/en/env-vars, read 2026-10-05):
//     CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH, "Maximum length in characters of each MCP tool
//     description and each MCP server's instructions that Claude Code sends to the model (default:
//     2048)", v2.1.280 or later;
//   - anthropics/claude-code#87650 (closed, not planned): the minified constant Tpe=2048 gates the
//     cut in v2.1.234; /mcp shows the whole text while the model receives the cut one, and only the
//     instructions' cut is logged ("Server instructions truncated from X to 2048 chars").
//   - Re-read 2026-10-18: the same page now gives default limits of 4,096, and 16,384 for a tool
//     Claude Code loads through tool search, and v2.1.302's --debug log shows "Tool
//     "exposure_radar" description truncated from 11807 to 4096 chars" (2.6.8's description). The
//     budget stays 2,048: builds from v2.1.280 until that change cut there, and they are in use.
// The other clients looked at cut later or not at all: Cursor cuts tool descriptions at 6,500
// characters (Cursor staff, forum.cursor.com/t/147465); VS Code and Claude Desktop document no
// description cap (VS Code caps a tool's name at 64 characters and a request at 128 tools). So
// the shortest cut a client is known to make is the budget: text that fits it reaches every one of
// them whole. docs/tools.md ("The client cut") says the same for readers.
//
// Kept under src/ so marketing-site lib/mcpToolClaims.test.ts's resolver can fold the two Shodan
// sentences, which the descriptions and notes take from here.
export const CLIENT_DESCRIPTION_CUT = 2048;

export const SHODAN_ATTRIBUTION = "Exposure counts are derived from Shodan data.";
// Shodan's terms (https://static.shodan.io/legal/terms.html, read 2026-09-27) ask for two
// things: "You must attribute such usage to Shodan", and materials "referencing, including or
// otherwise based on Shodan information or materials, must clearly indicate Shodan's ownership
// and copyright in the applicable Shodan materials" (#2306). The attribution above does the
// first; this sentence, placed beside it wherever Shodan data is named, does the second.
export const SHODAN_OWNERSHIP = "Shodan data is owned by Shodan, which holds its copyright (© Shodan).";

// #3510: what the KEV-exposure radar's country is. kev_exposure_observations.country is Shodan's
// location.country_name for the service's IP address (core-backend kevexposure/poller.go
// shodanSearch): where Shodan geolocates the IP address, for example a cloud provider's data centre, so a
// Korean company's service in us-east-1 counts as United States. It is not a record of where the
// operator is, and the two can differ; they can also agree, so no text says the country is NOT the
// operator's (#3510 review, F1). Read as the operator's country it can be a wrong answer, and an
// insurer's book is keyed on legal jurisdiction. Every text that counts or ranks the radar's countries
// calls them hosting countries and carries this: cve_exposure's description, its note, its
// countries/top_countries field text, exposure_radar's kev_exposure note and field text, the README
// and docs/exposure-radar.md (test/tools.test.mjs "#3510").
export const HOSTING_COUNTRY = "Shodan's IP geolocation, not necessarily the operator's location";
// #3510 review (F6): exposed_databases' country is the same kind of value, the IP geolocation of the
// index a service was found through (core-backend exposeddb/poller.go: Shodan's location.country_name;
// leakix/client.go: LeakIX's geoip.country_name when Shodan query credits run low), so exposure_radar
// says so beside it rather than leave a client to infer the two radars' countries differ.
export const HOSTING_COUNTRY_DB =
  "the IP geolocation of the index it was found through (Shodan, or LeakIX when Shodan query credits run low), not necessarily the operator's location";

// Sentences the instructions must carry inside the cut: the licence condition, and the rules that
// keep a zero or a failure from reading as a finding.
export const REQUIRED_IN_INSTRUCTIONS: readonly string[] = [
  `${SHODAN_ATTRIBUTION} ${SHODAN_OWNERSHIP}`,
  "not_assessed means the answer holds no dated measurement of what was asked, so no count in it is presented as one.",
  "A zero is not a finding of no exposure where the answer holds no measurement for that CVE",
  "failed and invalid_input mean nothing was measured",
];

// Per tool, the sentences its description must carry inside the cut: attribution and ownership
// where it names Shodan data, the rule that keeps a 0 or a false from reading as a finding, the
// score_assessed rule, and what leaves the caller's machine.
export const REQUIRED_IN_HEAD: Readonly<Record<string, readonly string[]>> = {
  cve_summary: [
    "summary.none is not a severity rating of None",
    "provenance, never EchelonGraph's severity band",
    "they are withdrawn records, none of them a vulnerability",
    "they describe that instance, never the feed's size, intake, reliability or freshness",
  ],
  search_cves: [
    "echelongraph_score, echelongraph_severity and echelongraph_risk are EchelonGraph's score only when score_assessed is true.",
    "With score_assessed false the CVE is NOT YET SCORED, not scored 0",
    "patch_available false means no fix evidence is on record, which is not a finding that no fix exists.",
  ],
  get_cve: [
    "echelongraph_score, echelongraph_severity and echelongraph_risk are EchelonGraph's score only when score_assessed is true.",
    "With score_assessed false the CVE is NOT YET SCORED, not scored 0",
    "patch_available false means no fix evidence is on record, which is not a finding that no fix exists.",
    "which is not a finding that no product is affected",
    "CISA's own text relayed verbatim (kev_required_action, not EchelonGraph's advice",
  ],
  cve_exposure: [
    "exposure counts are derived from Shodan data.",
    SHODAN_OWNERSHIP,
    "for a CVE outside that set the note says NOT ASSESSED (exposure_state not_assessed), and its 0 is not a measurement.",
    // #3510: countries / top_countries are where Shodan geolocates each IP (kevexposure/store.go
    // CountryCount), which a reader would otherwise take for the operator's country.
    `by hosting country (${HOSTING_COUNTRY})`,
  ],
  exposure_radar: [
    "derived from Shodan data",
    SHODAN_OWNERSHIP,
    "(no Shodan data)",
    "its 0 is not one",
  ],
  kev_recent: ["catalog.catalog_count is CISA's own count"],
  epss_history: [
    "a day without a point is not a recorded value",
    "Between series_starts_at and complete_since the record misses changes, so a missing point there does not mean unchanged either",
  ],
  check_affected: [
    "a count of 0 there is not a finding of not affected",
    "never as safe",
    "travel in request headers, never in the URL",
  ],
  check_sbom: [
    "only they are sent to the API",
    "over the hosted endpoint (mcp.echelongraph.io) it is EchelonGraph's",
    "not_affected is the only clean verdict",
    "is refused, not truncated",
  ],
  // #2835: what leaves the caller's machine, the hosted endpoint's part, and the rules that keep
  // an entry not checked, or a refused go.sum, from reading as clean.
  scan_manifest: [
    "only the purls are sent to the API",
    "over the hosted endpoint (mcp.echelongraph.io) it is EchelonGraph's",
    "filenames and file contents are not sent on",
    "not_affected is the only clean verdict",
    "not_checked entries are not clean",
    "go.sum is refused",
  ],
  // #2841: the untested-source sentence, the not-a-zero rule and whose action CISA's is.
  cve_remediation: [
    "Every text is relayed as stated by its source; EchelonGraph has not tested it.",
    "An empty list or a remediation_state of none_in_source or not_parsed is not a finding that no fix exists.",
    "CISA's required_action is directed at US federal civilian agencies (under BOD 26-04, which replaced BOD 22-01 on 10 June 2026) and is not EchelonGraph's advice.",
  ],
  cve_intel: [
    "An empty exploits list is not evidence that no public exploit exists",
    "not the fix for every affected range",
  ],
  get_cwe: ["echelongraph_score is EchelonGraph's score only when score_assessed is true", "not that none exists"],
  vendor_advisories_for_cve: [
    "not that no vendor published one",
    "no advisory from a vendor is not a finding that it published none",
    "rejected_cve_ids: the CVE IDs it names whose CVE record was rejected (withdrawn) by its numbering authority, which are not active vulnerabilities",
    "cve_rejected is true when the CVE record of the CVE asked for was rejected",
  ],
  get_vendor_advisory: ["withdrawn (true: the vendor rescinded it", "which are not active vulnerabilities"],
  search_vendor_advisories: ["never exactly 1,000", "The query is sent in a request header, never in the URL.", "which are not active vulnerabilities"],
};

// #3138: sentences a tool's outputSchema must carry, by the path of the field in its success
// branch (a dot between an object and a field inside it, [] for each entry of a list).
// test/client-cut.mjs (e) holds every one to tools/list's outputSchema, with a control in
// tools.test.mjs. Through 3.0.0 patch_available's field text said true means "EchelonGraph holds
// evidence of a fix for the CVE, its sources named in patch_evidence", while #2861's rule never sets
// it back to false, so every withdrawal of evidence leaves true beside patch_evidence [] (hosted
// get_cve CVE-2026-1281, 2026-10-11: true, [], and remediation.fix_status none_confirmed), and an
// agent reading the field through its schema reported a fix on record where EchelonGraph held
// none. The sentence says what that pair means and which field is the current reading; it names a
// field, not a tool (test/description-policy.test.mjs: no schema text names another tool).
export const PATCH_AVAILABLE_WITHDRAWN =
  "true beside an empty patch_evidence means evidence of a fix once held has since been withdrawn (patch_available is never set back to false), and fix_status (remediation.fix_status in the CVE's record) is the current reading, not patch_available.";
// #3016: cve_exposure's three KEV flags. kev_listed is core-backend's deprecated alias of
// kev_seen_in_observations (kevexposure/store.go CVEExposure.KEVListed): bool_or over the radar's
// observation rows, so it is false for a CISA-KEV CVE the radar holds no service for, whatever the
// catalog says. Through 3.0.2 the outputSchema gave all three as booleans with no text, and hosted
// cve_exposure CVE-2024-3400 (PAN-OS, CISA-KEV) served kev_listed false beside kev_catalog_listed
// true (2026-10-10), so a client reading data alone could report a KEV CVE as not on KEV. The
// field stays (dropping it would break a reader, a major version); its text says what it is.
export const KEV_LISTED_DEPRECATED = "Deprecated: the same value as kev_seen_in_observations, kept for compatibility.";
export const KEV_OBSERVATION_FLAG = "It is the radar's observation flag, not CISA-KEV catalog status";
export const KEV_CATALOG_FLAG = "The CISA-KEV catalog flag:";
// #4414: LEGAL's sentence of 23 Dec 2026, word for word. The scorer (scoring/scorer.go ghsaConfidence)
// takes GitHub's entry as a second source beside the headline CVSS, also where GitHub copied the
// entry from NVD's feed unreviewed. It goes when the scorer stops counting such a copy.
export const SCORE_CONFIDENCE_COPIES =
  "It also counts entries that GitHub copied from NVD's feed without review, so for those CVEs it can be higher than it would be without the copy.";
// The label of the same comparison (scorer.go addCVSSAgreement), passed on inside score_factors: also LEGAL's yes
// of 23 Dec 2026, and it goes with the sentence above.
export const CVSS_AGREEMENT_COPIES =
  'cvss.agreement compares the CVSS scores EchelonGraph read. It also counts entries that GitHub copied from NVD\'s feed without review, so for those CVEs "unanimous" can mean one rating read twice.';
export const REQUIRED_IN_OUTPUT_SCHEMA: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>> = {
  get_cve: { "data.patch_available": [PATCH_AVAILABLE_WITHDRAWN], "data.score_confidence": [SCORE_CONFIDENCE_COPIES], "data.score_factors": [CVSS_AGREEMENT_COPIES] },
  search_cves: { "data.cves[].patch_available": [PATCH_AVAILABLE_WITHDRAWN], "data.cves[].score_confidence": [SCORE_CONFIDENCE_COPIES], "data.cves[].score_factors": [CVSS_AGREEMENT_COPIES] },
  cve_exposure: {
    "data.kev_listed": [KEV_LISTED_DEPRECATED, KEV_OBSERVATION_FLAG],
    "data.kev_seen_in_observations": [KEV_OBSERVATION_FLAG],
    "data.kev_catalog_listed": [KEV_CATALOG_FLAG],
    // #3510: the field text says which country, for a client that reads data alone.
    "data.countries": [HOSTING_COUNTRY],
    "data.top_countries": [HOSTING_COUNTRY],
  },
};
