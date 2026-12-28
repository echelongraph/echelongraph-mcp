// check_affected (#2716): "am I affected by product X at version Y?", answered by the same
// endpoint as echelongraph.io/am-i-affected, GET /api/v1/public/cves/match (core-backend
// internal/cve/handler.go MatchByProductPublic). Two lookup paths, chosen by the input:
//
//   cpe       {product, version}: the CPE matcher (matchByProductPublic). CVEs whose CPE
//             data (NVD's, or the CVE record's until NVD has its own) has this token and whose version range includes this version. It
//             matches the product token across vendors; each match names its CPE's vendor
//             (cpe_vendor) and whether that vendor was verified (vendor_unknown).
//   registry  {ecosystem, package, version}: the registry matcher (matchByPackage). The OSV
//             advisory records EchelonGraph holds for this package, each decided against this
//             version as affected, not affected, or undetermined, with the CVE record's CNA
//             statements read beside each for a language registry's package; and, since #3757, each
//             CVE no advisory record holds for such a package whose CVE record's CNA names it by
//             package URL, decided on that statement alone (match_method "cna package url",
//             core-backend cve/pkgmatch_cnapurl.go). A CNA statement alone never clears a package no
//             advisory record names.
//
// #1983: every typed value travels in a request header (X-EG-Product, X-EG-Version,
// X-EG-Ecosystem, X-EG-Package; handler.go MatchProductHeader..MatchPackageHeader), percent-
// encoded as the backend's publicMatchParam decodes it, and never in the URL: Cloud Run's request
// log and its trace spans record the URL and no request header. The backend answers a
// header-carried lookup with Cache-Control: private, no-store and varies on the four headers. The
// endpoint reads the CPE vendor from the query string only (handler.go matchByProductPublic), so
// this tool takes no vendor: sending one would put a typed value in the URL.
//
// The verdict is `assessed`, read BEFORE `count` (the endpoint's own contract): assessed false
// means the lookup did not evaluate this component, and count 0 then asserts nothing. So the
// envelope's state is measured only when the answer says assessed true; assessed false, or an
// answer without assessed, is not_assessed, and the note's first sentence after the head says so,
// with the reason. A 500/503 (advisory_lookup_failed) is a failure like any other non-2xx.
//
// The JSON is relayed verbatim as data (#1874): every match keeps kev_listed, ransomware,
// epss_score, effective_score, effective_severity and score_assessed as the API sent them.
import * as z from "zod";
import { CNA_PACKAGE_URL, DISPUTE_THIN, MATCH_METHOD_FIELD, UNDETERMINED_REASON_FIELD, blankUnreadableDisputes, disputedOf, disputesSentence, fixedInDisputeSchema, isDispute, unreadDisputesSentence, versionEvidenceSchema } from "../fixedInDispute.js";
import { creditForEcosystem, takeCredits } from "../advisoryCredit.js";
import { RELEASE_NOT_COVERED, RELEASE_NOT_COVERED_WHY, releaseCoverageSchema, releaseSaid } from "../releaseCoverage.js";
import type { McpServer } from "@modelcontextprotocol/server";
import { answering, FULL_ARG, GET_CVE_WHOLE, TEXT_BUDGET_DESCRIPTION, type DataCut, type TextCut } from "../textBudget.js";

// What this file needs from index.ts, passed in so it imports nothing from a module that starts
// the stdio server when loaded.
type Text = { type: "text"; text: string };
type ToolResult = { content: Text[]; structuredContent: Record<string, unknown>; isError?: boolean };
type Failure = { ok: false; kind: "network" | "timeout" | "http" | "not_json" | "not_object" | "unexpected_shape"; path: string; status?: number; detail: string };
type ApiResult = { ok: true; status: number; data: object } | Failure;
type Env = {
  state: "measured" | "not_assessed";
  measured_at: string | null;
  method: string | null;
  coverage: Record<string, unknown> | null;
  freshness: Record<string, unknown> | null;
  notes?: string[];
};
export type CheckAffectedKit = {
  api: (path: string, init?: { headers?: Record<string, string>; method?: string; body?: string }) => Promise<ApiResult>;
  succeeded: (data: object, note: string, env: Env, cut?: TextCut) => ToolResult;
  failed: (tool: string, f: Failure) => ToolResult;
  badInput: (tool: string, why: string) => ToolResult;
  crashed: (tool: string, e: unknown) => ToolResult;
  checked: (tool: string, schema: z.ZodType, r: ToolResult) => ToolResult;
  okHead: (tool: string, status?: number) => string;
  envelopeSchema: (o: { data: z.ZodType; coverage: z.ZodType | null; freshness: z.ZodType | null }) => z.ZodType;
  annotations: Record<string, boolean>;
};

const TOOL = "check_affected";
export const MATCH_PATH = "/api/v1/public/cves/match";
// handler.go, the four request headers the endpoint reads before the query string.
export const MATCH_HEADERS = { product: "X-EG-Product", version: "X-EG-Version", ecosystem: "X-EG-Ecosystem", package: "X-EG-Package" } as const;

const CPE_METHOD =
  "EchelonGraph's CPE matcher over its CVE corpus, the matcher behind echelongraph.io/am-i-affected and EchelonGraph's scanner: CVEs whose CPE data (NVD's, or the CVE record's until NVD adds its own) covers this version of this product token.";
// Round 11 (the round-10 verify's d5 F8): the method every registry answer carries names the CNA statements the API
// reads beside each advisory. #3767: since #3757 (core-backend cve/pkgmatch_cnapurl.go) it also decides, for a language
// registry's package, a CVE no advisory record holds for the package whose CVE record's CNA names it by package URL, on
// that statement alone, and a package only CNA records name is never assessed clean on them (MatchByPackage keeps
// package_not_in_advisory_corpus unless one calls the version affected). The registries are core-backend's
// registryEcosystems (cve/pkgmatch.go): npm, PyPI, Maven, Go, Packagist, NuGet, crates.io, RubyGems, Hex, Pub, SwiftURL
// and GitHub Actions; a CNA purl of a distro, CRAN, Hackage, CocoaPods, conda or Conan type names "another collection"
// (cve/pkgmatch_fixedin.go cnaPurlTypes). test/cna-purl-text.test.mjs holds the sentences.
// #4411: it says which ranges it reads, not which EchelonGraph holds: npm vite 7.3.7 was answered "0 CVEs match, a measured
// result" while GitHub's range for CVE-2026-140097, which holds it, was on record and on the CVE's page. True with
// core-backend's MATCH_GITHUB_RANGES off (OSV.dev publishes GitHub's reviewed advisories) and on.
export const REGISTRY_METHOD =
  "EchelonGraph's registry matcher, the matcher behind echelongraph.io/am-i-affected for a registry package. It decides this version, as affected, not affected or undetermined, on the advisory ranges it reads for this package in this ecosystem, from OSV.dev, which also carries GitHub's advisories; for a language registry's package (npm, PyPI, Maven and nine other registries; not a Linux distribution's, CRAN's or Hackage's) it reads the CVE record's CNA statements beside them, and decides a CVE that no advisory range it reads names the package for on its CNA's package URL statement alone (match_method cna package url). A package only CNA records name is never answered clean. It does not read every range EchelonGraph holds, and a new or corrected range can reach it later than its source published it.";
const NO_TIME = "measured_at is null: a match answer carries no observation time, and each matched CVE is a record of the CVE feed, polled from its sources on a schedule.";
const NO_FRESHNESS = "freshness is null: the match answer carries no time at which the feed's pollers last completed.";

// Why an answer says assessed false (core-backend cve/cpematch.go, cve/pkgmatch.go). One sentence
// each, worded so that none reads as a clean result.
// package_not_in_advisory_corpus's last clause, said only where no record of the package was read (advisories_considered
// 0 or absent): where CNA records were read, cnaNamedSentence says the name entered is the one they use instead.
const NAME_WORTH_CHECKING = "; the ecosystem and package name are worth checking.";
const REASONS: Record<string, string> = {
  product_not_in_cpe_corpus:
    "no CVE in the CPE corpus has this token as its CPE product, so the component was not located, not cleared; the CPE product token can differ from a package name (spring_boot, not spring-boot), and a registry package can be looked up by ecosystem and package instead.",
  package_not_cpe_nameable:
    "the CVEs the CPE corpus holds for this token describe it in a way the CPE lookup cannot decide for this asset (an npm package NVD records only for target_sw node.js is the common case), so a registry lookup by ecosystem and package is the one to use.",
  candidate_load_pending:
    "the product's candidate CVEs were still loading when this request's time ran out (degraded), so nothing was compared; the same lookup can be retried shortly.",
  candidate_window_truncated:
    "the product has more candidate CVEs than one lookup loads (candidates_capped), so the CVEs below the cut were never examined.",
  // #3767: since #3757 a CVE record's CNA may name the package by package URL where no advisory record does; the lookup
  // reads it, and still answers this reason unless a CNA statement calls the version affected.
  package_not_in_advisory_corpus:
    `this check read no advisory record for this package in this ecosystem, so the package was not cleared: a CVE record's CNA may name it by package URL, but a CNA statement alone never clears a package (such CVEs are counted in not_affected_count or listed in undetermined, never as a clean answer)${NAME_WORTH_CHECKING}`,
  no_decidable_advisory:
    "EchelonGraph holds advisories for this package, but none of its CVEs could be decided either way at this version (see undetermined: an advisory that could not be decided, the CVE record's own CNA statements that could not be read against it, or a CVE no advisory holds whose CNA statement for the package could not be decided).",
  advisory_lookup_failed: "the advisory lookup failed.",
  // #4469: the one reason that can stand beside matches. The note gives the API's own sentence (releaseSaid), and this one
  // only where an answer carries none.
  [RELEASE_NOT_COVERED]: RELEASE_NOT_COVERED_WHY,
};

// The reasons this version describes, and any other string, which the note names as one it does not.
const REASON = z.union([z.enum(Object.keys(REASONS) as [string, ...string[]]), z.string()]).describe("Why assessed is false; empty or absent when it is true.");
const opt = <T extends z.ZodType>(t: T) => t.nullable().optional();
const Match = z.looseObject({
  cve_id: opt(z.string()),
  description: opt(z.string()),
  severity: opt(z.string()).describe("NVD's own CVSS v3 band, as provenance: it can be NONE for a CVE NVD rated only under CVSS v2. Rank and display on effective_severity."),
  cvss_v3_score: opt(z.number()),
  cvss_v2_score: opt(z.number()),
  cvss_v4_score: opt(z.number()),
  kev_listed: opt(z.boolean()).describe("Listed in CISA-KEV: known to be exploited."),
  ransomware: opt(z.boolean()).describe("CISA-KEV records known use in ransomware campaigns."),
  epss_score: opt(z.number()).describe("EPSS exploitation probability, 0 to 1."),
  echelongraph_score: opt(z.number()).describe("EchelonGraph's 0-10 score: present only when score_assessed is true."),
  echelongraph_severity: opt(z.string()),
  effective_score: opt(z.number()).describe("The best real score held for the CVE (EchelonGraph's, else CVSS), the number the matches are ranked by."),
  effective_severity: opt(z.string()).describe("The band of effective_score; absent or empty when the CVE has no band at all (unrated, not harmless)."),
  score_assessed: opt(z.boolean()).describe("Whether EchelonGraph has scored the CVE. false: NOT YET SCORED, and echelongraph_score is withheld."),
  score_unassessed_reason: opt(z.string()),
  vendor_severity: opt(z.string()),
  matched_criteria: opt(z.string()),
  match_method: opt(z.string()).describe(MATCH_METHOD_FIELD),
  match_confidence: opt(z.number()),
  cpe_vendor: opt(z.string()).describe("The vendor the matched CPE names."),
  vendor_unknown: opt(z.boolean()).describe("true: the vendor was not verified, so the match is real but its attribution to your vendor is not."),
  match_reason: opt(z.string()),
  version_evidence: versionEvidenceSchema(),
  // #2834, #3074: registry matches only (core-backend cve/pkgmatch_fixedin.go registryFixFor).
  interval: opt(
    z.looseObject({ introduced: opt(z.string()), fixed: opt(z.string()), last_affected: opt(z.string()) }),
  ).describe(
    "Registry match: the affected interval that holds this version (fixed is exclusive, last_affected inclusive): the advisory's, or, where version_evidence is cna_affected_range, the CVE record's CNA range. Absent when no interval holds it.",
  ),
  fixed_in: opt(z.string()).describe(
    "Registry match: the lowest version above this one that no affected interval of the CVE's record for the package holds, always above it: the fixed bound of the interval that holds this version, moved past any overlapping interval that still holds that bound (fixed_in_detail then names it). null when no such version is on record (an interval on the way records no fix: it ends at last_affected, or has no end) or no interval holds the version, with fixed_in_reason saying which. Absent on a CPE match. Where fixed_in_dispute is set, the CVE record's CNA and the advisory disagree on the range that holds this version, and fixed_in follows the source its higher names (its note says how).",
  ),
  fixed_in_reason: opt(z.string()).describe("Why fixed_in is null; absent when fixed_in is a version."),
  fixed_in_detail: opt(z.string()).describe(
    "Set when fixed_in is not the fixed bound of the interval that holds this version: the overlapping intervals of the same record it moved past, which still hold that bound.",
  ),
  // #3391: the CVE's own record and the advisory disagree on this range (fixedInDispute.ts).
  fixed_in_dispute: fixedInDisputeSchema(),
  // #2834: CPE matches only (core-backend cve/cpematch.go ProductMatch): the matched CPE range's
  // own end, as its source states it, in its own field and never as fixed_in.
  cpe_version_end_excluding: opt(z.string()).describe(
    "CPE match: the matched CPE range's versionEndExcluding, the first version that range no longer holds. Not a fix, and never fixed_in: another range of the same CVE, or a vendor backport, can sit past it. Absent on a registry match, and where the range sets no such end.",
  ),
  cpe_version_end_including: opt(z.string()).describe(
    "CPE match: the matched CPE range's versionEndIncluding, the last version that range holds. Not a fix, and never fixed_in. Absent on a registry match, and where the range sets no such end.",
  ),
});
const Undetermined = z.looseObject({
  cve_id: opt(z.string()),
  package: opt(z.string()),
  ecosystem: opt(z.string()),
  reason: opt(z.string()).describe(UNDETERMINED_REASON_FIELD),
  detail: opt(z.string()),
});
const DATA = z.looseObject({
  product: opt(z.string()),
  version: opt(z.string()),
  vendor: opt(z.string()),
  ecosystem: opt(z.string()),
  ecosystem_recognised: opt(z.boolean()),
  package: opt(z.string()),
  assessed: opt(z.boolean()).describe("count depends on it. true: the lookup evaluated this component. false: it did not, or not in full (release_not_covered); any CVE listed then applies, and count 0 says nothing about whether this version is affected."),
  not_assessed_reason: opt(REASON),
  release_coverage: releaseCoverageSchema(),
  match_layer: opt(z.string()).describe("Which lookup path answered."),
  cve_ids: opt(z.array(z.string())),
  matches: opt(z.array(Match)),
  count: opt(z.number()),
  capped: opt(z.boolean()).describe("true: the match list stopped at its cap."),
  candidates_capped: opt(z.boolean()).describe("true: not every candidate CVE was loaded."),
  candidate_count: opt(z.number()),
  advisories_considered: opt(z.number()),
  excluded_count: opt(z.number()).describe("CPE candidates suppressed by the vendor or platform gate."),
  excluded: z.unknown().optional(),
  undetermined_count: opt(z.number()),
  undetermined: opt(z.array(Undetermined)),
  not_affected_count: opt(z.number()).describe("CVEs decided as not affecting this version: on the registry path one per CVE, however many of its advisory records are stored (advisories_considered counts those, and each CVE only its CNA names the package for once, decided or not); beside assessed false (package_not_in_advisory_corpus) the count is CNA records only, and is not a clean answer; with release_not_covered it is always 0."),
  degraded: opt(z.boolean()).describe("true: the lookup ran out of time."),
  undecidable_excluded_count: opt(z.number()),
  undecided_candidate_count: opt(z.number()),
  product_named_count: opt(z.number()),
  vendor_advisory_count: opt(z.number()),
});
const COVERAGE = z.strictObject({
  assessed: z.boolean().nullable().describe("The answer's assessed, first: null when the answer does not say."),
  not_assessed_reason: REASON.nullable(),
  lookup: z.enum(["cpe", "registry"]).describe("Which lookup path this call asked for."),
  match_layer: z.string().nullable(),
  count: z.number().nullable(),
  capped: z.boolean().nullable(),
  candidates_capped: z.boolean().nullable(),
  excluded_count: z.number().nullable(),
  undetermined_count: z.number().nullable(),
  not_affected_count: z.number().nullable(),
  degraded: z.boolean().nullable(),
});

// Constant strings, so marketing-site lib/mcpToolClaims.test.ts can fold them should it read
// this file. #3767: the registry path names the CVEs only the CVE record's CNA names by purl (#3757); to stay within
// #2924's 100 characters under the 2,048 cut (1,948 with it), "include that product at that version" reads "include it
// at that version", the vendor clause "verified or not", the score_assessed clause "echelongraph_score withheld", and
// an undecidable advisory "A CVE undecidable" (a CNA-only CVE is reported so too). Every claim is kept.
export const CHECK_AFFECTED_TITLE = "Am I affected? (product or package at a version)";
export const CHECK_AFFECTED_DESCRIPTION =
  "Whether a product or package at a version is affected by known CVEs. The CPE path takes product (an NVD CPE product token: nginx) and version, and returns the CVEs whose CPE data (the CVE record's until NVD adds its own) covers that version; each match names its CPE's vendor (cpe_vendor), verified or not (vendor_unknown). The registry path takes ecosystem (OSV names: npm, PyPI), package and version, and decides each CVE as affected, not affected or undetermined on the ranges it reads from OSV.dev, which also carries GitHub's advisories, or, where none names the package, its CNA's purl statement; 0 matches is no proof of safety. assessed false (not_assessed_reason says why) is never clean: a count of 0 there is not a finding of not affected; an ended Linux release's CVEs apply. On the registry path a CVE undecidable at this version is reported as undetermined (undetermined_count), never as safe; the CPE path can't order a distribution's version; the registry path orders Debian's and Alpine's. Each match carries kev_listed, ransomware, epss_score, effective_score, effective_severity and score_assessed (false: not yet scored). A registry match also carries interval, the affected interval holding it, and fixed_in, the lowest unaffected version above it, or null with fixed_in_reason; a CPE match has none. Inputs travel in request headers, never in the URL." +
  " " +
  TEXT_BUDGET_DESCRIPTION +
  " Cut, the excluded and undetermined samples keep their first 10 entries, each its cve_id and reason, cve_ids keeps its first 10, and each match keeps cve_id, kev_listed, ransomware, epss_score, effective_score, score_assessed and fixed_in at least. Every CPE match stays in the text; near the cap, a registry list's last matches can leave it, and the note says how many.";

export const CHECK_AFFECTED_INPUT = z.object({
  product: z.string().optional().describe("CPE path: the NVD CPE product token, such as openssl, nginx or linux_kernel. Leave out for the registry path."),
  ecosystem: z.string().optional().describe("Registry path: the package's ecosystem, such as npm, PyPI or Maven. Give with package, not with product."),
  package: z.string().optional().describe("Registry path: the package name in that ecosystem, such as lodash."),
  version: z.string().describe("The version to check, such as 3.0.0."),
  full: FULL_ARG,
});
type Args = z.infer<typeof CHECK_AFFECTED_INPUT>;

const field = (o: unknown, k: string): unknown => (o !== null && typeof o === "object" ? (o as Record<string, unknown>)[k] : undefined);
const num = (o: unknown, k: string): number | null => {
  const v = field(o, k);
  return typeof v === "number" && Number.isFinite(v) ? v : null;
};
const bool = (o: unknown, k: string): boolean | null => {
  const v = field(o, k);
  return typeof v === "boolean" ? v : null;
};
const str = (o: unknown, k: string): string | null => {
  const v = field(o, k);
  return typeof v === "string" && v ? v : null;
};
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

// The sentences about the matches themselves: how many are KEV-listed, and which are not scored.
function matchesNote(matches: unknown[]): string {
  const kev = matches.filter((m) => field(m, "kev_listed") === true).length;
  const ransomware = matches.filter((m) => field(m, "ransomware") === true).length;
  const unscored = matches.filter((m) => field(m, "score_assessed") === false).map((m, i) => str(m, "cve_id") ?? `matches[${i}]`);
  const unverified = matches.filter((m) => field(m, "vendor_unknown") === true).length;
  let out = "";
  if (unverified > 0) {
    out += ` ${unverified === matches.length ? "Every match has" : `${plural(unverified, "match has", "matches have")}`} vendor_unknown true: matched on the product name, so the vendor its CPE names (cpe_vendor) is not verified to be the one you run.`;
  }
  if (kev > 0) out += ` ${plural(kev, "of them is", "of them are")} listed in CISA-KEV (kev_listed)${ransomware > 0 ? `, ${ransomware} with known ransomware use` : ""}.`;
  if (unscored.length > 0) {
    const shown = unscored.slice(0, 10).join(", ");
    out += ` NOT YET SCORED (score_assessed: false): ${shown}${unscored.length > 10 ? ` and ${unscored.length - 10} more` : ""}; EchelonGraph has not scored ${unscored.length === 1 ? "it" : "them"}, so an effective_score of zero or an empty effective_severity there means unrated, not harmless.`;
  }
  return out;
}

// #3767 (the review's S4): package_not_in_advisory_corpus beside advisories_considered above 0. No advisory record names
// the package, so every row read is a CVE record's CNA statement naming it by package URL, one per CVE (#3757): the name
// entered is the one those records use, and the package is still not cleared. #3840: it never says none calls the version
// affected or that the name is not in doubt. An undetermined row can still carry a statement that calls the version affected
// (cna_range_conflict, core-backend cve/pkgmatch_cnapurl.go), and a CNA can mistype a purl; "none of them was decided to
// affect this version" holds in both cases. Production's Maven org.apache.tomee:openejb-http 11.0.0 (2026-11-11):
// advisories_considered 7, not_affected_count 7.
export function cnaNamedSentence(n: number): string {
  return n === 1
    ? ` 1 CVE record's CNA names this package by package URL (advisories_considered 1), so the name you entered is the one that CVE record uses; it was not decided to affect this version, and a CNA statement alone never clears it.`
    : ` ${n} CVE records' CNAs name this package by package URL (advisories_considered ${n}), so the name you entered is the one those CVE records use; none of them was decided to affect this version, and a CNA statement alone never clears it.`;
}

// #3767: the matches only the CVE record's CNA makes (match_method "cna package url", core-backend
// cve/pkgmatch_cnapurl.go, #3757): no OSV advisory record names the package for those CVEs, so the CNA is their only
// source, and the note says which they are. "OSV", not "EchelonGraph holds": a GitHub advisory with no affected package
// can be held for the same CVE (GHSA-cm78-x5pp-rjx2 for CVE-2026-124494), and cve_remediation lists it.
export function cnaOnlyNote(matches: unknown[]): string {
  const ids = matches.flatMap((m, i) => (field(m, "match_method") === CNA_PACKAGE_URL ? [str(m, "cve_id") ?? `matches[${i}]`] : []));
  if (ids.length === 0) return "";
  const shown = `${ids.slice(0, 10).join(", ")}${ids.length > 10 ? ` and ${ids.length - 10} more` : ""}`;
  const which = ids.length === matches.length ? (ids.length === 1 ? "The match is" : "Every match is") : plural(ids.length, "match is", "matches are");
  return ` ${which} on the CVE record's CNA statement alone (match_method cna package url: ${shown}): no advisory range this check read names this package for ${ids.length === 1 ? "that CVE" : "those CVEs"}.`;
}

// #2834: what the registry matches say about a fix. fixed_in is the first version above this one
// that no affected interval of the match's record holds (core-backend cve/pkgmatch_fixedin.go):
// the fixed bound of the interval that holds this version, moved past any overlapping interval
// that still holds it (#3074), so it is per match: an advisory with several branches (Log4Shell:
// 2.3.1, 2.12.2, 2.15.0) names the one for this version. The record is every advisory row stored for
// the CVE and the package (#3137), so a null can come from another row of the CVE: no fix recorded,
// or one that row may still hold affected, or versions that could not be ordered.
// #3391, #3381's review: on a match whose records disagree (fixed_in_dispute), fixed_in follows the source the dispute's
// higher names, which may be the CNA's, so the advisory's account of fixed_in is said only of the others, and the
// disputed ones are pointed at the API's own note (disputesSentence, quoted after this). Unchanged where none is
// disputed. #3381's round-4 review: a match is disputed where it carries the object, with a note or without.
function fixedInNote(matches: unknown[]): string {
  const registry = matches.filter((m) => m !== null && typeof m === "object" && "fixed_in" in (m as object));
  if (registry.length === 0) return "";
  const fixed = registry.filter((m) => typeof field(m, "fixed_in") === "string").length;
  const none = registry.length - fixed;
  const set = fixed === registry.length ? `set on every match` : `set on ${fixed} of ${registry.length} matches`;
  const disputed = registry.filter((m) => isDispute(field(m, "fixed_in_dispute"))).length;
  if (disputed === 0) {
    return ` fixed_in, the first version above this one that no affected interval of the CVE's record holds: ${set}${none > 0 ? `; null on ${none}, where the CVE's records show no version above this one to be unaffected (fixed_in_reason says why; it is not a finding that no fix exists)` : ""}.`;
  }
  const plain = registry.length - disputed;
  return ` fixed_in: ${set}${none > 0 ? `; null on ${none} (fixed_in_reason says why; it is not a finding that no fix exists)` : ""}.${plain > 0 ? ` On ${plain === 1 ? "the match" : `the ${plain} matches`} without fixed_in_dispute it is the first version above this one that no affected interval of the CVE's record holds.` : ""} On ${disputed === 1 ? "the match" : `the ${disputed} matches`} with fixed_in_dispute it follows the source the dispute's higher names.`;
}

// #2783: a production match is about 2,100 characters as pretty JSON, most of it the CVE's
// description and match_reason, so openssl 3.0.0 (71 matches) was 156,058 characters of text and
// linux_kernel 5.10.0 (200, the API's cap) 364,408. Past DATA_TEXT_BUDGET each match in the first
// text block keeps its scores, flags, vendor attribution and match_reason (for a registry match,
// the advisory interval its version falls inside: "[A, B)" names that interval's fixed bound B, "[A, B]" the
// last affected one, #2830) with the
// description cut to 200 characters; then the same without the description; then only the fields
// the description promises; then, for a list at the cap, without cpe_vendor and vendor_unknown;
// and last without effective_severity, the band of effective_score. kev_listed, ransomware,
// epss_score, effective_score and score_assessed stay in every level (#2799): the am_i_affected
// prompt asks for each match's ransomware and epss_score, and through 2.6.3 the last level left
// them out of every match of a list at the cap (hosted linux_kernel 5.10.0, 200 matches, 1 with
// known ransomware use, named nowhere in the text). 200 matches with effective_severity beside
// them are 33,240 characters, past the budget alone, so the band goes first. The lists beside the
// matches, the excluded sample (up to 50 CPE candidates the vendor or platform gate suppressed,
// each with a sentence of detail, 13,861 characters for flash_player 10.0.0) and the undetermined
// sample (up to 50), keep their first 10 entries, each its cve_id and reason, once the first level
// does not fit with them whole, before any match field that level keeps goes (50 of them beside
// 200 matches left the last level 120 characters past the budget for flash_player 10.0.0, and
// 1,071 for a registry answer at the cap with 50 undetermined); and the registry path's cve_ids,
// which is each match's cve_id in the order of matches (core-backend cve/handler.go), keeps its
// first 10, so that every CPE match stays in the text, 200 at the cap: this tool has no page to
// read more from. A registry list at the cap does not fit even so (#2834): fixed_in, which every
// level keeps, costs about 20 characters a match, and the last level's rows alone, 200 of them at
// about 155 characters each, are some 31,000 characters, past the budget before anything beside
// them. At 200 django matches carrying fixed_in, fixed_in_reason and interval, beside 50
// undetermined, the text keeps 185 (29,863 characters, 2026-10-05), and the last 15 in order, the
// lowest ranked, are in structuredContent.data only; the description says so, and the note names
// how many. No field of the last level can go: the description and the am_i_affected prompt read
// each of them per match. excluded_count and undetermined_count count every entry.
// structuredContent.data keeps every list whole.
export const CHECK_AFFECTED_TEXT: TextCut = {
  rows: "matches",
  levels: [
    {
      keep: [
        "cve_id", "severity", "cvss_v3_score", "description", "kev_listed", "ransomware", "epss_score", "echelongraph_score", "echelongraph_severity", "effective_score", "effective_severity",
        "score_assessed", "score_unassessed_reason", "matched_criteria", "cpe_vendor", "vendor_unknown", "match_confidence", "match_reason", "version_evidence", "fixed_in",
        "fixed_in_reason", "fixed_in_detail", "fixed_in_dispute", "cpe_version_end_excluding", "cpe_version_end_including",
      ],
      clip: 200,
    },
    {
      keep: [
        "cve_id", "severity", "cvss_v3_score", "kev_listed", "ransomware", "epss_score", "echelongraph_score", "effective_score", "effective_severity", "score_assessed", "matched_criteria",
        "cpe_vendor", "vendor_unknown", "match_reason", "fixed_in", "fixed_in_dispute",
      ],
      clip: 200,
    },
    {
      keep: [
        "cve_id", "severity", "cvss_v3_score", "kev_listed", "ransomware", "epss_score", "echelongraph_score", "effective_score", "effective_severity", "score_assessed", "matched_criteria",
        "cpe_vendor", "vendor_unknown", "fixed_in", "fixed_in_dispute",
      ],
      clip: 100,
    },
    { keep: ["cve_id", "kev_listed", "ransomware", "epss_score", "effective_score", "effective_severity", "score_assessed", "cpe_vendor", "vendor_unknown", "fixed_in", "fixed_in_dispute"], clip: 100 },
    { keep: ["cve_id", "kev_listed", "ransomware", "epss_score", "effective_score", "effective_severity", "score_assessed", "fixed_in", "fixed_in_dispute"], clip: 100 },
    { keep: ["cve_id", "kev_listed", "ransomware", "epss_score", "effective_score", "score_assessed", "fixed_in", "fixed_in_dispute"], clip: 100 },
  ],
  sides: [
    { list: "cve_ids", cap: 10, said: () => "cve_ids lists each match's cve_id, in the order of matches." },
    { list: "excluded", keep: ["cve_id", "reason"], clip: 100, cap: 10 },
    { list: "undetermined", keep: ["cve_id", "reason"], clip: 100, cap: 10 },
  ],
  // #2899: the matches that leave the text near the cap are the last in rank order (effective_score),
  // so through 3.0.2 a KEV-listed or ransomware match ranked low was in structuredContent.data only,
  // and the note said how many left, not that one of them is exploited. Now every match whose
  // kev_listed or ransomware is true stays while any other match is in the text, and should one
  // still have to leave (every other already out), the note names each by its cve_id.
  leaveOutLast: { fields: ["kev_listed", "ransomware"], name: "cve_id", why: "known exploited, per CISA-KEV" },
  whole: `${GET_CVE_WHOLE}, and cve_intel a CVE's affected packages and fixed versions.`,
};

// #3013: the structured result's cut. A production match is about 1,650 characters of compact JSON
// (its description, matched criteria and match reason), so openssl 3.0.0's 71 matches were 147,564
// characters of structured result and linux_kernel 5.10.0's 200 (the API's cap) 331,682. As in the
// text, the samples beside the matches go first (excluded and undetermined, each to at most the same
// number of its first entries; excluded_count and undetermined_count count every entry), then the
// matches, and cve_ids, each match's cve_id in order, last: it names every match in a few thousand
// characters. Before any match leaves, every match is thinned (most of a match is its description,
// about 1,400 characters for openssl, which get_cve returns): first to its scores, flags, the
// criteria it matched and fixed_in, then to the fields this tool's description says a match keeps
// at least, with fixed_in_reason. Only then do matches leave from the end (the lowest ranked).
export const CHECK_AFFECTED_DATA: DataCut = {
  steps: [
    { lists: ["excluded", "undetermined"] },
    {
      lists: ["matches"],
      thin: [
        [
          "cve_id", "severity", "cvss_v3_score", "kev_listed", "ransomware", "epss_score", "echelongraph_score", "echelongraph_severity", "effective_score", "effective_severity", "score_assessed",
          "score_unassessed_reason", "matched_criteria", "cpe_vendor", "vendor_unknown", "match_confidence", "version_evidence", "fixed_in", "fixed_in_reason",
          "fixed_in_dispute", "cpe_version_end_excluding", "cpe_version_end_including",
        ],
        ["cve_id", "kev_listed", "ransomware", "epss_score", "effective_score", "score_assessed", "fixed_in", "fixed_in_reason", "fixed_in_dispute"],
        // Round 11 (the round-10 verify's d5 F6): taken only where not even the level above fits every match: each
        // dispute keeps every field but its note (whole in the richer levels, clipped in the note), so an over-long
        // note cannot make the cut drop every match, the undisputed ones with it.
        ["cve_id", "kev_listed", "ransomware", "epss_score", "effective_score", "score_assessed", "fixed_in", "fixed_in_reason", ["fixed_in_dispute", DISPUTE_THIN]],
      ],
      // Where not even that level keeps every match, matches leave at the level above it, each dispute whole, as
      // through round 10: the note-less level is for keeping every match, never for keeping more of them.
      leaveAt: { level: 1, cap: Number.POSITIVE_INFINITY },
    },
    { lists: ["cve_ids"] },
  ],
};

async function checkAffected(kit: CheckAffectedKit, a: Args): Promise<ToolResult> {
  const product = (a.product ?? "").trim();
  const ecosystem = (a.ecosystem ?? "").trim();
  const pkg = (a.package ?? "").trim();
  const version = (a.version ?? "").trim();
  if (product && (ecosystem || pkg)) return kit.badInput(TOOL, "give product (the CPE path) or ecosystem and package (the registry path), not both");
  if (!product && !ecosystem && !pkg) return kit.badInput(TOOL, "product, or ecosystem and package, is required");
  if (!product && !ecosystem) return kit.badInput(TOOL, "ecosystem is required with package");
  if (!product && !pkg) return kit.badInput(TOOL, "package is required with ecosystem");
  if (!version) return kit.badInput(TOOL, "version is required");
  const lookup: "cpe" | "registry" = product ? "cpe" : "registry";
  // #1983: percent-encoded, as the backend's publicMatchParam decodes it (url.PathUnescape), so
  // any value is a legal header and a literal + survives.
  const enc = encodeURIComponent;
  const headers: Record<string, string> =
    lookup === "cpe"
      ? { [MATCH_HEADERS.product]: enc(product), [MATCH_HEADERS.version]: enc(version) }
      : { [MATCH_HEADERS.ecosystem]: enc(ecosystem), [MATCH_HEADERS.package]: enc(pkg), [MATCH_HEADERS.version]: enc(version) };
  try {
    const r = await kit.api(MATCH_PATH, { headers });
    if (!r.ok) return kit.failed(TOOL, r);
    const d = r.data;
    const unreadDisputes = blankUnreadableDisputes(d);
    const assessed = bool(d, "assessed");
    const reason = str(d, "not_assessed_reason");
    const matches = Array.isArray(field(d, "matches")) ? (field(d, "matches") as unknown[]) : [];
    const count = num(d, "count") ?? (Array.isArray(field(d, "matches")) ? matches.length : null);
    const capped = bool(d, "capped");
    const candidatesCapped = bool(d, "candidates_capped");
    const undetermined = num(d, "undetermined_count");
    const notAffected = num(d, "not_affected_count");
    const considered = num(d, "advisories_considered");
    const excluded = num(d, "excluded_count");
    const degraded = bool(d, "degraded");
    const layer = str(d, "match_layer");
    const what = lookup === "cpe" ? `product ${product} at version ${version}` : `${ecosystem} package ${pkg} at version ${version}`;

    // assessed, first.
    let note = kit.okHead(TOOL, r.status);
    if (assessed === true) {
      note += ` (state: measured) assessed: true, so the lookup evaluated ${what}.`;
    } else if (assessed === false && reason === RELEASE_NOT_COVERED) {
      // #4469: "A count of 0 here does not mean ..." below is for a lookup that looked at nothing; here CVEs may be listed.
      note += ` (state: not_assessed) NOT ASSESSED: assessed is false for ${what} (not_assessed_reason ${reason}): ${releaseSaid(d, count, considered)}`;
    } else if (assessed === false) {
      const cnaNamed = reason === "package_not_in_advisory_corpus" && considered !== null && considered > 0;
      const known = reason === null ? undefined : REASONS[reason];
      const why =
        reason === null
          ? "the answer gives no not_assessed_reason."
          : known === undefined
            ? `the answer gives not_assessed_reason ${reason}, which this version of the server does not describe.`
            : cnaNamed
              ? `${known.slice(0, -NAME_WORTH_CHECKING.length)}.${cnaNamedSentence(considered)}`
              : known;
      note += ` (state: not_assessed) NOT ASSESSED: assessed is false for ${what}${reason === null ? "" : ` (not_assessed_reason ${reason})`}: ${why} A count of 0 here does not mean this version is not affected: do not report it as unaffected or clean.`;
    } else {
      note += ` (state: not_assessed) The answer carries no assessed field (an API older than it sends none), so it does not say whether ${what} was evaluated, and a count of 0 here does not mean this version is not affected.`;
    }
    if (count !== null && count > 0) {
      note += ` AFFECTED: ${plural(count, "CVE matches", "CVEs match")} this version${capped === true ? " (capped: true, so the list stopped at its cap and more may match)" : ""}.${matchesNote(matches)}${cnaOnlyNote(matches)}${fixedInNote(matches)}${disputesSentence(disputedOf(matches))}${unreadDisputesSentence(unreadDisputes)}`;
    } else if (count === 0 && assessed === true) {
      note += ` 0 CVEs match this version in the records this check read; the lookup did not fail. That is not proof that the version is safe: the check does not read every range EchelonGraph holds, and a new or corrected range can reach it later than its source published it. For a CVE you have in mind, get_cve's affected_ranges gives the versions its own record names.`;
      if (lookup === "registry" && notAffected !== null) note += ` ${plural(notAffected, "CVE was", "CVEs were")} decided not to affect this version (not_affected_count, one per CVE however many of its records are stored), and only those are cleared; a CVE no advisory record names the package for counts here where its CNA's purl statement calls this version unaffected, on that statement alone, and cve_remediation answers that CVE not_assessed.`;
    }
    // #3767: on the registry path a CVE is undetermined from an advisory record or, since #3757, from the CVE record's
    // CNA statement naming the package by package URL; on the CPE path (#3151) from a CPE range the version has no
    // order against.
    if (undetermined !== null && undetermined > 0) {
      const whose =
        lookup === "registry"
          ? "whose advisory records name this package, or whose CVE record's CNA names it by package URL,"
          : "whose CPE data names this product";
      note += ` UNDETERMINED: ${plural(undetermined, "CVE", "CVEs")} ${whose} could not be decided at this version (undetermined_count, one per CVE, listed in undetermined): report ${undetermined === 1 ? "it" : "them"} as undetermined, never as safe.`;
    }
    if (candidatesCapped === true && reason !== "candidate_window_truncated") note += " candidates_capped is true: not every candidate CVE was loaded, so more CVEs may match than the answer lists.";
    if (excluded !== null && excluded > 0) note += ` ${plural(excluded, "candidate CVE was", "candidate CVEs were")} suppressed by the vendor or platform gate (excluded_count, listed in excluded).`;
    if (degraded === true) note += " degraded is true: the lookup ran out of time before it finished, so this answer is incomplete.";

    return kit.succeeded(d, note, {
      state: assessed === true ? "measured" : "not_assessed",
      measured_at: null,
      method: (layer ?? lookup) === "registry" ? REGISTRY_METHOD : CPE_METHOD,
      coverage: {
        assessed,
        not_assessed_reason: reason,
        lookup,
        match_layer: layer,
        count,
        capped,
        candidates_capped: candidatesCapped,
        excluded_count: excluded,
        undetermined_count: undetermined,
        not_affected_count: notAffected,
        degraded,
      },
      freshness: null,
      // #4411: the credit, by the ecosystem the API answered for (its canonical name), else the one asked for.
      notes: [NO_TIME, NO_FRESHNESS, ...((layer ?? lookup) === "registry" ? takeCredits(d, [creditForEcosystem(str(d, "ecosystem") || ecosystem)]) : [])],
    }, CHECK_AFFECTED_TEXT);
  } catch (e) {
    return kit.crashed(TOOL, e);
  }
}

// One output schema per process, not per request (3.0.2; index.ts envelopeSchema says why).
const OUTPUTS = new WeakMap<object, z.ZodType>();
export function registerCheckAffected(server: McpServer, kit: CheckAffectedKit): void {
  const output = OUTPUTS.get(kit.envelopeSchema) ?? kit.envelopeSchema({ data: DATA, coverage: COVERAGE, freshness: null });
  OUTPUTS.set(kit.envelopeSchema, output);
  server.registerTool(
    TOOL,
    {
      title: CHECK_AFFECTED_TITLE,
      description: CHECK_AFFECTED_DESCRIPTION,
      inputSchema: CHECK_AFFECTED_INPUT,
      outputSchema: output,
      annotations: kit.annotations,
    },
    async (a: Args) => kit.checked(TOOL, output, await answering(a.full, CHECK_AFFECTED_DATA, () => checkAffected(kit, a))),
  );
}
