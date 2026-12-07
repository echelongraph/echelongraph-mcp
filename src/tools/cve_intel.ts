// cve_intel (#2720): what weakness a CVE is, whether public exploit code for it is on record,
// and which packages and versions it affects and fixes — from GET
// /api/v1/public/cves/:id/enrichment (core-backend cve/handler_enrichment.go).
//
// Not /blast-radius: that GET can trigger a live OSV fetch and a database upsert
// (core-backend cve/handler.go GetBlastRadius), and this server makes no request but a read.
//
// The relay is a cut, like exposure_radar's. /enrichment also serves vendor_advisories, patches,
// ai (generated summaries), trending, historical_incidents and, while each is on, source_timeline and
// enrichment_quality;
// this tool relays only the sections it can label — cwes, exploits with their counts,
// affected_packages, fixed_versions and timeline — and the note names what it left out. Within
// those, nothing is rewritten: each relayed section is the API's own value, except timeline, cut
// to its TIMELINE_RELAYED newest rows (the API's are newest first) with the cut in coverage.
//
// An empty section is not "none" unless the answer says it was read. /enrichment fills a section
// that failed or ran out of its time budget with its empty value. Since #2720 it names each such
// section in failed_sections; this tool then leaves that section out of data and says so. An
// answer without failed_sections (an API older than #2720) cannot tell an empty section from a
// failed one, and the note says so for each empty section it relays.
//
// Exploit coverage. cve_exploits is filled by a curated seed and by four pollers (Metasploit,
// Exploit-DB, nuclei templates, GitHub PoCs), each behind its own environment flag
// (EXPLOIT_INTEL_ENABLED plus EXPLOIT_METASPLOIT_ENABLED, EXPLOIT_EXPLOITDB_ENABLED,
// EXPLOIT_NUCLEI_ENABLED, EXPLOIT_POCGITHUB_ENABLED; core-backend cmd/server/main.go). The answer
// does not say which ran, so no text here says a source is polled: it names the sources the data
// model holds, and says coverage depends on which pollers run.
//
// Exploit dates (#2876). Until #2876 the collectors made dates up: a nuclei row's first_seen_at
// was 1 January of its CVE's year, and a Metasploit row's was the vulnerability's disclosure
// date. Each row now carries source_published_at (the source's own date, null where it gives
// none) and eg_first_seen_at (when EchelonGraph recorded it); first_seen_at, deprecated, is
// source_published_at under its old key. All three are relayed as sent, null included.
//
// Fixed versions (#2817). /enrichment keeps one affected_packages row per (CVE, ecosystem,
// package), and its fixed_version is one range's fix: the last range's as the advisory was read
// (core-backend cve/backfill_osv_packages.go summariseAffected). For CVE-2021-44228 production
// served log4j-core 2.12.2 alone (2026-10-04), the fix for 2.4-2.12.1, below an affected 2.14.1.
// Since #2817 each row also carries fixed_branches, the fix for every range (core-backend
// cve/fixed_branches.go, from the version_intervals the matcher evaluates): this tool relays it as
// sent, its description says how to pick the range for an installed version, and the note counts
// the rows where fixed_version is not the whole answer.
//
// Repository labels (#3672). Since 2026-11-22 /enrichment serves, beside exploits and never inside
// a row, github_repo_classifications (the label of each listed GitHub repository row that has one,
// keyed by the row's source_url: core-backend cve/aienrich PublicClassification) and
// github_repo_kind_counts (of the CVE's GitHub repository rows on record, how many carry one, by
// label: aienrich RepoKindCounts). Until this release no release of this server relayed either key,
// and core-backend kept them out of every exploit row so that no installed release relayed one
// undescribed (TestAIClassificationsAreNotInsideTheRowsTheMCPServerRelays). This tool now relays
// both as sent, each field described in the outputSchema, with the method saying in fixed words
// what a label is and rests on, and the note counting them. A label never changes a row's kind, and
// the note's exploit counts stay by kind. A model's label is AI-assisted; a no_code label (basis
// rules_tree) is decided by rules from the file list with no model (aienrich RulesTreeDecision), so
// no text here calls every label AI-assisted (#3672's review). The data cut (CVE_INTEL_DATA) cuts
// the labels, a map, as a list of its entries (DataCut.maps), after the timeline and before the
// package lists, so long labels leave before any package row does (#3672's review).
import * as z from "zod";
import type { McpServer } from "@modelcontextprotocol/server";
import {
  ANNOTATIONS,
  CVE_ID,
  NOT_A_FINDING,
  SHOWN_BASE,
  api,
  badInput,
  boolAt,
  checked,
  crashed,
  envelopeSchema,
  failed,
  failure,
  field,
  numAt,
  okHead,
  opt,
  strAt,
  succeeded,
  type ToolResult,
} from "../index.js";
import { answering, FULL_ARG, TEXT_BUDGET_DESCRIPTION, type DataCut } from "../textBudget.js";
import { ONE_PACKAGE_RULE, packagesListedTwice } from "./packageRecords.js";

const TOOL = "cve_intel";

// The sections relayed, in the answer's order, and the keys each failed_sections name covers.
const LISTS = ["cwes", "exploits", "affected_packages", "fixed_versions", "timeline"] as const;
type ListName = (typeof LISTS)[number];
// #3672: the labels are read after the exploit rows and their counts, on the same read
// (core-backend handler_enrichment.go), so a failed exploits or exploits_total read serves none,
// and exploit_classifications names a failed read of the labels alone.
const LABEL_KEYS = ["github_repo_classifications", "github_repo_kind_counts"] as const;
const SECTION_KEYS: Record<string, readonly string[]> = {
  cwes: ["cwes"],
  exploits: ["exploits", ...LABEL_KEYS],
  exploits_total: ["exploits_total", "exploits_capped", "exploits_by_kind", "exploits_by_status", ...LABEL_KEYS],
  exploit_classifications: LABEL_KEYS,
  affected_packages: ["affected_packages"],
  fixed_versions: ["fixed_versions"],
  timeline: ["timeline"],
  timeline_stats: ["timeline_total", "timeline_count_7d", "timeline_count_30d"],
};
const RELAYED_KEYS = [
  "cwes",
  "exploits",
  "exploits_total",
  "exploits_capped",
  "exploits_by_kind",
  "exploits_by_status",
  "github_repo_classifications",
  "github_repo_kind_counts",
  "affected_packages",
  "fixed_versions",
  "timeline",
  "timeline_total",
  "timeline_count_7d",
  "timeline_count_30d",
] as const;
// The /enrichment sections this tool does not relay, named in the note and in
// coverage.sections_left_out. source_timeline (#3672 item d) and enrichment_quality (#4044, each
// field's held state, stored source and recorded time) are served by /enrichment and not described
// by this tool's schema yet.
const LEFT_OUT = ["vendor_advisories", "patches", "ai", "trending", "historical_incidents", "source_timeline", "enrichment_quality"] as const;
// The sections of LEFT_OUT an answer may not carry, named only when it does. The other five are in
// every /enrichment answer (core-backend cve/handler_enrichment.go serves them without omitempty);
// source_timeline is absent while SOURCE_TIMELINE_ENABLED is off and when its read failed
// (failed_sections then names it), enrichment_quality likewise with ENRICHMENT_QUALITY_ENABLED, and a
// section the answer did not send is not "not relayed".
const LEFT_OUT_WHEN_CARRIED: ReadonlySet<string> = new Set(["source_timeline", "enrichment_quality"]);
// Per-CVE row limits of the API (core-backend cve/enrichment_store.go): a list this long may be cut.
const API_ROW_LIMIT: Partial<Record<ListName, number>> = { exploits: 10, affected_packages: 50, fixed_versions: 200, timeline: 100 };
const TIMELINE_RELAYED = 20;


const VERIFIED_STATUS_DESCRIPTION =
  "verified_status is the label stored with each reference: verified for a Metasploit module, for an Exploit-DB entry Exploit-DB marks verified, and for curated seed rows marked so; reported for a public artefact nothing has confirmed works (nuclei templates, GitHub proofs of concept and checker repositories, unverified Exploit-DB entries); unconfirmed where a curated row says so. It is a label from the source, not a guarantee that the exploit works against a given system.";

// #3267: the exploit kinds this server classifies, both lists by name, as core-backend's
// egkev.ExploitCodeKinds lists exploit code ("the one definition of exploit code", #1213, #3038)
// and every other kind core-backend holds (exploits.Kind* constants) is a detection kind there.
// Until #3267 this server named only the detection kinds and counted every other kind as exploit
// code, the inverse of the backend's list: the two failed in opposite directions. core-backend fails
// closed (egkev/backfill_exploit_poc_available.sql raises on a kind ExploitCodeKinds does not
// classify); this server failed open, so a kind core-backend added after a release (another scanner
// or template source) would have reached every client of that release as "N public exploit
// references", the claim #3039 removed, with nothing erroring. github_checker did exactly that
// from #3040 (2026-10-12) to #3221. A kind on neither list is now counted as neither: the note
// names it as a kind this server does not classify (exploitSentences). test/cve_intel.test.mjs holds both
// lists to core-backend's source in the monorepo, and the kind field's text to the note everywhere.
const EXPLOIT_CODE_KINDS = ["metasploit", "exploit_db", "github_poc", "vendor_poc"] as const;
const DETECTION_KINDS = ["nuclei_template", "github_checker"] as const;
type DetectionKind = (typeof DETECTION_KINDS)[number];
const DETECTION_GLOSS: Record<DetectionKind, string> = {
  nuclei_template: "a Nuclei detection template",
  github_checker: "a GitHub repository named or described as a checker or scanner",
};
const isExploitCodeKind = (k: string | undefined): boolean => (EXPLOIT_CODE_KINDS as readonly (string | undefined)[]).includes(k);
const isDetectionKind = (k: string | undefined): boolean => (DETECTION_KINDS as readonly (string | undefined)[]).includes(k);
const orList = (xs: readonly string[]): string => (xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} or ${xs.at(-1)}`);
const andList = (xs: readonly string[]): string => (xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);
// #3267's review: the method and exploits_by_kind name the kinds from the same two lists, so neither
// can name a kind the note counts otherwise; each kind's words are a Record over its list, so a kind
// added to a list without them does not compile.
const CODE_NOUN: Record<(typeof EXPLOIT_CODE_KINDS)[number], string> = {
  metasploit: "Metasploit modules",
  exploit_db: "Exploit-DB entries",
  github_poc: "GitHub proof-of-concept repositories",
  vendor_poc: "vendor proofs of concept",
};
const DETECTION_NOUN_METHOD: Record<DetectionKind, string> = {
  nuclei_template: "Nuclei detection templates (nuclei_template)",
  github_checker: "GitHub checker repositories (github_checker: GitHub repositories named or described as a checker or scanner)",
};
const UNCLASSIFIED_KIND = "A kind on neither list is one this server does not classify: the note counts it as neither.";
// #3672: the repository labels core-backend serves (aienrich.Label: every value Decide,
// DecideGeminiOnly or RulesTreeDecision can verify; unclear never is), each with the words /pulse's
// chip gives it (marketing-site lib/pocClassification.ts POC_LABELS), and the bases a served label
// rests on (aienrich.Basis but none). test/cve_intel.test.mjs holds both lists to core-backend's source.
const REPO_LABELS = {
  exploit: "exploit code",
  detector: "a detection tool",
  scanner_bundle: "a scanner bundle of many CVEs",
  lab_or_test_app: "a lab or test app",
  writeup: "a write-up",
  no_code: "no code files in the default branch",
} as const;
const MODEL_BASES = ["two_models", "two_of_three", "three_models"] as const;
// The method's fixed words on the labels: what a label is, what it rests on, that it is dated, and
// that a row or an answer may carry none. #3672's review: "label", never "AI-assisted label", for
// every label: no_code is decided with no model. aienrich.Display also serves a label of status
// human_verified (provenanceComplete) with no model check; no code writes one yet.
const LABELS_METHOD = `github_repo_classifications: EchelonGraph's label of each listed GitHub repository row (github_poc or github_checker) that has one, keyed by its source_url, beside the rows and never inside one, saying what the repository holds (label). A model's label is AI-assisted: Gemini on Google Cloud Vertex AI and Claude by Anthropic read the repository's name, description, README (its first 6,000 bytes) and file list (up to 200 paths), and a label is shown only when at least two models gave it (basis ${orList(MODEL_BASES)}) or, while Claude cannot be asked, Gemini alone gave it under a stricter rule (basis gemini_only), and every quote and file path it rests on is found in the repository, or when an EchelonGraph reviewer checked it (status human_verified); readers and attribution name the models. The no_code label ("No code files in the default branch", basis rules_tree) is decided by rules from the repository's complete file list, with no model. Each label is dated: source_checked_at is when the repository was last read for it. github_repo_kind_counts counts the CVE's GitHub repository rows and those labelled. A label does not change a row's kind. A row or an answer may carry no label (a repository not read yet, not decided, or its label withheld), which is not a finding about the repository.`;
const CVE_INTEL_METHOD = `EchelonGraph's per-CVE enrichment (GET /api/v1/public/cves/:id/enrichment). cwes: CWE classifications stored from NVD, GitHub (GHSA) and CVE.org records, each with the source that gave it, named from the MITRE CWE catalog EchelonGraph embeds. exploits: EchelonGraph's cve_exploits records, whose data model holds public exploit code, namely ${andList(EXPLOIT_CODE_KINDS.map((k) => `${CODE_NOUN[k]} (${k})`))}, and detection checks, namely ${andList(DETECTION_KINDS.map((k) => DETECTION_NOUN_METHOD[k]))}, which check whether a system is affected and are not necessarily exploit code, filled by a curated seed and by one poller per automated source, each run only where it is enabled, so which sources are current depends on the deployment. ${UNCLASSIFIED_KIND} ${LABELS_METHOD} affected_packages and fixed_versions: package-ecosystem advisory data, each row naming its source. timeline: EchelonGraph's enrichment history for the CVE, newest first.`;

// #3221: the kinds, split as egkev.ExploitCodeKinds splits them (#3038, #3040) and /pulse shows
// them: exploit code, and the two detection kinds. Until #3221 the field listed nuclei_template
// beside the exploit-code kinds, and not github_checker, a kind core-backend's data model has held
// since #3040 (exploits.KindGitHubChecker). The text says what each kind is, not which rows carry
// it. #3267: built from the two lists the note counts by, so the field cannot name a kind the note
// counts otherwise, and it says what the note does with any other kind.
const EXPLOIT_KIND_DESCRIPTION = `Exploit code: ${orList(EXPLOIT_CODE_KINDS)}. A detection check, which checks whether a system is affected and is not necessarily exploit code: ${orList(DETECTION_KINDS.map((k) => `${k} (${DETECTION_GLOSS[k]})`))}. A kind not named here is one this server does not classify: the note counts it as neither.`;
const EXPLOITS_BY_KIND_DESCRIPTION = `Every reference on record counted by kind (the values of each exploit's kind), past the 10 listed; the counts under ${andList(DETECTION_KINDS)} are detection checks, not exploit code, those under ${andList(EXPLOIT_CODE_KINDS)} are exploit code, and those under any other kind are of a kind this server does not classify, counted as neither.`;

const FIXED_BRANCHES_DESCRIPTION =
  'fixed_branches lists each affected range of the package on record: introduced, and fixed (the range\'s fix) or last_affected (its last affected version, where no fix is on record), each null when absent, with advisory_id (the OSV record that published the range) and source (the loader\'s label for that record), both null on a row loaded before they were stored. Ranges with an advisory_id are in the order their record lists them (records in id order); ranges without one are oldest first. To pick the range for an installed version, compare in the ecosystem\'s version order (release numbers part by part, as numbers: 2.4 is below 2.13.0): the version is in a range when it is at or above introduced ("0" is the first version) and below fixed, or at or below last_affected; its fix is that range\'s fixed, or, while another range still holds that, the other range\'s fixed (none past a range without one); a version in no range is outside every range on record. fixed_branches is null where the package\'s ranges were never loaded, and [] where no version range is on record (the advisory gives none, only commit ranges, or more than are stored), which is not a finding that no fix exists: fixed_version can still name one. fixed_version is one range\'s fix, kept for compatibility (one per package: the range the loader kept, the advisory\'s last as a rule), not the fix for every affected range: for CVE-2021-44228, its advisory gives log4j-core three ranges, and fixed_version 2.12.2 is the fix for the one from 2.4, while the range holding 2.14.1 (from 2.13.0) is fixed in 2.15.0.';

// #3039: a Nuclei template is a detection check, not necessarily exploit code (core-backend
// egkev.ExploitCodeKinds, #3038; /pulse words it so since #3022). The head says "exploit code,
// detection templates" where it said "public exploit code"; the method and the note say what a
// template is, and count templates apart. The room: "the newest" and "per-CVE" (14 characters).
// #2876: the exploit dates are named for what they are. Within the 100 characters of headroom
// under the 2048-character client cut (prompts-resources.test.mjs), the room came from tighter
// glosses and from the input hint, which inputSchema's cve_id description carries.
// #3013's review: in #3074's first cut the fixed_branches sentence still said a range's fixed is
// the fix for a version it holds, the rule that gave lodash 4.17.15 under CVE-2026-4800 the
// still-affected 4.17.21 (ranges [0, 4.17.21) and [4.0.0, 4.18.0); the fix is 4.18.0). It now
// states the walk FIXED_BRANCHES_DESCRIPTION and branchSentences state, in fewer characters than
// the old rule (a range's bounds folded into the list of its fields), so the headroom holds.
// #3221: "detection checks", /pulse's word for Nuclei templates and GitHub checker repositories
// together (ExploitWatch.tsx DETECTION_CHECKS_HEADING), where the head said "detection templates",
// which a checker repository is not; 3 characters shorter. The kinds are the outputSchema's.
export const CVE_INTEL_DESCRIPTION = `Weakness, exploit code, detection checks, affected packages and fixed versions for one CVE, from EchelonGraph's per-CVE enrichment. Returns cwes (cwe_id, name, source), exploits (each with kind, source_name, source_url, source_published_at (the source's date, null if none), eg_first_seen_at (when EchelonGraph recorded it) and verified_status; at most 10, verified first) with exploits_total, exploits_capped, exploits_by_kind, exploits_by_status, github_repo_classifications and github_repo_kind_counts, affected_packages (ecosystem, package_name, version_range, fixed_version, fixed_branches), fixed_versions (each with the vulnerable_range it fixes) and timeline (newest rows, with timeline_total). fixed_branches lists each affected range on record (from introduced ("0" is the first version) to below fixed, or through last_affected, with advisory_id (its OSV record) and source); in the ecosystem's version order, an affected version's fix is the first fixed above it that no range of its row holds (none past a range with no fixed). fixed_version is one range's fix, kept for compatibility, not the fix for every affected range. fixed_branches [] is not a finding that no fix exists. verified_status is the source's label, not a guarantee the exploit works on a given system. An empty exploits list is not evidence that no public exploit exists: it covers only the sources EchelonGraph ingests, and which are polled depends on the deployment. A section the API could not read is named in coverage.sections_failed and left out of data, never relayed as an empty list. Its structured result carries notes, with data, which the first text block holds whole up to 30,000 characters; coverage names the sections relayed, failed and left out. ${TEXT_BUDGET_DESCRIPTION}`;

// ── outputSchema ──
const Rows = (shape: Record<string, z.ZodType>) => z.array(z.looseObject(shape));
const CountMap = z.record(z.string(), z.number());
const ListCount = z.strictObject({
  returned: z.number().int().nullable().describe("Rows the API returned; null when the section was not read."),
  api_row_limit: z.number().int().describe("The most rows the API returns for this list per CVE: a list this long may be cut."),
});

// #3672: one served label (core-backend aienrich.PublicClassification), open to fields it does not
// name. Built inside schemas(), as the rest: opt is index.ts's.
const repoLabel = () => z.looseObject({
  label: opt(z.string()).describe(`What the repository holds: ${Object.entries(REPO_LABELS).map(([k, v]) => `${k} (${v})`).join(", ")}.`),
  basis: opt(z.string()).describe(
    `What the label rests on: ${MODEL_BASES[0]} (the two models asked both gave it), ${MODEL_BASES[1]} (two of the three models asked gave it), ${MODEL_BASES[2]} (all three models asked gave it), gemini_only (Gemini alone, while Claude could not be asked, under a stricter rule), or rules_tree (no_code, from the repository's complete file list; no model).`,
  ),
  rule_kind: opt(z.string()).describe("The kind EchelonGraph's own rule shows the row as (github_poc or github_checker), from the repository's name and description and the CVE's description."),
  rule_agrees: opt(z.boolean()).describe("true where the label means what rule_kind means (exploit code, a detection check, or neither)."),
  evidence: z
    .array(
      z.looseObject({
        field: opt(z.string()).describe("The repository's field the quote is from: name or description."),
        quote: opt(z.string()).describe("The repository's own words, as found in that field."),
        start: opt(z.number().int()).describe("Where the quote starts, in bytes, in the field's text with each run of whitespace folded to one space and its ends trimmed."),
        end: opt(z.number().int()).describe("Where the quote ends, in bytes, in the same folded text."),
      }),
    )
    .nullable()
    .optional()
    .describe("The quotes the label rests on from the repository's name and description, each found in that field; README quotes are counted in readme_quotes, not served."),
  readme_quotes: opt(z.number().int()).describe("How many quotes from the README the label also rests on, each found in the README."),
  readers: z
    .array(
      z.looseObject({
        role: opt(z.string()).describe("primary, second or tie_break: the order the models were asked in."),
        provider: opt(z.string()).describe("vertex (Gemini on Google Cloud Vertex AI) or anthropic (Claude by Anthropic)."),
        model_id: opt(z.string()),
        model_version: opt(z.string()).describe("The model version that answered."),
        answer: opt(z.string()).describe("The label it gave, with the check it failed in parentheses where it failed one, or an error code: never text a model wrote."),
        agreed: opt(z.boolean()).describe("true where it gave the label with every check passing."),
      }),
    )
    .nullable()
    .optional()
    .describe("Every model asked, in order; [] for a rules_tree label."),
  prompt_version: opt(z.string()),
  verifier: opt(z.string()).describe("The rule every quote and file path was checked under (poc-kind-verifier-vN)."),
  status: opt(z.string()).describe("verified (decided on its basis, every check passing) or human_verified (checked by an EchelonGraph reviewer)."),
  verified_at: opt(z.string()).describe("When the label was decided, as a UTC timestamp."),
  source_url: opt(z.string()).describe("The repository read."),
  source_sha256: opt(z.string()).describe("The SHA-256 of what was read."),
  source_fetched_at: opt(z.string()).describe("When the repository was read for the reading the label was decided on, as a UTC timestamp."),
  source_checked_at: opt(z.string()).describe("When the repository was last read for the label, as a UTC timestamp: the label is a reading on that day."),
  attribution: opt(z.string()).describe("Who and what the label rests on, in EchelonGraph's fixed words, crediting the repository's authors with its content."),
});

function schemas() {
  const data = z.strictObject({
    cve_id: z.string(),
    cwes: Rows({ cwe_id: opt(z.string()), name: opt(z.string()), source: opt(z.string()) }).optional(),
    exploits: Rows({
      kind: opt(z.string()).describe(EXPLOIT_KIND_DESCRIPTION),
      source_name: opt(z.string()),
      source_url: opt(z.string()),
      description: opt(z.string()),
      source_published_at: opt(z.string()).describe(
        "The source's own date for the reference (Exploit-DB's date_published, a GitHub proof-of-concept repository's created_at, or the first commit of a nuclei template or Metasploit module where EchelonGraph derived it from the source's git history); null where the source gives none, and EchelonGraph supplies no stand-in date.",
      ),
      // Optional, not nullable: core-backend always serves it since #2876 (cve_exploits.created_at);
      // an API older than #2876 leaves it out.
      eg_first_seen_at: z.string().optional().describe("When EchelonGraph first recorded the reference, as a UTC timestamp: a date of EchelonGraph's, not the source's."),
      first_seen_at: opt(z.string()).describe("Deprecated: the same value as source_published_at, null when that is."),
      verified_status: opt(z.string()).describe(VERIFIED_STATUS_DESCRIPTION),
    }).optional(),
    exploits_total: z.number().int().nullable().optional().describe("Every exploit reference on record for the CVE, not only those listed in exploits."),
    exploits_capped: z.boolean().optional().describe("true: exploits lists fewer references than exploits_total."),
    exploits_by_kind: CountMap.optional().describe(EXPLOITS_BY_KIND_DESCRIPTION),
    exploits_by_status: CountMap.optional(),
    github_repo_classifications: z
      .record(z.string(), repoLabel())
      .optional()
      .describe(
        "The label of each GitHub repository listed in exploits that has one, keyed by that row's source_url (see method). Absent where no listed row has one, while labels are not served, and where the API could not read them (coverage.sections_failed). A DATA CUT keeps its first entries (truncated), cut after timeline and before affected_packages and fixed_versions. A label does not change the row's kind.",
      ),
    github_repo_kind_counts: z
      .looseObject({
        total: z.number().int().optional().describe("The CVE's GitHub repository rows on record (github_poc and github_checker), listed in exploits or not."),
        classified: z.number().int().optional().describe("Of those, the rows with a label, listed in exploits or not: github_repo_classifications holds the listed ones' labels."),
        by_label: CountMap.optional().describe("classified, counted by label."),
      })
      .optional()
      .describe("How many of the CVE's GitHub repository rows carry a label (see method). Absent while labels are not served, and where the API could not read them."),
    affected_packages: Rows({
      ecosystem: opt(z.string()),
      package_name: opt(z.string()),
      version_range: opt(z.string()),
      fixed_version: opt(z.string()).describe("One range's fix, kept for compatibility; not the fix for every affected range: read fixed_branches."),
      fixed_branches: z
        .array(
          z.looseObject({
            introduced: opt(z.string()).describe('The range\'s lower bound, inclusive; "0" is the first version.'),
            fixed: opt(z.string()).describe("The range's fix: the first version past it. null where no fix is on record."),
            last_affected: opt(z.string()).describe("The range's last affected version, inclusive, where no fix is on record; never a fix."),
            advisory_id: opt(z.string()).describe("The OSV record that published the range (GHSA-…, PYSEC-…, CVE-…); null on a row loaded before it was stored."),
            source: opt(z.string()).describe("The loader's label for that record (osv_bulk, osv); null on a row loaded before it was stored."),
          }),
        )
        .nullable()
        .optional()
        .describe(FIXED_BRANCHES_DESCRIPTION),
      dependents_count: opt(z.number()),
      source: opt(z.string()),
    }).optional(),
    fixed_versions: Rows({
      ecosystem: opt(z.string()),
      package_name: opt(z.string()),
      vulnerable_range: opt(z.string()),
      fixed_version: opt(z.string()),
      source: opt(z.string()),
    }).optional(),
    timeline: Rows({ enriched_at: opt(z.string()), enrichment_kind: opt(z.string()), fields_changed: z.unknown().optional(), score_delta: opt(z.number()) }).optional(),
    timeline_total: z.number().int().optional(),
    timeline_count_7d: z.number().int().optional(),
    timeline_count_30d: z.number().int().optional(),
  });
  const coverage = z.strictObject({
    sections_relayed: z.array(z.string()).describe("The sections of the answer relayed in data."),
    sections_failed: z
      .array(z.string())
      .nullable()
      .describe("The sections the API says it could not read (its failed_sections), left out of data; null when the answer does not say (an API older than failed_sections), so an empty list may be an unread section."),
    sections_left_out: z.array(z.string()).describe("The sections of the answer this tool does not relay."),
    exploits: ListCount,
    affected_packages: ListCount,
    fixed_versions: ListCount,
    timeline: z.strictObject({
      returned: z.number().int().nullable(),
      relayed: z.number().int().nullable().describe("The newest rows relayed in data.timeline."),
      api_row_limit: z.number().int(),
    }),
  });
  return { output: envelopeSchema({ data, coverage, freshness: null }) };
}
let built: ReturnType<typeof schemas> | undefined;
// Built on first use: this file is imported by index.ts, so index.ts's own exports are not
// initialised while this module's top level runs.
const schemasOnce = () => (built ??= schemas());

// ── The note ──
const listed = (xs: readonly string[]): string => (xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);

function cweSentence(cve: string, cwes: unknown[]): string {
  if (cwes.length === 0) {
    return `No CWE classification is on record for ${cve} (cwes is empty): no NVD, GitHub or CVE.org record EchelonGraph holds names one, which is not a finding that the CVE has no weakness class.`;
  }
  const named = cwes.map((c, i) => {
    const id = strAt(c, "cwe_id") ?? `cwes[${i}]`;
    const name = strAt(c, "name");
    return name ? `${id} (${name})` : id;
  });
  return `${cve} is classified under ${listed(named)}.`;
}

// #3039: exploit code and detection templates are counted apart. A Nuclei template
// (nuclei_template) checks whether a system is affected; it is not necessarily exploit code
// (core-backend egkev.ExploitCodeKinds, #3038), and until #3039 the note called a Nuclei-only CVE's
// one template "1 public exploit reference" (CVE-2026-42018 on the hosted endpoint, 2026-10-10;
// 2,800 production CVEs hold only Nuclei rows). The kind counts are exploits_by_kind's, and where
// the answer carries none, the listed rows' when they are every reference on record.
//
// #3221: a GitHub checker repository (github_checker) is the second detection kind. #3040 added it
// to core-backend (exploits.KindGitHubChecker): a GitHub repository whose name or description says
// it checks, scans for or detects the vulnerability, and never that it exploits it
// (exploits.GitHubRepositoryKind). egkev.ExploitCodeKinds does not list it, so the API's
// exploit_poc_available counts a github_checker row as no exploit code, and /pulse shows it as a
// detection check. Until #3221 this note counted every reference but a Nuclei template as a public
// exploit reference, a github_checker one included. It now counts each row the API serves as
// github_checker apart, as a "GitHub checker repository" with /pulse's note on one (marketing-site
// components/ExploitWatch.tsx KIND_NOUN and CHECKER_REPOSITORY_NOTE; with a Nuclei template too,
// DETECTION_TEMPLATE_NOTE and then CHECKER_REPOSITORY_NOTE, as the page prints them).
// The counts are the kinds the API serves; nothing here re-reads a repository's name. A row the API
// serves as github_poc is a public exploit reference here, as the API counts it, even where /pulse
// reads that repository as a checker (isCheckerRepository re-reads github_poc rows). The rule is
// not copied into a third place: #3040's poller stores a new row by it, and its reclassification
// is what re-kinds a github_poc row stored before #3040. Only a pass that writes changes what the
// API serves, and every production pass from 2026-10-12 to 2026-10-16 wrote nothing (as a76c06c4
// records; that commit changes how a pass takes its locks); until one does, a checker repository
// stored as github_poc is counted here as exploit code. CVE-2020-35489 (1 PoC and 3 checkers on
// /pulse, 2026-10-11) reads "1 public exploit reference and 3 GitHub checker repositories" only
// once the API serves the 3 as github_checker; while it serves all 4 as github_poc, it reads
// "4 public exploit references" (test/cve_intel.test.mjs pins both).
//
// #3267: exploit code is counted by name (EXPLOIT_CODE_KINDS), never as what is left when the
// detection kinds are taken out. A reference of any other kind is "of a kind this server does not
// classify", with the kind named, and a CVE holding one is never said to hold no exploit code.
type Detections = Record<DetectionKind, number>;
// One answer's references by class: exploit code, each detection kind, and the rest, with the
// kinds of the rest as the answer names them (exploits_by_kind's keys, or the listed rows' kinds).
type KindCounts = { code: number; detections: Detections; unclassified: number; unknownKinds: string[] };
const DETECTION_NOUN: Record<DetectionKind, readonly [string, string]> = {
  nuclei_template: ["Nuclei detection template", "Nuclei detection templates"],
  github_checker: ["GitHub checker repository", "GitHub checker repositories"],
};
// /pulse's DETECTION_TEMPLATE_NOTE and CHECKER_REPOSITORY_NOTE, each lower-cased and without its
// period, to follow a colon, a semicolon or an opening parenthesis.
const DETECTION_NOTE = "a detection template checks whether a system is affected; it is not necessarily exploit code";
const CHECKER_NOTE = "a GitHub repository named or described as a checker or scanner checks whether a system is affected; it is not necessarily exploit code";
// Both kinds: /pulse's two notes in sequence, as the page prints them, never one merged sentence.
const BOTH_DETECTION_NOTES = `${DETECTION_NOTE}. ${CHECKER_NOTE[0].toUpperCase()}${CHECKER_NOTE.slice(1)}`;
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

const detectedTotal = (c: Detections): number => DETECTION_KINDS.reduce((s, k) => s + c[k], 0);
// "1 Nuclei detection template", "3 GitHub checker repositories": each detection kind present.
const detectionParts = (c: Detections): string[] => DETECTION_KINDS.filter((k) => c[k] > 0).map((k) => plural(c[k], ...DETECTION_NOUN[k]));
// What the detection kinds present are: the template's note, the checker's, or both in sequence.
const detectionNote = (c: Detections): string =>
  c.nuclei_template > 0 && c.github_checker > 0 ? BOTH_DETECTION_NOTES : c.github_checker > 0 ? CHECKER_NOTE : DETECTION_NOTE;

// #3267: a kind on neither list. The note names it only when it reads as a kind (a lower-case
// identifier, as every exploits.Kind* value is), so the note never carries other text the API sent.
const UNCLASSIFIED_NOUN = ["reference of a kind this server does not classify", "references of a kind this server does not classify"] as const;
const KIND_TOKEN = /^[a-z][a-z0-9_]{0,63}$/;
const unknownKindsOf = (kinds: (string | undefined)[]): string[] =>
  [...new Set(kinds.filter((k): k is string => k !== undefined && KIND_TOKEN.test(k) && !isExploitCodeKind(k) && !isDetectionKind(k)))].sort();
const unclassifiedNote = (kinds: string[]): string =>
  kinds.length === 0
    ? "a reference of no kind this server classifies is counted as neither exploit code nor a detection check"
    : kinds.length === 1
      ? `the kind ${kinds[0]} is one this server does not classify: it is counted as neither exploit code nor a detection check, and a newer release of this server may classify it`
      : `the kinds ${listed(kinds)} are ones this server does not classify: they are counted as neither exploit code nor a detection check, and a newer release of this server may classify them`;
const capitalized = (s: string): string => `${s[0].toUpperCase()}${s.slice(1)}`;

// The listed rows by class.
function countsIn(rows: unknown[]): KindCounts {
  const kinds = rows.map((r) => strAt(r, "kind"));
  const detections = Object.fromEntries(DETECTION_KINDS.map((k) => [k, kinds.filter((x) => x === k).length])) as Detections;
  const code = kinds.filter(isExploitCodeKind).length;
  return { code, detections, unclassified: rows.length - code - detectedTotal(detections), unknownKinds: unknownKindsOf(kinds) };
}

// Every reference on record by class: exploits_by_kind's counts where the answer carries the map,
// the listed rows' where they are all of them, undefined otherwise. With the map, what its
// exploit-code and detection kinds do not account for of exploits_total is unclassified.
function kindCounts(d: object, rows: unknown[], total: number): KindCounts | undefined {
  const byKind = field(d, "exploits_by_kind");
  if (byKind !== null && typeof byKind === "object" && !Array.isArray(byKind)) {
    const at = (k: string) => numAt(d, "exploits_by_kind", k) ?? 0;
    const detections = Object.fromEntries(DETECTION_KINDS.map((k) => [k, at(k)])) as Detections;
    const code = EXPLOIT_CODE_KINDS.reduce((s, k) => s + at(k), 0);
    return {
      code,
      detections,
      unclassified: Math.max(0, total - code - detectedTotal(detections)),
      unknownKinds: unknownKindsOf(Object.keys(byKind).filter((k) => at(k) > 0)),
    };
  }
  return rows.length === total ? countsIn(rows) : undefined;
}

// "1 public exploit reference, 1 Nuclei detection template and 1 reference of a kind this server
// does not classify": each class present, exploit code first.
const classParts = (c: KindCounts): string[] => [
  ...(c.code > 0 ? [plural(c.code, "public exploit reference", "public exploit references")] : []),
  ...detectionParts(c.detections),
  ...(c.unclassified > 0 ? [plural(c.unclassified, ...UNCLASSIFIED_NOUN)] : []),
];
// What the classes present beside exploit code are: the detection note(s), then the unclassified
// kind's, each its own sentence.
const classNotes = (c: KindCounts): string =>
  [...(detectedTotal(c.detections) > 0 ? [detectionNote(c.detections)] : []), ...(c.unclassified > 0 ? [unclassifiedNote(c.unknownKinds)] : [])]
    .map((n, i) => (i === 0 ? n : capitalized(n)))
    .join(". ");

function exploitSentences(cve: string, d: object, rows: unknown[]): string[] {
  const total = numAt(d, "exploits_total");
  const verified = numAt(d, "exploits_by_status", "verified");
  const capped = boolAt(d, "exploits_capped");
  const verifiedRows = rows.filter((r) => strAt(r, "verified_status") === "verified").length;
  if (total === undefined) {
    // An API older than exploits_total, or the count could not be read.
    const cut = rows.length >= (API_ROW_LIMIT.exploits ?? 10) ? ` The API lists at most ${API_ROW_LIMIT.exploits} references, so there may be more.` : "";
    if (rows.length === 0) {
      return [
        `exploits is empty and the answer carries no exploits_total, so it does not count the references on record for ${cve}; an empty list is not evidence that no public exploit exists.`,
      ];
    }
    const shown = countsIn(rows);
    const what =
      shown.code === rows.length
        ? `${plural(rows.length, "public exploit reference", "public exploit references")}`
        : shown.code === 0 && shown.unclassified === 0
          ? `${listed([...detectionParts(shown.detections), "nothing else"])} (${classNotes(shown)})`
          : `${plural(rows.length, "reference", "references")}: ${listed(classParts(shown))} (${classNotes(shown)})`;
    return [`exploits lists ${what} for ${cve}, ${verifiedRows} with verified_status verified; the answer carries no exploits_total, so it does not say how many are on record.${cut}`];
  }
  if (total === 0) {
    return [
      `EchelonGraph holds no public exploit reference for ${cve} (exploits_total 0). That is not evidence that no public exploit exists: references come only from the sources EchelonGraph ingests, and which of them are polled depends on the deployment.`,
    ];
  }
  const v = verified === undefined ? "" : `, ${verified} of them with verified_status verified`;
  const cut = capped === true ? ` exploits_capped is true: exploits lists ${rows.length} of the ${total}, verified first.` : "";
  const counts = kindCounts(d, rows, total);
  if (counts === undefined) {
    return [
      `EchelonGraph holds ${plural(total, "reference", "references")} for ${cve} (exploits_total)${v}; the answer carries no exploits_by_kind, so it does not say how many are exploit code and how many detection checks, Nuclei detection templates or GitHub checker repositories (${BOTH_DETECTION_NOTES}).${cut}`,
    ];
  }
  const detected = detectedTotal(counts.detections);
  if (detected === 0 && counts.unclassified === 0) {
    return [`EchelonGraph holds ${plural(total, "public exploit reference", "public exploit references")} for ${cve} (exploits_total)${v}.${cut}`];
  }
  // Only detection checks: no exploit code, and no kind this server cannot vouch for.
  if (counts.code === 0 && counts.unclassified === 0) {
    return [
      `EchelonGraph holds ${listed(detectionParts(counts.detections))} for ${cve} and nothing else in exploits (exploits_total ${total}): ${detectionNote(counts.detections)}. It holds no Metasploit module, Exploit-DB entry or proof of concept for ${cve}, which is not evidence that none exists.${cut}`,
    ];
  }
  return [`EchelonGraph holds ${plural(total, "reference", "references")} for ${cve} (exploits_total)${v}: ${listed(classParts(counts))}; ${classNotes(counts)}.${cut}`];
}

// #3672: what the answer's repository labels count, by github_repo_kind_counts, in fixed words and
// the API's numbers. Nothing a model wrote and no label text is repeated: a label is named only when
// it reads as one (KIND_TOKEN). Said only where the counts are served; the method says the rest.
function labelSentences(cve: string, d: object): string[] {
  const counts = field(d, "github_repo_kind_counts");
  if (counts === null || typeof counts !== "object" || Array.isArray(counts)) return [];
  const total = numAt(counts, "total");
  const classified = numAt(counts, "classified");
  if (total === undefined || classified === undefined || !Number.isInteger(total) || !Number.isInteger(classified) || total <= 0) return [];
  const labels = field(d, "github_repo_classifications");
  const shown = labels !== null && typeof labels === "object" && !Array.isArray(labels) ? Object.keys(labels).length : 0;
  const repos = plural(total, "GitHub repository row", "GitHub repository rows");
  if (classified <= 0) {
    return [
      `None of the ${repos} on record for ${cve} carries a label (github_repo_kind_counts): a row may carry none (not read yet, not decided, or withheld), which is not a finding about the repository.`,
    ];
  }
  const byLabel = field(counts, "by_label");
  const parts =
    byLabel !== null && typeof byLabel === "object" && !Array.isArray(byLabel)
      ? Object.keys(byLabel)
          .filter((k) => KIND_TOKEN.test(k) && Number.isInteger(numAt(counts, "by_label", k)) && (numAt(counts, "by_label", k) ?? 0) > 0)
          .sort()
          .map((k) => `${k} ${numAt(counts, "by_label", k)}`)
      : [];
  const by = parts.length ? `, by label: ${listed(parts)}` : "";
  // #3672's review: the labels of rows past the 10 listed are counted and not served (core-backend
  // exploitClassifications keeps the listed rows' only), so where none is listed data has no map:
  // production's CVE-2021-44228, 2 of 10 labelled, neither among the 10 listed (2026-11-22).
  const dated = "with the day its repository was last read (source_checked_at) and what it rests on (basis, attribution)";
  const where =
    shown === 0
      ? `${classified === 1 ? "the labelled row is not listed" : "none of the labelled rows is listed"} in exploits, so data carries no github_repo_classifications`
      : shown === classified
        ? `github_repo_classifications holds ${classified === 1 ? "it" : "each"}, keyed by its row's source_url, ${dated}`
        : `github_repo_classifications holds those of the rows listed in exploits (${shown}), each keyed by its row's source_url, ${dated}`;
  return [
    `${classified} of the ${repos} on record for ${cve} ${classified === 1 ? "carries" : "carry"} a label (github_repo_kind_counts${by}); ${where}. A label does not change a row's kind, and the counts above are by kind.`,
  ];
}

function listSentence(name: "affected_packages" | "fixed_versions", rows: unknown[]): string {
  const limit = API_ROW_LIMIT[name] ?? 0;
  if (rows.length === 0) return `${name} is empty: EchelonGraph holds no ${name === "affected_packages" ? "affected package" : "fixed version"} row for this CVE, which is not a finding that no package is affected or fixed.`;
  const cut = rows.length >= limit ? `, the most the API returns per CVE, so there may be more` : "";
  return `${name} lists ${rows.length} row${rows.length === 1 ? "" : "s"}${cut}.`;
}

// #3285 (3.1.0's lane P): affected_packages lists a package once per stored ecosystem string, as
// cve_remediation's fixed_branches does, so CVE-2025-48013 has two rows for
// drupal/quick_node_block, under Packagist:https://packages.drupal.org/8 ([0, 2.0.1)) and Packagist
// ([0, 2.0.0)), each of one range, and "no range of the row holds", read row by row, gave a
// Packagist 1.0.0 the fix 2.0.0, which the Drupal row still holds affected. Rows the matcher reads
// as one package (packageRecords.ts, core-backend registryRecordKey: Packagist or Maven, bare or
// with a repository URL; a release suffix never) are now said of together, with the walk over all
// their ranges, which gives 2.0.1, the matcher's fixed_in, and the sentence on rows of several
// ranges names the others.
// #2817: where fixed_version is not the whole answer. A row with more than one range in
// fixed_branches has a fix per range; a row with fixed_branches null has only fixed_version on
// record, and so does a row with fixed_branches [] and a fixed_version (no version range on
// record: none in the advisory, only commit ranges, or more than core-backend stores); an answer
// whose rows carry no fixed_branches is an API older than #2817.
function branchSentences(rows: unknown[]): string[] {
  if (rows.length === 0) return [];
  const named = (r: unknown, i: number) => {
    const eco = strAt(r, "ecosystem");
    const pkg = strAt(r, "package_name") ?? `affected_packages[${i}]`;
    return eco ? `${pkg} (${eco})` : pkg;
  };
  const withField = rows.filter((r) => field(r, "fixed_branches") !== undefined);
  if (withField.length === 0) {
    return [
      "No affected_packages row carries fixed_branches (an API older than that field): each row's fixed_version is one range's fix, which need not be the fix for a given installed version.",
    ];
  }
  const out: string[] = [];
  const multi: string[] = [];
  const unknown: string[] = [];
  const noRange: string[] = [];
  // #3285: rows the matcher reads as one package (packageRecords.ts) are said of together, below.
  const { twice } = packagesListedTwice(rows);
  const together = new Set(twice.flatMap((g) => g.rows));
  rows.forEach((r, i) => {
    const fb = field(r, "fixed_branches");
    if (Array.isArray(fb) && fb.length > 1 && !together.has(i)) multi.push(named(r, i));
    if (fb === null) unknown.push(named(r, i));
    if (Array.isArray(fb) && fb.length === 0 && strAt(r, "fixed_version")) noRange.push(named(r, i));
  });
  const few = (xs: string[]) => (xs.length <= 3 ? listed(xs) : `${xs.slice(0, 3).join(", ")} and ${xs.length - 3} more`);
  if (multi.length) {
    out.push(
      `${multi.length} affected_packages row${multi.length === 1 ? " lists" : "s list"} more than one affected range in fixed_branches (${few(multi)}): there, fixed_version is one range's fix, and an installed version's fix is the first fixed above it that no range of the row holds: the fixed of the range that holds it, or, while another range still holds that version, that range's fixed (none where a range on the way has no fixed).`,
    );
  }
  if (twice.length) {
    const rowsOf = twice.reduce((t, g) => t + g.rows.length, 0);
    const pkgs = twice.map((g) => `${g.name} (${listed(g.ecosystems)})`);
    out.push(
      `${rowsOf} affected_packages rows are ${twice.length} package${twice.length === 1 ? "" : "s"} (${few(pkgs)}): ${ONE_PACKAGE_RULE("Rows")}, so there an installed version's fix is the first fixed above it that no range of those rows holds: the fixed of the range that holds it, or, while another range of them still holds that version, that range's fixed (none where a range on the way has no fixed); each row's fixed_version is one range's fix.`,
    );
  }
  if (unknown.length) {
    out.push(
      `${unknown.length} affected_packages row${unknown.length === 1 ? " carries" : "s carry"} fixed_branches null (${few(unknown)}): ${unknown.length === 1 ? "its" : "their"} ranges are not on record, so fixed_version, one range's fix, is all the answer holds, and it need not be the fix for a given installed version.`,
    );
  }
  if (noRange.length) {
    out.push(
      `${noRange.length} affected_packages row${noRange.length === 1 ? " carries" : "s carry"} fixed_branches [] and a fixed_version (${few(noRange)}): no version range is on record there, which is not a finding that no fix exists, so fixed_version, one range's fix, is all the answer holds, and it need not be the fix for a given installed version.`,
    );
  }
  return out;
}

// ── The tool ──
export async function cveIntel(cve_id: string): Promise<ToolResult> {
  const id = cve_id.trim();
  if (!id) return badInput(TOOL, "cve_id is required");
  if (!CVE_ID.test(id)) return badInput(TOOL, `cve_id ${JSON.stringify(id.slice(0, 32))} is not a CVE id (expected the form CVE-2021-44228)`);
  const cve = id.toUpperCase();
  try {
    const r = await api(`/api/v1/public/cves/${encodeURIComponent(cve)}/enrichment`);
    if (!r.ok) return failed(TOOL, r);
    const d = r.data;
    const reported = field(d, "failed_sections");
    const sectionsFailed = Array.isArray(reported) ? reported.filter((x): x is string => typeof x === "string") : null;
    const failedKeys = new Set((sectionsFailed ?? []).flatMap((s) => SECTION_KEYS[s] ?? [s]));

    const data: Record<string, unknown> = { cve_id: cve };
    for (const k of RELAYED_KEYS) {
      const v = field(d, k);
      if (v === undefined || failedKeys.has(k)) continue;
      data[k] = k === "timeline" && Array.isArray(v) ? v.slice(0, TIMELINE_RELAYED) : v;
    }
    const relayed = LISTS.filter((k) => k in data);
    // Every list this tool relays could not be read: nothing was measured.
    if (relayed.length === 0) {
      const why = sectionsFailed?.length
        ? `the API answered but could not read any section this tool relays (failed_sections: ${sectionsFailed.join(", ")})`
        : "the answer carries none of the sections this tool relays (cwes, exploits, affected_packages, fixed_versions, timeline)";
      return failure("failed", `${TOOL} FAILED: EchelonGraph answered HTTP ${r.status} from ${SHOWN_BASE} for GET /api/v1/public/cves/${cve}/enrichment, but ${why}. ${NOT_A_FINDING}`, {
        kind: "unexpected_shape",
        path: `/api/v1/public/cves/${cve}/enrichment`,
        status: r.status,
        message: why,
      });
    }

    const rows = (k: ListName): unknown[] | null => (Array.isArray(data[k]) ? (data[k] as unknown[]) : null);
    const said: string[] = [];
    const cwes = rows("cwes");
    if (cwes) said.push(cweSentence(cve, cwes));
    const exploits = rows("exploits");
    if (exploits) said.push(...exploitSentences(cve, data, exploits));
    said.push(...labelSentences(cve, data));
    for (const k of ["affected_packages", "fixed_versions"] as const) {
      const xs = rows(k);
      if (xs) said.push(listSentence(k, xs));
      if (xs && k === "affected_packages") said.push(...branchSentences(xs));
    }
    const timeline = rows("timeline");
    const apiTimeline = field(d, "timeline");
    const timelineReturned = Array.isArray(apiTimeline) ? apiTimeline.length : null;
    const timelineTotal = numAt(data, "timeline_total");
    if (timeline && timelineReturned !== null && timelineReturned > timeline.length) {
      said.push(`timeline relays the ${timeline.length} newest of the ${timelineReturned} enrichment-history rows the API returned${timelineTotal === undefined ? "" : ` (timeline_total ${timelineTotal})`}.`);
    }
    if (sectionsFailed === null) {
      const empty = relayed.filter((k) => rows(k)?.length === 0);
      if (empty.length) {
        said.push(
          `The answer carries no failed_sections (an API older than that field), so it does not say whether ${listed(empty)} ${empty.length === 1 ? "was" : "were"} read: an empty list there may be a section the API could not read within its time budget, not a finding of none.`,
        );
      }
    } else if (sectionsFailed.length) {
      said.push(`The API could not read ${listed(sectionsFailed)} (failed_sections): ${sectionsFailed.length === 1 ? "it is" : "they are"} left out of data, and the absence is not a finding of none.`);
    }
    const leftOut = LEFT_OUT.filter((k) => !LEFT_OUT_WHEN_CARRIED.has(k) || field(d, k) !== undefined);
    said.push(`Not relayed from the answer: ${listed(leftOut)}.`);

    const count = (k: ListName) => {
      const v = field(d, k);
      return Array.isArray(v) && !failedKeys.has(k) ? v.length : null;
    };
    const coverage = {
      sections_relayed: relayed,
      sections_failed: sectionsFailed,
      sections_left_out: leftOut,
      exploits: { returned: count("exploits"), api_row_limit: API_ROW_LIMIT.exploits as number },
      affected_packages: { returned: count("affected_packages"), api_row_limit: API_ROW_LIMIT.affected_packages as number },
      fixed_versions: { returned: count("fixed_versions"), api_row_limit: API_ROW_LIMIT.fixed_versions as number },
      timeline: { returned: count("timeline"), relayed: timeline ? timeline.length : null, api_row_limit: API_ROW_LIMIT.timeline as number },
    };
    return succeeded(data, `${okHead(TOOL, r.status)} ${said.join(" ")}`, {
      state: "measured",
      measured_at: null,
      method: CVE_INTEL_METHOD,
      coverage,
      freshness: null,
      notes: [
        "measured_at is null: the answer has no single observation time; each row carries its own (source_published_at and eg_first_seen_at, enriched_at).",
        "freshness is null: the answer does not say when each source was last polled.",
      ],
    });
  } catch (e) {
    return crashed(TOOL, e);
  }
}

// #3013: the structured result's cut. CVE-2021-44228's is 12,877 characters, within the budget; past
// it the newest enrichment-history rows go first, then the affected packages and fixed versions,
// each to at most the same number of its first entries, then any other list at the top of data.
// #3672's review: the repository labels, a map (one per listed row, each up to ~2,000 characters
// with three readers and quotes), are cut as a list of their entries after the timeline and before
// the package lists. Through the first 3.2.6 build the cut never thinned them: Log4Shell's answer
// with its 10 listed rows labelled so kept every label and emptied affected_packages and
// fixed_versions, which the production synthetic's cve_intel probe reads.
const CVE_INTEL_DATA: DataCut = {
  maps: ["github_repo_classifications"],
  steps: [{ lists: ["timeline"] }, { lists: ["github_repo_classifications"] }, { lists: ["affected_packages", "fixed_versions"] }],
};

export function registerCveIntel(server: McpServer): void {
  const { output } = schemasOnce();
  server.registerTool(
    "cve_intel",
    {
      title: "CVE weakness, exploits and packages",
      description: CVE_INTEL_DESCRIPTION,
      inputSchema: z.object({ cve_id: z.string().describe("a CVE ID, e.g. CVE-2021-44228"), full: FULL_ARG }),
      outputSchema: output,
      annotations: ANNOTATIONS,
    },
    async ({ cve_id, full }) => checked(TOOL, output, await answering(full, CVE_INTEL_DATA, () => cveIntel(cve_id))),
  );
}
