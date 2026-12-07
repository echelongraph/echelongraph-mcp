// fix_status (#2841, #2518 item 3): the API's fix-status rule for a CVE (core-backend
// internal/cve/fixstatus.go, the rule CVE Pulse pages render), as get_cve's remediation summary
// (its first field) and cve_remediation's answer carry it. Relayed, never derived here.
//
// A module of its own, importing only zod: index.ts and tools/cve_remediation.ts import each
// other, so a const shared between them would be read before it is initialised whichever loads
// first.
import * as z from "zod";

// #3421 (2026-12-06): cna_stated, the CVE record's CNA's statement, never a fix claim. Go's FixState set, the site's and
// the OpenAPI document's FixStatus enum are the same six (core-backend TestFixStateSetIsOneAcrossSurfaces).
export const FIX_STATES = ["available", "fix_referenced", "fix_merged", "none_confirmed", "unknown", "cna_stated"] as const;

export const FIX_STATUS_FIELD =
  "The API's fix-status rule for the CVE, the one CVE Pulse pages show: state is available (a fix is on record), fix_referenced (a reference tagged Patch, often a source commit, and no release confirmed), fix_merged (an upstream fix merged, not yet in a tagged release), none_confirmed (no fix evidence on record, which is not a finding that no fix exists), unknown (an input could not be read) or cna_stated (no fix is on record, which is not a finding that no fix exists, and the CVE record's CNA lists versions its record does not call affected, in cna_range: the record's statement, attributed, not a confirmed fix; confirm in the vendor's advisory that the release you need is available before relying on it). basis is the step of the rule that decided it; described_by is the CVE description's sentence naming the fix, solution_by the CVE record's solution sentence naming it (statement) and the CNA that wrote it (cna), stated_in_record that patch_evidence counts a fix the CVE record states with no sentence to quote, listed_in_patch_table that a fixed version or patch row is on record; unread_inputs names any input the API could not read. vendor_released (basis vendor_fix_released) is the vendor's own statement that a fix is released where the CVE record names no fixed version: its sentence, verbatim (statement, or null), never a version, so the fixed release is the vendor advisory's to name. solution_by's section is workarounds when the fix sentence is the record's workaround, not its solution. cna_range (state cna_stated, basis cna_affected_range) is what the CVE record's CNA (cna) lists in its affected ranges, per product, as the record writes it, under fixed (the field's name, not a claim): less_than, the first version past an affected range that starts at version (absent when it starts at the first version), which the record does not call affected, or, where the CNA writes the branch in version and the build in less_than (Citrix's form), the first build of the branch named in branch that the record does not call affected; or unaffected, a version the record's own entry calls unaffected above such a range. Never a version derived or joined from them; products_total and fixed_total count every one, the lists show at most 3 products and 4 versions each. not_covered (absent when none) counts the CNA's other entries calling versions affected that the listed versions do not cover, whether or not the record writes a bound for them (at least that many): the list is then not the CNA's whole statement.";

const opt = <T extends z.ZodType>(t: T) => t.nullable().optional();

// #3421 review, round 7: the hedge a fix_status state's sentence carries, one for every tool that relays fix_status
// (cve_remediation's note, get_cve's remediation summary note): none_confirmed and cna_stated are no finding that no fix
// exists, and cna_stated is no fix on record.
export function fixStateHedge(state: string): string {
  return state === "none_confirmed" ? ", which is not a finding that no fix exists"
    : state === "cna_stated" ? ": no fix is on record, which is not a finding that no fix exists" : "";
}

const objectAt = (v: unknown): Record<string, unknown> | null => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

/**
 * #3421 review, round 7: what fix_status.cna_range lists, in the words CVE Pulse pages use (marketing-site
 * lib/cveRemediation.ts cnaRangeWhat): "in its affected ranges the first versions its record does not call affected"
 * where every version listed is a range's less_than; else, where one is a version the record's own entry calls
 * unaffected (which need not be the first, and is in no affected range), "versions its record does not call affected".
 * One version listed in all (products_total 1, fixed_total 1) reads in the singular. A cna_range not in the API's shape
 * reads "versions its record does not call affected", which is true of any. Relayed, nothing inferred.
 *
 * #3421 final review (LOW c): one version listed beside a not_covered count never reads "the first version": the
 * record may write other concrete versions past the entries the list does not cover (CVE-2023-24488 writes 13.1-45.61
 * beside the one listed, 13.0-90.11), and not_covered does not say which of them do; it reads "in its affected ranges a
 * version its record does not call affected", true either way, as the page's cnaRangeWhat reads it.
 */
export function cnaRangeWhat(range: unknown): { what: string; one: boolean } {
  const r = objectAt(range);
  const products = Array.isArray(r?.products) ? (r.products as unknown[]).map(objectAt) : [];
  const fixed = products.map((p) => (Array.isArray(p?.fixed) ? (p.fixed as unknown[]).map(objectAt) : []));
  if (!r || products.length === 0 || fixed.some((f) => f.length === 0 || f.some((x) => x === null))) {
    return { what: "versions its record does not call affected", one: false };
  }
  const one = r.products_total === 1 && products.length === 1 && products[0]?.fixed_total === 1;
  const partial = typeof r.not_covered === "number" && r.not_covered > 0;
  const ranges = fixed.every((f) => f.every((x) => typeof x?.less_than === "string" && x.less_than.length > 0));
  if (ranges) return { what: `in its affected ranges ${one ? (partial ? "a version" : "the first version") : "the first versions"} its record does not call affected`, one };
  return { what: `${one ? "a version" : "versions"} its record does not call affected`, one };
}

export function fixStatusSchema() {
  return z
    .looseObject({
      // A state a later API adds is admitted, never a failed call.
      state: opt(z.union([z.enum(FIX_STATES), z.string()])),
      basis: opt(z.string()),
      described_by: opt(z.string()),
      // #3076 (merged from 24dad5eb): the CVE record's own fix sentence, and its CNA.
      solution_by: opt(z.looseObject({ statement: opt(z.string()), cna: opt(z.string()), section: opt(z.string()) })),
      stated_in_record: opt(z.boolean()),
      listed_in_patch_table: opt(z.boolean()),
      // #3076, third pass: the vendor's released-fix statement with no version (cause G).
      vendor_released: opt(z.looseObject({ statement: opt(z.string()) })),
      // #3421 (cna_stated): the first versions the CNA's affected ranges do not call affected, as the record writes them, and the CNA.
      cna_range: opt(
        z.looseObject({
          cna: opt(z.string()),
          products: opt(
            z.array(
              z.looseObject({
                product: opt(z.string()),
                fixed: opt(z.array(z.looseObject({ version: opt(z.string()), branch: opt(z.string()), less_than: opt(z.string()), unaffected: opt(z.string()) }))),
                fixed_total: opt(z.number()),
              }),
            ),
          ),
          products_total: opt(z.number()),
          not_covered: opt(z.number()),
        }),
      ),
      unread_inputs: opt(z.array(z.string())),
    })
    .nullable()
    .optional()
    .describe(FIX_STATUS_FIELD);
}
