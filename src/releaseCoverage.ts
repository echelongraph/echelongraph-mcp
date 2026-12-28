// #4469: an answer about a Linux release whose free security support has ended, or that EchelonGraph's source no longer
// covers (core-backend cve/release_coverage.go, from its release of 2026-12-24 on). It is never clean: assessed is false
// with not_assessed_reason release_not_covered and not_affected_count is 0, whatever count says. It is the one reason
// that can stand beside matches: the CVEs listed apply, and newer ones may be missing. So it is not worded as the other
// reasons are ("the lookup did not evaluate this version"), which would hide the CVEs it lists.
//
// The sentence for readers is the API's own, release_coverage.note, word for word: LEGAL read it for each distribution
// (Debian and Alpine, 23 Dec 2026). RELEASE_NOT_COVERED_WHY stands in only where an answer names the reason without it.
import * as z from "zod";

export const RELEASE_NOT_COVERED = "release_not_covered";
export const RELEASE_NOT_COVERED_WHY = "newer CVEs may be missing for this Linux release, so this is not an all-clear; any CVE listed still applies.";

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const field = (o: unknown, k: string): unknown => (isObj(o) ? o[k] : undefined);
const text = (o: unknown, k: string): string | null => {
  const v = field(o, k);
  return typeof v === "string" && v.trim() !== "" ? v.trim() : null;
};
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** release_coverage, as check_affected's answer and each row of the batch route's carry it. */
export const releaseCoverageSchema = () =>
  z
    .looseObject({
      covered: z.boolean().nullable().optional().describe("Always false."),
      release: z.string().nullable().optional().describe("The release, for example Debian 10."),
      since: z.string().nullable().optional().describe("The day its free security support ended, or the day from which EchelonGraph's source gave no full data for it (YYYY-MM-DD)."),
      note: z.string().nullable().optional().describe("The sentence for readers: quote it as given."),
    })
    .nullable()
    .optional()
    .describe(
      "Only on an answer for a Linux release whose free security support has ended, or that EchelonGraph's source no longer covers, beside not_assessed_reason release_not_covered: the CVEs listed apply, and newer ones may be missing.",
    );

/** The sentence for readers of an answer whose reason is release_not_covered. */
export const releaseNote = (answer: unknown): string => text(field(answer, "release_coverage"), "note") ?? RELEASE_NOT_COVERED_WHY;

/**
 * What check_affected's note says of a release that is not covered, after the reason: the API's sentence, and, where no
 * CVE is listed, that this clears nothing. Where no advisory record names the package there at all (advisories_considered
 * 0), its name may be mistyped, which the reason release_not_covered no longer says.
 */
export function releaseSaid(answer: unknown, count: number | null, considered: number | null): string {
  const note = releaseNote(answer);
  if (count !== 0) return note;
  const unread = considered === 0 ? " No advisory record names this package on this release, so its name is worth checking." : " No CVE is listed for this version.";
  return `${note}${unread} Report it as not assessed, never as clean.`;
}

// How many releases' sentences the batch note gives; it names every release whatever their number.
const NOTES_MAX = 5;

/**
 * The batch note's sentences on the rows of releases that are not covered, [] where there are none: each release with its
 * components and how many of them list CVEs, those whose package no advisory record names there, and each release's own
 * sentence, once and not per row. The cut of a long list drops release_coverage from its rows, so the note carries it.
 */
export function releaseSentences(rows: readonly unknown[]): string[] {
  const by = new Map<string, { name: string; note: string; rows: number; listed: number }>();
  let unread = 0;
  for (const r of rows) {
    if (field(r, "not_assessed_reason") !== RELEASE_NOT_COVERED) continue;
    const name = text(field(r, "release_coverage"), "release") ?? text(r, "ecosystem") ?? "a Linux release";
    const g = by.get(name) ?? { name, note: releaseNote(r), rows: 0, listed: 0 };
    g.rows++;
    if (field(r, "verdict") === "affected") g.listed++;
    if (field(r, "advisories_considered") === 0) unread++;
    by.set(name, g);
  }
  if (by.size === 0) return [];
  const releases = [...by.values()].sort((a, b) => b.rows - a.rows || a.name.localeCompare(b.name));
  const out = [
    `Not covered (${RELEASE_NOT_COVERED}), so never clean, with or without CVEs listed: ${releases.map((g) => `${plural(g.rows, "component", "components")} on ${g.name} (${g.listed} with CVEs listed)`).join(", ")}.`,
  ];
  if (unread > 0) {
    out.push(`For ${unread} of them no advisory record names the package on its release, so the name is worth checking (a deb or apk purl without an upstream qualifier is looked up by its binary package's name).`);
  }
  out.push(...new Set(releases.slice(0, NOTES_MAX).map((g) => g.note)));
  if (releases.length > NOTES_MAX) out.push(`The other ${releases.length - NOTES_MAX} releases' sentences are in release_coverage.note on their rows, whole with full: true.`);
  return out;
}

/** Rows whose CVEs apply on a release that is not covered: affected, and not assessed in full. */
export const affectedNotCovered = (rows: readonly unknown[]): number => rows.filter((r) => field(r, "verdict") === "affected" && field(r, "assessed") === false).length;
