// #4411: the credit every answer of check_affected (its registry path), check_sbom and scan_manifest carries, once, with
// or without a match: LEGAL's two lines of 2026-12-23, word for word. OSV.dev is several databases, each with its own
// licence, so the line names them. Not on check_affected's CPE path: that answer is made from CPE data, NVD's or the CVE record's,
// and holds nothing of OSV.dev's.
//
// The API names the credit in its answer itself, as advisory_credits, from its release of 2026-12-30 on, behind a switch.
// Its lines then stand in notes in place of ours, and not in data as well: notes is never cut to fit, and in data they
// would cost a long list a row. Decided by the answer, never by a version or a date, so the credit is there once in
// either position of the switch.
export const LANGUAGE_CREDIT =
  "Advisory data converted by EchelonGraph from OSV.dev (https://osv.dev) and these databases: GitHub Advisory Database (https://github.com/advisories), PyPI Advisory Database (https://github.com/pypa/advisory-database), Go Vulnerability Database (https://pkg.go.dev/vuln/), Erlang Ecosystem Foundation CNA (https://cna.erlef.org), all CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/); RustSec Advisory Database (https://rustsec.org), CC0 1.0; Drupal Advisory Database (https://github.com/DrupalSecurityTeam/drupal-advisory-database), MIT; Gradle Advisory Database (https://github.com/gradle/advisory-database), Apache License 2.0.";
export const DISTRO_CREDIT =
  "Package data converted by EchelonGraph from OSV.dev, the Alpine Linux security database (https://secdb.alpinelinux.org), CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/), and Debian's security data (https://security-tracker.debian.org).";

// The two distributions whose data EchelonGraph loads. Any other ecosystem's answer carries the languages' line.
const DISTRO_ECOSYSTEM = /^\s*(alpine|debian)\s*(:|$)/i;
const DISTRO_PURL = /^\s*pkg:\/*(deb\/debian|apk\/alpine|alpine)\//i;

/** The credit of an answer about one package, by its ecosystem (Alpine:v3.20, Debian:12, npm). */
export function creditForEcosystem(ecosystem: string): string {
  return DISTRO_ECOSYSTEM.test(ecosystem) ? DISTRO_CREDIT : LANGUAGE_CREDIT;
}

/** The credits of an answer about a list: each line whose packages are in it, the languages' where the list is empty. */
export function creditsForPurls(purls: readonly string[]): string[] {
  const distro = purls.some((p) => DISTRO_PURL.test(p));
  const other = purls.length === 0 || purls.some((p) => !DISTRO_PURL.test(p));
  return [...(other ? [LANGUAGE_CREDIT] : []), ...(distro ? [DISTRO_CREDIT] : [])];
}

/** The credits an answer of the API names itself, or none. */
export function sentCredits(data: unknown): string[] {
  const v = typeof data === "object" && data !== null ? (data as Record<string, unknown>).advisory_credits : undefined;
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.trim() !== "") : [];
}

/** The credits for notes: the API's own, taken out of its answer, or ours where it names none. */
export function takeCredits(data: object, ours: string[]): string[] {
  const sent = sentCredits(data);
  delete (data as Record<string, unknown>).advisory_credits;
  return sent.length ? sent : ours;
}
