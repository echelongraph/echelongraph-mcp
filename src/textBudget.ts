// The text budget (#2783), and the structured result's (#3013): what a success may cost in each
// channel a client hands a model, and how an answer larger than that is cut. index.ts's
// `succeeded` builds every success's first text block with dataText (a tool that returns a list of
// rows names it with a TextCut), and its structured result with cutData (each tool names its lists
// in the order they are cut with a DataCut, and answering() hands the call's `full` and DataCut to
// `succeeded`). A module of its own, so a tool module can import its types,
// TEXT_BUDGET_DESCRIPTION and FULL_ARG without importing index.ts, which starts the stdio server
// when loaded.
import { AsyncLocalStorage } from "node:async_hooks";
import * as z from "zod";

// What a success costs in the channel a model reads is mostly its first text block, and through
// 2.6.2 that block was the API's JSON pretty-printed, whatever its size. Measured on production
// through https://mcp.echelongraph.io/mcp (2.6.2, 2026-10-04): search_cves {search: "openssl"} at
// its default limit was 133,300 characters of text, get_cve CVE-2021-44228 80,897, check_affected
// openssl 3.0.0 156,058 and linux_kernel 5.10.0 364,408, kev_recent at limit 200 105,925 and
// search_vendor_advisories "log4j" at limit 50 103,147, against #2467's ceiling of 60,000
// (mcp-server/test/text-bound.mjs). Claude Code warns past 10,000 tokens of tool output and past
// 25,000 saves the result to a file and hands the model its path instead; Anthropic's guidance to
// tool authors ("Writing effective tools for agents") is pagination, filtering and truncation with
// sensible defaults, steering the agent when a response is cut. The MCP spec (2025-06-18 and
// 2025-11-25, Tools, Structured Content) asks a tool that returns structuredContent to return it
// serialized in a text block too, as a SHOULD, for backwards compatibility, and SEP-1624 proposes
// content as the model-facing, token-efficient form and structuredContent as the machine-facing one.
//
// So the first text block is the API's JSON when it fits DATA_TEXT_BUDGET, half the ceiling, and
// cut when it does not (structuredContent.data, below, is cut on its own terms, never from this):
//   1. pretty-printed, as since 1.x, when that fits;
//   2. else the same JSON with each element of a list on a line of its own, which parses to the
//      same value, when that fits;
//   3. else, for a tool that names its list of rows (TextCut), each row cut as the tool's first
//      level says (the fields it keeps, every string in it to its first `clip` characters, ending
//      in "…", every list in it to its first `cap` entries); then, for a tool that names the
//      lists beside its rows (`sides`: check_affected's excluded sample, check_sbom's
//      not_sent_purls), the same level with those lists cut as it says; then each next level with
//      them cut; and when no level fits, the lists beside the rows that the tool names
//      beforeRows (#3272: cve_remediation's fixed_branches, patches and fix_references, which its
//      structured cut thins and leaves in the same order) are cut as each says, one after another,
//      then (3.1.0's phase A review, `capped`: fixed_branches) each entry's own list is cut to its
//      first c entries, the most that fit, every entry kept and marked as the structured cut
//      marks it, and then they lose entries from the end, the last named first, the room left
//      going back to c; then rows are left out of the
//      text, those the tool names first, then from the end, those it names last (leaveOutLast,
//      #2899: check_affected's KEV-listed and ransomware matches) only after every other, the note
//      naming each of those left out. A list the tool names beside its rows is cut before any row
//      leaves the text, and, unless it is named beforeRows, before any row field the first level
//      keeps (a list it does not name is cut only in step 4).
//      With outFirstBefore (#3269: check_sbom), the rows the tool names are cut to the leanest
//      level and leave first, as many as must, before any other row is cut to the level it names;
//   4. else every list keeps its first n entries, n halving, and then strings are cut too.
// Whenever the text is not the JSON whole, the note ends with one sentence, starting TEXT CUT,
// that says what the first text block leaves out, where structuredContent.data carries all of it,
// and how to read the rest in the text: the tool that returns one row, and what of it, and the page
// size or offset at which a page fits. The cut is deterministic: the same answer is cut the same way.
//
// The structured result, per client (#3013). Through 2.7.x structuredContent.data was the API's
// JSON whole, on the reading above that structuredContent is the machine-facing form. It is not, in
// the client the README gives first-class install steps: Claude Code hands the model
// structuredContent, not the text blocks (reproduced 2026-10-11 over raw JSON-RPC: get_cve
// CVE-2021-44228 was 65,540 characters of structuredContent beside a first text block of 23,759,
// and Claude Code refused it, "exceeds maximum allowed tokens", against its default
// MAX_MCP_OUTPUT_TOKENS of 25,000, and saved it to a file, so the model got a path, not an answer).
// The spec (MCP 2025-06-18, Tools, Structured Content) does not say which of the two a client gives
// the model. So the text cut above reached every client but that one. Since 3.0.0 the structured
// result is held to the same budget, STRUCTURED_BUDGET: the whole of it, envelope and notes with
// data, as compact JSON, since that is what such a client sizes. Past it, data is cut (cutData):
//   1. the lists the tool's DataCut names, step by step in its order. Where a step names thinning
//      levels (a list whose single entries are large: check_sbom's and scan_manifest's results,
//      check_affected's matches, cve_remediation's vendor_remediations, search_cves' and the
//      vendor-advisory tools' rows), every entry is first cut to the fields each level keeps, level
//      by level, all entries kept, so that no row leaves while thinning its detail would do; then
//      each step keeps the most entries that fit, every list in the step at most the same number,
//      its first ones, or for a list named with leaveOutFirst (check_sbom's results) those entries
//      the tool names leave first (the clean rows, counted in data.summary), then the last of the
//      rest, or for a step of series named keepNewest (exposure_radar's daily and weekly counts,
//      which the API sends oldest first) its last ones, the newest, the oldest leaving first; a
//      step that cannot fit even empty is emptied, and the next one is cut. A level can cut inside
//      each entry on its own terms (an EntryLevel, #3132: check_sbom's rows keep at most the same
//      number of matches, the most that fit, so only the rows with more lose any), and a step named
//      keepAll (#3139: cve_remediation's vendor_remediations) keeps every entry at its leanest level
//      while the later steps are cut, its entries leaving only once they all are; and a step named
//      with outFirst (#3269: check_sbom's results) sends the entries leaveOutFirst names out, cut
//      lean, before the others are cut past a given level, and has them back with the room left,
//      but (#3269's review, outFirst.floor) keeps them while the others, capped anyway, fit at a
//      floor; and a tool that pages names the page size at which a call of its first entries keeps
//      them all (PageAt.firstFit), counted as this cut would cut that call; #3269's second review:
//      with EntryLevel.floor and leaveAt's floor no entry's list goes below its floor, the entries
//      leave whole instead, chosen by fit, those DataCutStep.leaveLast holds kept first, and the
//      note names by id those of them that left (#3269's third review: those it holds first and
//      apart, and, where the tool gives the sentence, the sizes of calls of them alone that keep
//      every one, PageAt.againFit);
//   2. then every other list at the top level of data, the same way. A list inside an object of
//      data (get_cve's remediation summary, with fix_status, #2841) is cut only where a DataCut
//      names it, and none names get_cve's. Once a step fits, the room it leaves goes back to the
//      steps emptied before it, the last first, each the same way (scan_manifest's not_checked,
//      emptied while its rows were whole, keeps its entries once the thinned rows fit);
//   3. no string is shortened and no value changes: a thinned entry keeps some of its fields as
//      they are (every field a thinning level drops is optional in the outputSchema, so data still
//      validates against it), and no field outside the lists cut changes (the one field a cut
//      adds is an EntryLevel's mark, check_sbom's matches_truncated, which says what the row's own
//      cut left out, and which its outputSchema names); the envelope says
//      data_truncated true, truncated gives each list cut by its path in data with its total, the
//      number returned and, where its entries are thinned, thinned true, and the note ends with
//      sentences starting DATA CUT that say what was cut and to which fields, how to read the rest
//      (the offset or page size, where the tool pages: a page size the note says fits data whole
//      is counted on the entries whole, never on the thinned ones, #3013's review) and that the
//      same call with full: true returns data whole.
// The first text block is cut from the whole answer as before, not from the cut data: what it
// holds is unchanged for the clients that read it. full: true is for programs, which read data
// whole whatever its size; a client that sizes structured results, Claude Code among them, may
// still refuse such an answer past its own cap (MAX_MCP_OUTPUT_TOKENS raises Claude Code's).
// Rejected (#3013's decision of 2026-10-11): saying only that Claude Code gets files; cutting only
// for a client whose clientInfo.name is Claude Code (the same call would answer differently by
// client, and the next client to pass structuredContent on would get the 65,540 again); and dropping
// structuredContent (it loses the outputSchema check the spec recommends and the suite relies on).
export const DATA_TEXT_BUDGET = 30_000;
// What a note may say of reading one CVE's record through get_cve (#2802): get_cve's own first text
// block is cut too past the budget (each list to its first entries, every other field kept), and
// since #3013 so is its structured result's data, unless the call says full: true. A row tool's
// `whole` sentence starts with it.
export const GET_CVE_WHOLE =
  "get_cve returns any one of these CVEs' records, whole in its structuredContent.data with full: true, and in its first text block with every field (past 30,000 characters, each list cut to its first entries)";
// What every tool description says about it, one constant string (marketing-site
// lib/mcpToolClaims.test.ts folds only constant strings); the suite holds its number to
// DATA_TEXT_BUDGET's. It uses none of the words that check reviews as the page's own prose (how,
// when, does, have, on and the rest of its PROSE list), so no reviewed entry goes stale. #3013: the
// same length as 2.7.x's (203 characters), since several descriptions sit within ten characters of
// the floor the suite keeps under the client cut (#2924); FULL_ARG says the rest.
export const TEXT_BUDGET_DESCRIPTION =
  "Past 30,000 characters of JSON, the first text block holds data cut to fit, and the note says what the cut leaves out and where to read it (TEXT CUT); so is structured data (DATA CUT), unless full: true.";

const isPlainObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const field = (o: unknown, k: string): unknown => (isPlainObject(o) ? o[k] : undefined);
const listed = (xs: string[]): string => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

// What a row keeps at one level of a cut: the fields named (in the row's own order; [field,
// subfields] keeps a list of objects inside the row, each cut to its subfields, or an object, cut to
// its subfields: check_affected's leanest match keeps fixed_in_dispute without its note), every string to
// its first `clip` characters and, with `cap`, every list inside the row to its first `cap` entries.
export type RowKeep = readonly (string | readonly [string, readonly string[]])[];
export type TextCutLevel = { keep: RowKeep; clip: number; cap?: number };
// A list beside the rows (another top-level list in data) and how the text cuts it once the first
// level alone does not fit: each entry that is an object to the fields `keep` names, every string
// in it to its first `clip` characters, and the list to its first `cap` entries; and the tool's
// sentence for what the list still says, given how many entries the text keeps and how many the
// list holds (`said`). #3272: with `beforeRows`, the list stays whole at every level; once no level
// fits, it is cut as it says (the lists so named one after another, in their order in `sides`),
// and then its entries leave the text from the end, before any row does (the last so named first,
// each emptied before the next loses any).
// 3.1.0's phase A review: with `capped` (cve_remediation's fixed_branches, as its DataCut's step 2
// caps them), once every list named beforeRows is thinned and the text still does not fit, each
// entry's own list (`capped.list`, a package's ranges) is cut to its first c entries, c the most
// that fit beside the other lists as they stand, at least `least`, every entry kept and marked as
// the structured cut marks it (`mark`); only where even `least` does not fit do entries of the
// lists leave, and the room they leave goes back to c. `said` gives the sentence: c, the entries
// cut so (by `name`), and whether data is whole only with full: true.
export type TextSideCap = {
  list: string;
  least: number;
  mark: (entry: Record<string, unknown>, cap: number) => Record<string, unknown>;
  name: (entry: unknown) => string;
  said: (cap: number, names: readonly string[], full: boolean) => string;
};
export type TextSide = { list: string; keep?: RowKeep; clip?: number; cap?: number; said?: (inText: number, total: number, data: object) => string; beforeRows?: true; capped?: TextSideCap };
// A tool's cut: the list in data whose rows it cuts (`rows`), its levels, most kept first; the
// lists beside the rows and how each is cut (`sides`); the rows left out first when rows must go
// (`leaveOutFirst`: those whose `field` is one of `values`, in that order, and why that loses
// nothing); the rows left out last (`leaveOutLast`, #2899: those where any of `fields` is true,
// only once every other row is out, each named by its field `name` in the note when it leaves,
// and why they stay; #3284: or those `has` holds, which the note says they have as `said`, named
// by their `name` as runs of numbers with `runs`); the sentence naming the tool that returns one
// row whole; and the sentence saying how to read the rows left out in the text.
export type TextCut = {
  rows: string;
  levels: readonly TextCutLevel[];
  sides?: readonly TextSide[];
  leaveOutFirst?: { field: string; values: readonly string[]; why: string };
  leaveOutLast?: { fields: readonly string[]; name: string; why: string; has?: (row: unknown) => boolean; said?: string; runs?: true };
  // #3269: before any row is cut to levels[outFirstBefore], the rows leaveOutFirst names are cut
  // to the leanest level and then leave the text, as many as must (check_sbom: its clean and
  // not-assessed rows, before an affected row loses its matches).
  outFirstBefore?: number;
  whole?: string;
  page?: (inText: number, rows: number, data: object) => string;
};

// The JSON with each element of a list of objects, at the top or one level down, on a line of its
// own: the same value as JSON.stringify(data), without the indentation of every nested key.
function lined(v: Record<string, unknown>): string {
  const entry = (x: unknown): string =>
    Array.isArray(x) && x.some((e) => e !== null && typeof e === "object") ? `[\n${x.map((e) => `    ${JSON.stringify(e)}`).join(",\n")}\n  ]` : JSON.stringify(x);
  return `{\n${Object.entries(v)
    .map(([k, x]) => `  ${JSON.stringify(k)}: ${entry(x)}`)
    .join(",\n")}\n}`;
}

// A string's first n characters and "…", never splitting a surrogate pair.
const clipString = (s: string, n: number): string => {
  const end = n > 0 && /[\uD800-\uDBFF]/.test(s[n - 1]) ? n - 1 : n;
  return `${s.slice(0, end)}…`;
};
// What a cut left out, clipped and capped, for the sentence that says so. The structured cut's
// thinning (thinned, below) says nothing of it and passes none (3.0.2: through 3.0.1 each entry it
// thinned filled a Set of its own, discarded).
// whole (#4054): each list (or key) whose NCSC (Korea) records step 4 left out whole, by its path, with how many it
// held, how many it keeps and the ids of those it left out; wholeLeft, those records, in the answer's order (the
// candidates step 4 then keeps whole while they fit).
type CutStats = { left: Set<string>; clipped: number; capped: number; whole?: Map<string, { total: number; kept: number; out: string[] }>; wholeLeft?: unknown[] };
function cutValue(v: unknown, clip: number, cap: number, s?: CutStats): unknown {
  if (typeof v === "string") {
    if (v.length <= clip) return v;
    if (s) s.clipped++;
    return clipString(v, clip);
  }
  if (Array.isArray(v)) {
    if (s && v.length > cap) s.capped++;
    return v.slice(0, cap).map((x) => cutValue(x, clip, cap, s));
  }
  if (isPlainObject(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cutValue(x, clip, cap, s)]));
  return v;
}
// A RowKeep as the fields it names, each with its subfields (null: kept whole), built once per
// RowKeep (3.0.2: through 3.0.1, once per row cut; a 2,000-row answer's structured cut built it
// some 12,000 times). A RowKeep is never changed once built.
const wantedOf = (() => {
  const built = new WeakMap<RowKeep, Map<string, readonly string[] | null>>();
  return (keep: RowKeep): Map<string, readonly string[] | null> => {
    let wanted = built.get(keep);
    if (!wanted) built.set(keep, (wanted = new Map<string, readonly string[] | null>(keep.map((k) => (typeof k === "string" ? [k, null] : [k[0], k[1]])))));
    return wanted;
  };
})();
function cutRow(row: Record<string, unknown>, keep: RowKeep, level: TextCutLevel, s?: CutStats, prefix = ""): Record<string, unknown> {
  const wanted = wantedOf(keep);
  const cap = level.cap ?? Number.POSITIVE_INFINITY;
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(row)) {
    const v = row[k];
    if (!wanted.has(k)) {
      s?.left.add(`${prefix}${k}`);
      continue;
    }
    const sub = wanted.get(k);
    if (sub && Array.isArray(v)) {
      if (s && v.length > cap) s.capped++;
      out[k] = v.slice(0, cap).map((e) => (isPlainObject(e) ? cutRow(e, sub, level, s, `${prefix}${k}[].`) : cutValue(e, level.clip, cap, s)));
    } else if (sub && isPlainObject(v)) {
      // Round 11 (the round-10 verify's d5 F6): an object kept to its subfields.
      out[k] = cutRow(v, sub, level, s, `${prefix}${k}.`);
    } else {
      out[k] = cutValue(v, level.clip, cap, s);
    }
  }
  return out;
}
// #4054: NCSC (Korea)'s records are relayed WHOLE or not at all (NCSC's permission of 2026-12-05: "No derivative works
// (modifications) allowed"; core-backend serves their title and text whole or null). An NCSC-KR record is any object
// in get_cve's ncsc_kr_records, and any object whose authority is "ncsc-kr" (get_vendor_advisory's authority_record of
// vendor ncsc-kr): step 4 keeps such a record exactly as the API sent it, or leaves it out of the text whole, and the
// note says so; it never shortens a string of one ("…" inside NCSC's text) nor caps a list inside one. The structured
// cut (cutData) shortens no string anywhere, and leaves a list's entries out whole. test/authority-records.test.mjs
// holds both, with controls.
export const NCSC_KR_RECORDS_PATH = "ncsc_kr_records[]";
export function wholeOrNothing(path: string, v: unknown): boolean {
  return isPlainObject(v) && (path === NCSC_KR_RECORDS_PATH || v.authority === "ncsc-kr");
}
// Whether step 4's cut at n entries and clip characters would change v at all: a list in it longer than n, or a string
// longer than clip.
function cutChanges(v: unknown, n: number, clip: number): boolean {
  if (typeof v === "string") return v.length > clip;
  if (Array.isArray(v)) return v.length > n || v.some((x) => cutChanges(x, n, clip));
  if (isPlainObject(v)) return Object.values(v).some((x) => cutChanges(x, n, clip));
  return false;
}
const LEFT_WHOLE: unique symbol = Symbol("an NCSC-KR record left out whole");
const KEEP_NONE: ReadonlySet<unknown> = new Set();
// An NCSC-KR record's id, for the note that names those left out.
const recordId = (v: unknown): string => (isPlainObject(v) && typeof v.id === "string" && v.id ? v.id : "a record");
// Step 4: every list to its first n entries (and, with clip, every string to its first clip
// characters), recording the longest list cut at each path. An NCSC-KR record (wholeOrNothing) is kept
// unchanged or left out whole (LEFT_WHOLE: out of its list, or its key out of its object), and s.whole records it.
// #4054's review: a record the level would change (a string of it past clip, a list of it past n), or one past n in a
// list of NCSC-KR records (never capped at n: each is whole or out), is left out here and listed in s.wholeLeft, unless
// `keep` holds it: dataText then keeps each of those whole, in order, while the text still fits. Through the first
// build of 3.2.9 every such record left as soon as strings were clipped, room or not. #3273's review: the longest in the
// whole answer, the lists in the entries the cap leaves out included (longestPast). Through 3.1.1
// only the entries kept were read, so production's CVE-2021-44228 (2026-10-25), whose longest
// cpe_configurations[].nodes[].cpeMatch is 154 entries in its 16th configuration, read "(63) ...
// each named with its full length" at 8 kept, in the cve:// resource's note and truncated.
function capAll(v: unknown, n: number, clip: number, caps: Map<string, number>, s: CutStats, path: string, keep: ReadonlySet<unknown> = KEEP_NONE): unknown {
  const leftWhole = (x: unknown): typeof LEFT_WHOLE => {
    (s.wholeLeft ??= []).push(x);
    return LEFT_WHOLE;
  };
  if (wholeOrNothing(path, v)) return keep.has(v) || !cutChanges(v, n, clip) ? v : leftWhole(v);
  const whole = (at: string, total: number, kept: number, out: string[]) => {
    const w = (s.whole ??= new Map());
    const was = w.get(at);
    w.set(at, { total: Math.max(was?.total ?? 0, total), kept: Math.min(was?.kept ?? kept, kept), out: [...(was?.out ?? []), ...out] });
  };
  if (Array.isArray(v)) {
    // A list of NCSC-KR records is not capped at n: each entry past it is kept whole or left out whole, as one the
    // level would change is.
    const records = v.length > 0 && v.every((x) => wholeOrNothing(`${path}[]`, x));
    if (!records && v.length > n) caps.set(path, Math.max(caps.get(path) ?? 0, v.length));
    if (!records) for (let i = n; i < v.length; i++) longestPast(v[i], n, caps, `${path}[]`);
    const kept = (records ? v : v.slice(0, n)).map((x, i) => (records && i >= n && !keep.has(x) ? leftWhole(x) : capAll(x, n, clip, caps, s, `${path}[]`, keep)));
    const out = kept.filter((x) => x !== LEFT_WHOLE);
    if (out.length < kept.length) whole(path, v.length, out.length, v.filter((_, i) => kept[i] === LEFT_WHOLE).map(recordId));
    return out;
  }
  if (isPlainObject(v)) {
    const out: [string, unknown][] = [];
    for (const [k, x] of Object.entries(v)) {
      const at = path ? `${path}.${k}` : k;
      const c = capAll(x, n, clip, caps, s, at, keep);
      if (c === LEFT_WHOLE) whole(at, 1, 0, [recordId(x)]);
      else out.push([k, c]);
    }
    return Object.fromEntries(out);
  }
  return cutValue(v, clip, Number.POSITIVE_INFINITY, s);
}
// capAll's lengths for an entry the cap leaves out: every list in it longer than n, at its path,
// building nothing.
function longestPast(v: unknown, n: number, caps: Map<string, number>, path: string): void {
  if (wholeOrNothing(path, v)) return; // never cut inside: kept whole or left out whole
  if (Array.isArray(v)) {
    if (v.length > n) caps.set(path, Math.max(caps.get(path) ?? 0, v.length));
    for (const x of v) longestPast(x, n, caps, `${path}[]`);
  } else if (isPlainObject(v)) {
    for (const [k, x] of Object.entries(v)) longestPast(x, n, caps, path ? `${path}.${k}` : k);
  }
}
const CAP_LEVELS: readonly { n: number; clip: number }[] = [
  ...[128, 64, 32, 16, 8, 4, 2, 1].map((n) => ({ n, clip: Number.POSITIVE_INFINITY })),
  { n: 1, clip: 200 },
  { n: 0, clip: 50 },
];

// The sentence for a level of a TextCut: what each row leaves out.
function levelSaid(rows: string, n: number, level: TextCutLevel, s: CutStats): string {
  const parts: string[] = [];
  if (s.left.size) parts.push(`each of the ${n} rows of ${rows} in it leaves out ${listed([...s.left])}`);
  if (s.clipped) parts.push(`every string in a row longer than ${level.clip} characters keeps its first ${level.clip}, ending in "…"`);
  if (s.capped && level.cap !== undefined) parts.push(`every list in a row longer than ${level.cap} entries keeps its first ${level.cap}`);
  if (!parts.length) return "";
  const said = parts.join("; ");
  return `${said[0].toUpperCase()}${said.slice(1)}.`;
}

// The lists beside the rows, each cut as its TextSide says, and the sentences saying how: what its
// entries leave out, and how many of them the text keeps, then the tool's own sentence.
function cutSides(data: Record<string, unknown>, sides: readonly TextSide[]): { fields: Record<string, unknown>; said: string[] } {
  const fields: Record<string, unknown> = {};
  const said: string[] = [];
  for (const side of sides) {
    const v = data[side.list];
    if (!Array.isArray(v) || v.length === 0) continue;
    const clip = side.clip ?? Number.POSITIVE_INFINITY;
    const cap = side.cap ?? v.length;
    const s: CutStats = { left: new Set(), clipped: 0, capped: 0 };
    const level: TextCutLevel = { keep: side.keep ?? [], clip };
    const kept = v.slice(0, cap).map((e) => (side.keep && isPlainObject(e) ? cutRow(e, side.keep, level, s) : cutValue(e, clip, Number.POSITIVE_INFINITY, s)));
    fields[side.list] = kept;
    const parts: string[] = [];
    if (kept.length < v.length) parts.push(`in it, ${side.list} keeps its first ${kept.length} of ${v.length} entries`);
    if (s.left.size) parts.push(`each entry of ${side.list} in it leaves out ${listed([...s.left])}`);
    if (s.clipped) parts.push(`every string in ${side.list} longer than ${clip} characters keeps its first ${clip}, ending in "…"`);
    if (!parts.length) continue;
    const one = parts.join("; ");
    said.push(`${one[0].toUpperCase()}${one.slice(1)}.`);
    const own = side.said?.(kept.length, v.length, data);
    if (own) said.push(own);
  }
  return { fields, said };
}

// Where the cut JSON goes, as the sentence that opens what the note says of the cut names it: by
// default a tool result's first text block, beside a structuredContent.data that holds the answer
// whole. The cve:// resource has no first text block and no data beside its own, so it names its
// own place (resources.ts, #2801). `leftOut` says where the rows a cut leaves out of the text are
// (`which` says which they are); by default, in structuredContent.data only.
export type CutPlace = { opens: (chars: number) => string; leftOut?: (n: number, which: string) => string; full?: true };
export const FIRST_TEXT_BLOCK: CutPlace = {
  opens: (chars) =>
    `TEXT CUT: the API's answer is ${chars} characters of JSON, more than the ${DATA_TEXT_BUDGET} the first text block holds, so that block is cut, and structuredContent.data carries the answer whole.`,
};
// #3013: the first text block beside a structuredContent.data that is cut too (DATA CUT): the same
// text, cut the same way, and sentences that say data is whole only with full: true.
export const FIRST_TEXT_BLOCK_BESIDE_A_CUT: CutPlace = {
  opens: (chars) =>
    `TEXT CUT: the API's answer is ${chars} characters of JSON, more than the ${DATA_TEXT_BUDGET} the first text block holds, so that block is cut, and structuredContent.data carries the answer whole with full: true (DATA CUT, below).`,
  leftOut: (n, which) => `the other ${n} are left out of it${which}, and structuredContent.data holds them with full: true`,
  full: true,
};

// What step 4 cut, for a caller that states it as a structured result's truncated does (the cve://
// resource, #3013's review): each list it cut to its first entries, by its path in data (a dot
// between the names of an object and a list inside it, and [] for a list inside each entry of a
// list), with total, its length (for a list inside each entry, the longest), and returned, the
// most entries each keeps. Present only when step 4 cut a list; a cut of strings alone has none.
export type Capped = Record<string, { total: number; returned: number }>;

/** The first text block for `data` within DATA_TEXT_BUDGET, and the TEXT CUT sentence when it is cut. */
export function dataText(data: object, cut?: TextCut, place: CutPlace = FIRST_TEXT_BLOCK): { text: string; said: string; capped?: Capped } {
  const pretty = JSON.stringify(data, null, 2);
  if (pretty.length <= DATA_TEXT_BUDGET) return { text: pretty, said: "" };
  const layout = (v: unknown): string => (isPlainObject(v) ? lined(v) : JSON.stringify(v));
  const all = layout(data);
  if (all.length <= DATA_TEXT_BUDGET) return { text: all, said: "" };
  const head = place.opens(pretty.length);
  const say = (...xs: (string | undefined)[]) => [head, ...xs].filter((x): x is string => Boolean(x)).join(" ");
  let base: unknown = data;
  let rowsSaid = "";
  let sidesSaid: string[] = [];
  const rows = cut && isPlainObject(data) ? data[cut.rows] : undefined;
  if (cut && isPlainObject(data) && Array.isArray(rows) && rows.length > 0 && cut.levels.length > 0) {
    const n = rows.length;
    // The lists beside the rows, cut once; tried with the first level after it fails with them
    // whole, and with every later level. (Those named beforeRows, #3272, are cut only below.)
    const early = (cut.sides ?? []).filter((side) => !side.beforeRows);
    const sides = early.length ? cutSides(data, early) : { fields: {}, said: [] };
    const sided = sides.said.length > 0;
    const attempts = cut.levels.flatMap((level, i) => (i === 0 && sided ? [{ level, sided: false }, { level, sided: true }] : [{ level, sided }]));
    // The order rows leave the text in: those the tool names first (by value, in its order, each
    // from the end), then the rest from the end.
    const firstOut = cut.leaveOutFirst;
    const isNamed = (i: number) => firstOut !== undefined && firstOut.values.includes(String(field(rows[i], firstOut.field)));
    const lastOut = cut.leaveOutLast;
    const isLast = (i: number) => lastOut !== undefined && (lastOut.fields.some((f) => field(rows[i], f) === true) || lastOut.has?.(rows[i]) === true);
    // What a row named last has, as the note says it: "kev_listed or ransomware true" (#2899), or
    // the tool's own words (#3284: "a KEV-listed or ransomware match").
    const lastHas = lastOut ? (lastOut.said ?? `${orListed(lastOut.fields)} true`) : "";
    const lastWhose = lastOut ? (lastOut.said ? `with ${lastOut.said}` : `whose ${orListed(lastOut.fields)} is true`) : "";
    const lastWithout = lastOut ? (lastOut.said ? `without ${lastOut.said}` : `whose ${orListed(lastOut.fields)} is not true`) : "";
    const order: number[] = [];
    for (const value of firstOut?.values ?? []) {
      for (let i = n - 1; i >= 0; i--) if (field(rows[i], firstOut?.field ?? "") === value) order.push(i);
    }
    const named = order.length;
    const queued = new Set(order);
    for (let i = n - 1; i >= 0; i--) if (!queued.has(i) && !isLast(i)) order.push(i);
    for (let i = n - 1; i >= 0; i--) if (!queued.has(i) && isLast(i)) order.push(i);
    // Rows leave `cutRows` in that order, the first `upTo` of it at most, until the text fits; the
    // answer so cut, its sentences after those `said` gives for the number of named rows that left,
    // or undefined where it does not fit.
    const leaving = (
      cutRows: unknown[],
      beside: Record<string, unknown>,
      said: (namedOut: number, out: ReadonlySet<number>) => (string | undefined)[],
      upTo = n,
    ): { text: string; said: string } | undefined => {
      const lens = cutRows.map((r) => 4 + JSON.stringify(r).length);
      const emptyLen = lined({ ...beside, [cut.rows]: [] }).length;
      const textLen = (kept: number, sum: number) => (kept === 0 ? emptyLen : emptyLen + 2 + sum + 2 * kept);
      const out = new Set<number>();
      let sum = lens.reduce((t, x) => t + x, 0);
      for (const i of order.slice(0, upTo)) {
        if (textLen(n - out.size, sum) <= DATA_TEXT_BUDGET) break;
        out.add(i);
        sum -= lens[i];
      }
      const kept = cutRows.filter((_, i) => !out.has(i));
      const shown = lined({ ...beside, [cut.rows]: kept });
      if (kept.length === 0 || shown.length > DATA_TEXT_BUDGET) return undefined;
      const outFirst = [...out].filter(isNamed).length;
      // #2899: the rows left out are the last in order unless a row named last stayed behind them.
      const inOrder = [...out].every((i) => i >= n - out.size);
      // #3284: the same of the rows left out that the tool does not name first: the last of the
      // rest unless a row named last stayed behind them.
      const restOut = [...out].filter((i) => !isNamed(i));
      const restIdx = [...Array(n).keys()].filter((i) => !isNamed(i));
      const restInOrder = restOut.every((i) => restIdx.indexOf(i) >= restIdx.length - restOut.length);
      const butLast = lastOut ? ` but for any ${lastWhose}${lastOut.why ? ` (${lastOut.why})` : ""}, which leave it last` : "";
      // #3284: the rest, where a row named last stayed behind them: the last of those without one,
      // or, where rows named last left too, each without one and then the last of those with one
      // (said short: the note counts against the structured result's budget).
      const lastOutN = [...out].filter(isLast).length;
      const restOf = (m: number) =>
        restInOrder || !lastOut
          ? `, and the last ${m} of the rest`
          : lastOutN === 0
            ? `, and the last ${m} of the rest ${lastWithout}`
            : `, and ${m} of the rest: each ${lastWithout}, then the last ${lastOutN} ${lastWhose}`;
      const which =
        outFirst > 0
          ? `: the ${outFirst} whose ${firstOut?.field} is ${(firstOut?.values ?? []).join(" or ")} (${firstOut?.why})${out.size > outFirst ? restOf(out.size - outFirst) : ""}`
          : inOrder || !lastOut
            ? `, the last ${out.size} in order`
            : !lastOut.said
              ? `, the last ${out.size} in order${butLast}`
              : lastOutN === 0
                ? `, the last ${out.size} ${lastWithout}`
                : `: each ${lastWithout}, then the last ${lastOutN} ${lastWhose}`;
      const elsewhere = place.leftOut ? place.leftOut(out.size, which) : `the other ${out.size} are in structuredContent.data only${which}`;
      const left = out.size > 0 ? `Only ${kept.length} of the ${n} rows of ${cut.rows} are in it; ${elsewhere}.` : "";
      // #2899: each row named last that the text still leaves out, by name.
      const lastLeft = [...out].filter(isLast).sort((a, b) => a - b);
      const named_ = (): string => {
        if (!lastOut?.runs) return listed(lastLeft.map((i) => String(field(rows[i], lastOut?.name ?? "") ?? `${cut.rows}[${i}]`)));
        // #3284: by their numbers, in runs, at most OTHERS_LEFT_LISTED parts.
        const ids = lastLeft.map((i) => field(rows[i], lastOut.name)).map((v, j) => (typeof v === "number" ? v : lastLeft[j])).sort((a, b) => a - b);
        const r = runsSaid(ids);
        return `at ${lastOut.name} ${r.said}${r.more > 0 ? `, and ${r.more} more past ${lastOut.name} ${r.last}` : ""}`;
      };
      const lastSaid = lastOut && lastLeft.length ? `Of the rows left out of it, ${lastLeft.length} ${lastLeft.length === 1 ? "has" : "have"} ${lastHas}: ${named_()}.` : "";
      return { text: shown, said: say(...said(outFirst, out), left, lastSaid, cut.whole, out.size > 0 ? cut.page?.(kept.length, n, data) : undefined) };
    };
    let cutRows: unknown[] = [];
    let beside: Record<string, unknown> = data;
    for (const attempt of attempts) {
      const { level } = attempt;
      beside = attempt.sided ? { ...data, ...sides.fields } : data;
      sidesSaid = attempt.sided ? sides.said : [];
      // #3269: before any row is cut to the level outFirstBefore names, the rows leaveOutFirst
      // names are cut to the leanest level, the others kept at the level before, and then leave,
      // as many as must. Where even that does not fit, the cut goes on as it did through 3.0.2:
      // every row at the next level, then rows leaving, those named first.
      const li = cut.levels.indexOf(level);
      if (cut.outFirstBefore !== undefined && li === cut.outFirstBefore && li > 0 && named > 0 && attempt === attempts.find((a) => a.level === level)) {
        const prev = cut.levels[li - 1];
        const lean = cut.levels[cut.levels.length - 1];
        const s: CutStats = { left: new Set(), clipped: 0, capped: 0 };
        const sn: CutStats = { left: new Set(), clipped: 0, capped: 0 };
        // #3269's review: the named rows whose strings the lean level clips, or whose lists it
        // caps, by index, so the sentence says so of the ones kept (round 1 said only the fields
        // they leave out, and a clean row's 150-character purl came back clipped unsaid).
        const clippedAt = new Set<number>();
        const cappedAt = new Set<number>();
        const apart = rows.map((r, i) => {
          if (!isPlainObject(r)) return cutValue(r, prev.clip, prev.cap ?? Number.POSITIVE_INFINITY, s);
          if (!isNamed(i)) return cutRow(r, prev.keep, prev, s);
          const [clipped, capped] = [sn.clipped, sn.capped];
          const lean_ = cutRow(r, lean.keep, lean, sn);
          if (sn.clipped > clipped) clippedAt.add(i);
          if (sn.capped > capped) cappedAt.add(i);
          return lean_;
        });
        const extra = [...sn.left].filter((f) => !s.left.has(f));
        const apartSaid = (left: number, out: ReadonlySet<number>) => {
          const parts: string[] = [];
          if (extra.length) parts.push(`leave out ${listed(extra)} too`);
          if ([...clippedAt].some((i) => !out.has(i))) parts.push(`every string in each of them longer than ${lean.clip} characters keeps its first ${lean.clip}, ending in "…"`);
          if (lean.cap !== undefined && [...cappedAt].some((i) => !out.has(i))) parts.push(`every list in each of them longer than ${lean.cap} entries keeps its first ${lean.cap}`);
          return named - left > 0 && parts.length ? `The ${named - left} rows of ${cut.rows} in it whose ${firstOut?.field} is ${(firstOut?.values ?? []).join(" or ")} ${parts.join("; ")}.` : "";
        };
        const prevSaid = levelSaid(cut.rows, n, prev, s);
        const shown = lined({ ...beside, [cut.rows]: apart });
        if (shown.length <= DATA_TEXT_BUDGET) return { text: shown, said: say(prevSaid, apartSaid(0, new Set()), ...sidesSaid, cut.whole) };
        // Only the named rows leave here.
        const r = leaving(apart, beside, (left, out) => [prevSaid, apartSaid(left, out), ...sidesSaid], named);
        if (r) return r;
      }
      const s: CutStats = { left: new Set(), clipped: 0, capped: 0 };
      const cap = level.cap ?? Number.POSITIVE_INFINITY;
      cutRows = rows.map((r) => (isPlainObject(r) ? cutRow(r, level.keep, level, s) : cutValue(r, level.clip, cap, s)));
      rowsSaid = levelSaid(cut.rows, n, level, s);
      const shown = lined({ ...beside, [cut.rows]: cutRows });
      if (shown.length <= DATA_TEXT_BUDGET) return { text: shown, said: say(rowsSaid, ...sidesSaid, cut.whole) };
    }
    // No level fits. #3272: the lists the tool names beforeRows, whole until now, are cut as each
    // says, one after another in the order named, until the text fits with every row at the
    // leanest level; then they lose entries, from the end, the last named first, each emptied
    // before the next loses any (a DataCut's keepAll steps, in the same order); the note says
    // what each keeps.
    const spent = (cut.sides ?? []).filter((side) => side.beforeRows);
    for (const side of spent) {
      const one = cutSides(data, [side]);
      if (!one.said.length) continue;
      beside = { ...beside, ...one.fields };
      sidesSaid = [...sidesSaid, ...one.said];
      const shown = lined({ ...beside, [cut.rows]: cutRows });
      if (shown.length <= DATA_TEXT_BUDGET) return { text: shown, said: say(rowsSaid, ...sidesSaid, cut.whole) };
    }
    // 3.1.0's phase A review: the lists named with `capped` have each entry's own list cut to its
    // first c entries, the most that fit, before any entry of a list leaves (#3272's text emptied
    // fixed_branches once one package of some 400 ranges did not fit alone, while 3.0.2's every-list
    // cap kept 32 packages; data caps each package's ranges instead, and so does the text now).
    const capping = spent.filter((side) => side.capped && Array.isArray(beside[side.list]) && (beside[side.list] as unknown[]).length > 0);
    const caps = new Map<string, number>();
    const capList = (side: TextSide, v: unknown[], c: number): unknown[] =>
      v.map((e) => {
        const inner = isPlainObject(e) ? e[side.capped!.list] : undefined;
        return isPlainObject(e) && Array.isArray(inner) && inner.length > c ? { ...e, [side.capped!.list]: inner.slice(0, c), ...side.capped!.mark(e, c) } : e;
      });
    const longest = (v: unknown[], list: string) => v.reduce<number>((m, e) => Math.max(m, Array.isArray(field(e, list)) ? (field(e, list) as unknown[]).length : 0), 0);
    // The most c (from `least` up to the longest list less one) at which the text fits, or undefined.
    const mostCap = (side: TextSide, whole: unknown[], with_: Record<string, unknown>): number | undefined => {
      const at = (c: number) => lined({ ...with_, [side.list]: capList(side, whole, c), [cut.rows]: cutRows }).length <= DATA_TEXT_BUDGET;
      let lo = side.capped!.least;
      let hi = longest(whole, side.capped!.list) - 1;
      if (hi < lo || !at(lo)) return undefined;
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2);
        if (at(mid)) lo = mid;
        else hi = mid - 1;
      }
      return lo;
    };
    const uncapped = new Map<string, unknown[]>();
    for (const side of capping) {
      const whole = beside[side.list] as unknown[];
      uncapped.set(side.list, whole);
      const c = mostCap(side, whole, beside) ?? side.capped!.least;
      caps.set(side.list, c);
      beside = { ...beside, [side.list]: capList(side, whole, c) };
    }
    // The sentence for each capped list: c, and the entries whose own list it cut, by name.
    const capSaid = (): string[] =>
      capping.flatMap((side) => {
        const c = caps.get(side.list)!;
        const kept = (beside[side.list] as unknown[]).length;
        const inner = (e: unknown) => (Array.isArray(field(e, side.capped!.list)) ? (field(e, side.capped!.list) as unknown[]).length : 0);
        const names = uncapped.get(side.list)!.slice(0, kept).filter((e) => inner(e) > c).map(side.capped!.name);
        return names.length ? [side.capped!.said(c, names, place.full === true)] : [];
      });
    if (capping.length) {
      const shown = lined({ ...beside, [cut.rows]: cutRows });
      if (shown.length <= DATA_TEXT_BUDGET) return { text: shown, said: say(rowsSaid, ...sidesSaid, ...capSaid(), cut.whole) };
    }
    const before: string[] = [];
    for (const side of [...spent].reverse()) {
      const v = beside[side.list];
      if (!Array.isArray(v) || v.length === 0) continue;
      const total = Array.isArray(data[side.list]) ? (data[side.list] as unknown[]).length : v.length;
      const at = (k: number) => lined({ ...beside, [side.list]: v.slice(0, k), [cut.rows]: cutRows }).length;
      // Every entry of it does not fit (the text did not, as it stands): the most that do, or none.
      let k = 0;
      if (at(0) <= DATA_TEXT_BUDGET) {
        let hi = v.length - 1;
        while (k < hi) {
          const mid = Math.ceil((k + hi) / 2);
          if (at(mid) <= DATA_TEXT_BUDGET) k = mid;
          else hi = mid - 1;
        }
      }
      beside = { ...beside, [side.list]: v.slice(0, k) };
      before.push(k === 0 ? `${side.list} keeps none of its ${total} entries` : `${side.list} keeps its first ${k} of ${total} entries`);
      if (at(k) <= DATA_TEXT_BUDGET) break;
    }
    // The room the entries that left give back goes to the capped lists' c (as the structured cut's
    // giveBack does), the first named first.
    for (const side of capping) {
      const whole = uncapped.get(side.list)!;
      const kept = (beside[side.list] as unknown[]).length;
      const c = mostCap(side, whole.slice(0, kept), beside);
      if (c !== undefined && c > caps.get(side.list)!) {
        caps.set(side.list, c);
        beside = { ...beside, [side.list]: capList(side, whole.slice(0, kept), c) };
      }
    }
    if (before.length || capping.length) {
      if (before.length) sidesSaid = [...sidesSaid, `In it, ${listed(before)}, before any row of ${cut.rows} is left out.`];
      sidesSaid = [...sidesSaid, ...capSaid()];
      const shown = lined({ ...beside, [cut.rows]: cutRows });
      if (shown.length <= DATA_TEXT_BUDGET) return { text: shown, said: say(rowsSaid, ...sidesSaid, cut.whole) };
    }
    // Then rows leave the text, those the tool names first, then the rest from the end, until it
    // fits (#2899: those it names last only once every other row is out).
    const r = leaving(cutRows, beside, () => [rowsSaid, ...sidesSaid]);
    if (r) return r;
    base = { ...beside, [cut.rows]: cutRows };
  }
  // Step 4: lists, then strings. At the first level that fits, the NCSC-KR records it left out whole (s.wholeLeft)
  // are kept whole, in the answer's order, each one while the text still fits with it (#4054's review: room there is
  // is used, and only a record that does not fit is left out).
  let last = { text: all, caps: new Map<string, number>(), s: { left: new Set<string>(), clipped: 0, capped: 0 } as CutStats, n: 0, clip: 0 };
  for (const { n, clip } of CAP_LEVELS) {
    const keep = new Set<unknown>();
    const at = () => {
      const caps = new Map<string, number>();
      const s: CutStats = { left: new Set(), clipped: 0, capped: 0 };
      return { text: layout(capAll(base, n, clip, caps, s, "", keep)), caps, s, n, clip };
    };
    last = at();
    if (last.text.length > DATA_TEXT_BUDGET) continue;
    for (const r of [...(last.s.wholeLeft ?? [])]) {
      // It cannot fit if its own JSON is longer than the room left.
      if (JSON.stringify(r).length > DATA_TEXT_BUDGET - last.text.length) continue;
      keep.add(r);
      const tried = at();
      if (tried.text.length <= DATA_TEXT_BUDGET) last = tried;
      else keep.delete(r);
    }
    break;
  }
  const named = [...last.caps].slice(0, 8).map(([p, len]) => `${p || "the answer"} (${len})`);
  const more = last.caps.size > 8 ? `, and ${last.caps.size - 8} more` : "";
  const lists = last.caps.size ? `Every list in it keeps at most its first ${last.n} ${last.n === 1 ? "entry" : "entries"}: ${listed(named)}${more}, each named with its full length.` : "";
  const strings = last.s.clipped ? `Every string in it longer than ${last.clip} characters keeps its first ${last.clip}, ending in "…".` : "";
  // #4054: NCSC (Korea)'s records left out whole, never cut (wholeOrNothing).
  const wholes = [...(last.s.whole ?? new Map<string, { total: number; kept: number; out: string[] }>())];
  const out = wholes.reduce((t, [, w]) => t + (w.total - w.kept), 0);
  const ncscKr = wholes.length
    ? `NCSC (Korea)'s records are kept whole or left out whole, never cut, since NCSC's text is relayed whole or not at all: ${listed(wholes.map(([p, w]) => `${p || "the answer"} keeps ${w.kept} of its ${w.total} (${w.out.join(", ")} ${w.out.length === 1 ? "does" : "do"} not fit whole)`))}; the answer whole (structuredContent.data with full: true) holds ${out === 1 ? "the one" : `the ${out}`} left out.`
    : "";
  const said = say(rowsSaid, ...sidesSaid, lists, strings, ncscKr, cut?.whole);
  if (last.caps.size === 0 && wholes.length === 0) return { text: last.text, said };
  const capped: Capped = Object.fromEntries([...last.caps].map(([p, len]) => [p || "the answer", { total: len, returned: Math.min(last.n, len) }]));
  for (const [p, w] of wholes) capped[p || "the answer"] = { total: Math.max(w.total, capped[p || "the answer"]?.total ?? 0), returned: w.kept };
  return { text: last.text, said, capped };
}


// ── The structured result's budget (#3013) ──
//
// What a success's structured result may cost, all of it (the envelope, its notes and data), as
// compact JSON, which is how a client that hands structuredContent to a model reads it: the same
// number as the first text block's. See "The structured result, per client" above.
export const STRUCTURED_BUDGET = DATA_TEXT_BUDGET;

// The entries a list cut leaves out first, before the last of the rest (check_sbom's clean rows,
// which data.summary counts), and why that loses nothing.
export type LeaveOutFirst = { field: string; values: readonly string[]; why: string };
// One step of a cut: the lists it cuts, each by its path in data ("a.b" for a list inside an
// object of data), each to at most the same number of entries. With `thin`, before any entry
// leaves, every entry is cut to the fields each level names, level by level, the leanest last, as
// a TextCut level names them (a [field, subfields] pair cuts each object of a list in the entry to
// its subfields), but with no string shortened and no list in an entry capped; then entries leave
// from the leanest level. With `keepNewest` (#3013's review), the step's lists are series the API
// sends oldest first (exposure_radar's shadow_ai.observed.trend_30d, ORDER BY d ASC in core-backend
// shadowctlog/store.go, and kev_exposure.trend, ORDER BY wk in kevexposure/store.go
// statsTrendSQL): each keeps its last entries, the newest, its oldest leaving first, so a cut
// series still ends at the latest day or week, and the note says it keeps the newest. The data is
// never reordered.
//
// #3132: a level of `thin` is the fields it keeps (RowKeep), or an EntryLevel, which also cuts
// inside each entry on that entry's own terms. Through 3.0.0 every level was a RowKeep, and the
// same for every entry, so check_sbom's one level (SBOM_ROW_THIN) kept every match object of every
// row, and a single row still past the budget so thinned (linux-libc-dev 6.1.55-1's 200 matches,
// 42,417 characters thinned; magento/community-edition 2.3.0's 200) left, and every row after it
// with it: a Debian 12 SBOM of five affected rows kept 1, one large purl alone kept none. An
// EntryLevel with `capped` names a list inside each entry (check_sbom's matches) and caps it in
// every entry at the same number m, the most that fit with every entry kept, so only the entries
// with more than m lose any of it, the largest first; `mark` gives the fields an entry carries
// beside those kept (check_sbom's per-row matches_truncated: the row's own total, the number its
// matches keep, and what the matches cut held), given the entry whole and m (Infinity at a level
// that caps nothing); `said` is the clause the DATA CUT sentence adds for the level. Only at the
// leanest level do entries leave, as before.
//
// #3132's review: `least` is the smallest cap at which a capped level is taken; below it the next
// level is tried (check_sbom's SBOM_ROW_THIN capped is passed rather than kept with no match, where
// the compact level after it still holds some).
//
// #3270: `pick` says which `cap` entries of the capped list an entry keeps, by their index in its
// list whole; they stay in their order in the list. Without it an entry keeps its first `cap`.
// check_sbom's rows keep their KEV-listed and ransomware matches first, then the highest
// effective_score: through 3.0.2 a row kept its first m in the API's order (highest effective_score
// first), so magento/community-edition 2.3.0's KEV-listed CVE-2025-54236, at position 21 of its 200
// matches, was cut whenever m was 21 or less, and only matches_truncated named it.
//
// #3269's second review: `floor` is the fewest entries of the capped list each entry keeps at this
// level, whatever the cap: an entry keeps max(cap, floor(entry)) of them (check_sbom's matchFloor:
// a row's KEV-listed and ransomware matches and 10 more), so a capped row never goes below it;
// `said` is then told whether any entry's floor is above the cap (`raised`). `below` is the clause
// for an entry kept under its floor, which only DataCutStep.leaveAt's `floor` does, for the one
// entry kept where not even it fits at its floor.
export type EntryLevel = {
  keep: RowKeep;
  capped?: string;
  least?: number;
  floor?: (entry: unknown) => number;
  pick?: (inner: readonly unknown[], cap: number) => readonly number[];
  mark?: (whole: Record<string, unknown>, cap: number) => Record<string, unknown>;
  said?: (cap: number, raised?: boolean) => string;
  below?: (cap: number) => string;
};
export type ThinLevel = RowKeep | EntryLevel;
// #3139: with `keepAll`, the step's entries are thinned level by level as above, but none leaves
// in it: when even its leanest level does not fit with every entry, every entry is kept at that
// level and the cut goes on to the next steps; only once every later step is cut, and the result is
// still past the budget, do this step's entries leave (cve_remediation's vendor_remediations: its
// fixed_branches and patches are cut before any advisory leaves, so CVE-2023-44487 keeps all 20
// advisories thinned, where 3.0.0 kept 2 and fixed_branches whole).
//
// #3132's review: three more, for check_sbom's and scan_manifest's lists.
//  - `leaveAt`: when not even the leanest level keeps every entry, the entries leave at this level
//    of `thin` (its index), capped at `cap` where it caps, not at the leanest. Once entries leave
//    anyway, the page sentence names a page size whose rows come back with that level's detail; at
//    the leanest level (check_sbom's cve_ids-only rows) a page of that size came back with none.
//  - `giveBack`: once the cut is settled, the step's entries, in their order in data, take back
//    detail while the result fits: each the richest level of `thin` above its own that fits, a
//    capped level at the most entries that fit, stopping at the first entry that takes back none.
//  - `whole`: each list of the step keeps all its entries or none, never its first ones
//    (data.not_sent_purls: a client retries the list, and its first entries are not it).
//
// #3269: `outFirst`. Through 3.0.2 every entry went down the levels of `thin` together, and only at
// the leanest did those leaveOutFirst names leave first, so check_sbom kept every clean row by
// cutting the affected rows' matches: 150 purls, 40 of them affected, kept all 150 rows and the
// matches of 2 of the 40 affected (3.0.0 kept 56 rows, all 40 affected with every match). With
// `outFirst`, before any entry is cut to thin[before], the entries leaveOutFirst names are cut to
// `level` (the others staying at thin[before - 1], a level that caps nothing), then leave, in its
// order, as many as must; only once all of them have left do the others go on to thin[before]. When
// the cut is settled and the others have taken back what they can (giveBack), the entries that left
// so come back, cut to `level`, the last to leave first, as many as fit.
//
// #3269's review: with `floor`, the named entries leave first only to keep the others uncapped,
// not to raise a cap the others are cut to anyway. Through round 1, once the others had to be
// capped, the cap was the most that fit with every named entry gone, so it took all the room and
// they came back only into what was left: linux-libc-dev 6.1.55-1 with 100 clean Debian purls kept 1
// row of 101 (3.0.2 kept all 101). Now, where the others do not fit uncapped even with every named
// entry gone, the named entries stay, cut to `level`, while the others fit at the floor: each
// capped level from thin[before] to thin[floor.at] is tried with every entry kept, at the most
// inner entries m that fit, from the level's `least`, each entry keeping its own EntryLevel.floor
// at least (for check_sbom, a row's KEV-listed and ransomware matches and SBOM_LEAVING_CAP more).
// Only where even thin[floor.at] at its least does not fit with them do named entries leave, as
// many as must for it to; and only where it does not fit with every one of them gone does the cut
// go on, every other entry still at its floor or above, to leave at leaveAt.
//
// #3269's second review (DO-NOT-SHIP on the first): "the cut goes on as before" took the cap below
// the floor where the floor did not fit even with every named entry gone, down to a cap of 1 at
// thin[1] and 0 at thin[2], and then to the levels that keep no inner list, every row kept with one
// match or none: five Debian 12 purls beside 150 of an image's (40 affected) kept 45 affected rows,
// 1 with any match, where 3.0.2 kept 26 rows, 22 with every match. Each capped level now holds the
// floor itself (EntryLevel.floor), so floor.at names only the leanest level the named entries stay
// for; where even it does not fit with all of them gone, the others leave whole at leaveAt (whose
// `floor` keeps every level past it out while an entry not named has inner entries).
export type OutFirst = { before: number; level: ThinLevel; floor?: { at: number } };
// #3269's second review: of the entries leaveOutFirst does not name, those `has` holds leave last
// (check_sbom: a row with a KEV-listed or ransomware match), each group from the end, and where
// leaveAt has a floor the entries kept are chosen in the reverse of that order, by fit (cutData's
// keptByFit), so one too large to fit beside them leaves before the rest; `said` names
// them in the note, `id` is the field the note names a left entry by (its position from 1 where an
// entry has none), `rest` what one and several of the entries not named are (check_sbom: affected
// or undetermined rows), and `chosen` how the entries kept are chosen (cutData's keptByFit).
//
// #3269's third review: the note named the entries that left in one list, by id, and counted those
// `has` holds, so a client checking them again in id order (workload_triage, 5 calls at most)
// reached the KEV-bearing ones last: on old unpatched Debian images 119 of 255 rows with a
// KEV-listed match were read after its re-checks. The note now names the entries `has` holds first
// and apart, then the others (othersLeftSaid), and `again`, where the tool gives it, says how to
// call them again, in that order, so that each call keeps every one (PageAt.againFit: counted for
// those entries, where the page sentence's N holds for the first N of the call's own entries
// only, and re-check calls of N dropped 504 of 2,540 rows on realistic images): the sizes of the
// first `againCalls` calls, each the most of the rest that fits (firstFit over the entries left, in
// that order), then M, the most such that any M of the rest in a row fit; and the entries that go
// in a call of their own (not even one fits at its floor beside the result). `noteOver`, given the
// entries `left` and this call's, gives for m the most characters the note of a call of m of
// `left` alone can take past this call's note (negative where less: check_sbom's Affected sentence
// names the call's first 25 affected components, and a call of m rows names m at most;
// match_batch.ts affectedSaidOver).
export type Again = { k: number; sizes: readonly number[]; m: number; alone: string; aloneCount: number };
export type LeaveLast = {
  has: (entry: unknown) => boolean;
  said: string;
  id: string;
  rest: readonly [string, string];
  chosen: string;
  again?: (a: Again) => string;
  againCalls?: number;
  noteOver?: (left: readonly unknown[], all: readonly unknown[]) => (m: number) => number;
};
export type DataCutStep = {
  lists: readonly string[];
  leaveOutFirst?: LeaveOutFirst;
  leaveLast?: LeaveLast;
  thin?: readonly ThinLevel[];
  keepNewest?: true;
  keepAll?: true;
  // #3269's second review: with `floor`, no level of `thin` past `level` is taken while an entry
  // that leaveOutFirst does not name holds any entry of that level's capped list (each would keep
  // none of it, below its EntryLevel.floor): the entries leave at `level` instead, whole; and where
  // not even one fits there, the one the leaving order keeps last stays, its capped list at the most
  // that fit (EntryLevel.below), else at the first later level that fits.
  leaveAt?: { level: number; cap: number; floor?: true };
  giveBack?: true;
  whole?: true;
  outFirst?: OutFirst;
};
// What data keeps of each list cut, by its path in data: its entries in the answer, the entries
// data holds, and thinned, true when each of them is cut to some of its fields (absent otherwise).
export type Truncated = Record<string, { total: number; returned: number; thinned?: true }>;
// What a DataCut's page sentence is told besides truncated and data (#3013's review): the fields
// each thinned list's entries keep (`keeps`, by its path), and `wholeFit`, how many of a list's
// first entries, each whole (not thinned), the structured result holds within STRUCTURED_BUDGET
// with the rest of data whole, its note as the call's own without the DATA CUT sentences, and no
// truncated. A page sentence that names a page size fitting data whole counts it so: a page of the
// thinned entries' number comes back thinned again.
//
// #3269's review: `firstFit`, for a list a step thins (check_sbom's results): the most first
// entries n such that a call answering only the first n' of them, for every n' up to n, keeps
// every one of them, as this cut would cut that call (see firstFit in cutData). Through round 1 the
// page sentence named the number of entries data kept, which a call of that many purls need not
// keep: Juice Shop 11.1.2 with magento/community-edition 2.3.0 said "check 19 or fewer purls per
// call", and a call of its first 19 purls kept 14 of them.
//
// #3269's third review: `againFit`, for the entries of that list a LeaveLast step sent out, in the
// order the note names them (`seq`, by index in the list), how calls of them alone, in that order,
// each keep every one of them, as this cut would cut such a call, counted as firstFit counts a call
// (each entry at its floor, this call's envelope and note, with LeaveLast.noteOver for the note's
// own sentences of those entries): `sizes`, the first LeaveLast.againCalls calls', each the most
// of the entries left that fit; `m`, for the entries after those, the most such that any m of them
// in a row fit (0 where none is left); and `alone`, the entries of `seq` that do not fit at their
// floor even alone, which it leaves out of those calls (a call of one of them alone keeps it under
// its floor). A call of fewer entries in a row than one of these sizes keeps every one too.
export type AgainFit = { sizes: number[]; m: number; alone: number[] };
export type PageAt = {
  keeps: Readonly<Record<string, RowKeep>>;
  wholeFit: (path: string) => number;
  firstFit: (path: string) => number;
  againFit: (path: string, seq: readonly number[]) => AgainFit;
};
// The clause of a paging tool's DATA CUT sentence that names the page size whose rows fit data
// whole, given PageAt.wholeFit for its rows (search_cves, search_vendor_advisories).
export const wholePage = (n: number): string =>
  n > 0
    ? `a page of ${n} ${n === 1 ? "row" : "rows"} or fewer like these fits data whole.`
    : `even a page of one row like these is past ${STRUCTURED_BUDGET} characters with that row whole, so its data is cut too.`;
// A tool's cut of its structured result's data: the steps, in the order they are cut, and, for a
// tool that pages or names where a thinned entry's fields are, the sentence that says how to read
// what the cut leaves out.
// #3672's review: `maps` names the maps at the top level of data that a step may cut as it cuts a
// list (cve_intel's github_repo_classifications, keyed by source_url): each is cut as the list of
// its entries in its key order, one key and its value each, its first ones kept, and is written back
// a map of those it keeps; truncated and the DATA CUT sentence name it by its key, as a list's.
export type DataCut = { steps: readonly DataCutStep[]; page?: (truncated: Truncated, data: object, at: PageAt) => string; maps?: readonly string[] };
// A tool that names no list: only step 2 (every list at the top level of data) cuts its data.
export const NO_DATA_CUT: DataCut = { steps: [] };

// The call being answered: its full argument and its tool's DataCut. Each tool's handler runs
// inside answering(), and index.ts's succeeded reads it with answeringNow(), so no tool module
// passes either through its own functions (runtime.ts's request scope works the same way).
type Answering = { full: boolean; cut: DataCut };
const calls = new AsyncLocalStorage<Answering>();
export function answering<T>(full: unknown, cut: DataCut, fn: () => T): T {
  return calls.run({ full: full === true, cut }, fn);
}
export const answeringNow = (): Answering | undefined => calls.getStore();

// The argument every tool takes (#3013), and what it says, one constant string. It names no other
// tool and directs no model (test/description-policy.test.mjs reads inputSchema descriptions too).
export const FULL_ARG_DESCRIPTION =
  "true: data in the structured result is the answer whole, however long. Without it, a structured result past 30,000 characters of JSON has its data cut (DATA CUT): in an order the note states, the entries of its longest lists keep only some of their fields, and then the lists only some of their entries; data_truncated is true, and truncated gives each list cut with its total, the number returned and whether its entries are thinned. Whole data is for a program; a client that sizes structured results, as Claude Code does against MAX_MCP_OUTPUT_TOKENS, can refuse an answer past its cap.";
export const FULL_ARG = z.boolean().optional().describe(FULL_ARG_DESCRIPTION);

// One list of data as a cut reads it, at one level of thinning (none, or the fields `thin`
// names): its entries, the order they leave in (those leaveOutFirst names, value by value, each
// from the end, then the rest from the end; with `newest`, a series sent oldest first, from the
// start instead, so the last entries stay), and, for keeping k of them, the characters of their
// JSON between the list's brackets.
type CutList = {
  path: string;
  at: readonly string[];
  n: number;
  firstOut?: LeaveOutFirst;
  thin?: RowKeep;
  // #3132: the clause an EntryLevel's `said` gives for the cap it was cut at.
  thinSaid?: string;
  newest?: true;
  named: number;
  // #3132's review: the level of the step's `thin` the entries are cut to (absent: whole) and the
  // cap it was cut at; and the entries that took back detail (giveBack), by their index in the
  // list, each with its level and cap. chars counts the entries without those.
  level?: number;
  cap: number;
  over: Map<number, GivenBack>;
  // #3269: the fields the entries leaveOutFirst names are cut to (outFirst's level), where they are
  // cut apart from the others, and whether entry i is one of them.
  outThin?: RowKeep;
  isNamed: (i: number) => boolean;
  // #3269's second review: the step's LeaveLast; the entries not named that leave when k are kept,
  // and `below`, where the one entry kept is under its floor (leaveAt's floor). #3269's third
  // review: those LeaveLast.has holds (`held`) apart from the others (`rest`), each by index in
  // the list, ascending by `id`, its LeaveLast.id (or position from 1, `byPosition`).
  leaveLast?: LeaveLast;
  othersOut: (k: number) => { held: number[]; rest: number[]; id: (i: number) => number; byPosition: boolean };
  below?: true;
  // The order the entries leave in, by index, and one entry's characters as cut.
  order: readonly number[];
  charsOf: (i: number) => number;
  // The same list, its entries cut the same way (and not cut again), leaving in `order`.
  withOrder: (order: readonly number[]) => CutList;
  chars: (k: number) => number;
  kept: (k: number) => number[];
  keep: (k: number) => unknown[];
};
// An entry that took back detail (#3132's review): the entry so cut, its level of the step's `thin`
// and cap, and the fields and clause the DATA CUT sentence says of it.
type GivenBack = { entry: unknown; level: number; cap: number; keep: RowKeep; said?: string };
// A level as its fields, and what it does inside each entry (#3132).
const levelOf = (l: ThinLevel): EntryLevel => (Array.isArray(l) ? { keep: l as RowKeep } : (l as EntryLevel));
// The cap an entry is cut to at a level: `cap`, or the entry's floor where that is more (#3269's
// second review: EntryLevel.floor), unless `below` (leaveAt's floor, for the one entry kept).
const capFor = (lv: EntryLevel, e: unknown, cap: number, below?: true): number => (lv.floor && !below ? Math.max(cap, lv.floor(e)) : cap);
const thinned = (e: unknown, level: ThinLevel, cap = Number.POSITIVE_INFINITY, below?: true): unknown => {
  if (!isPlainObject(e)) return e;
  const lv = levelOf(level);
  const { keep, capped, mark, pick } = lv;
  const c = capFor(lv, e, cap, below);
  const t = cutRow(e, keep, { keep, clip: Number.POSITIVE_INFINITY });
  const inner = capped ? t[capped] : undefined;
  if (capped && Array.isArray(inner) && inner.length > c) {
    // cutRow keeps every entry of the list, in order, so inner[j] is the thinned e[capped][j].
    const whole = e[capped];
    t[capped] = pick && Array.isArray(whole) && whole.length === inner.length ? pick(whole, c).map((j) => inner[j]) : inner.slice(0, c);
  }
  return mark ? { ...t, ...mark(e, c) } : t;
};
const innerOf = (e: unknown, capped: string | undefined): number => (capped !== undefined && Array.isArray(field(e, capped)) ? (field(e, capped) as unknown[]).length : 0);
// The longest list named `capped` inside any entry of a list (#3132): the cap a level starts below.
const longestInside = (v: unknown, capped: string): number =>
  Array.isArray(v) ? v.reduce<number>((m, e) => Math.max(m, Array.isArray(field(e, capped)) ? (field(e, capped) as unknown[]).length : 0), 0) : 0;
// An entry JSON cannot write (undefined) is written null in a list.
const entryChars = (e: unknown): number => JSON.stringify(e)?.length ?? 4;
const listOf = (data: Record<string, unknown>, at: readonly string[]): unknown => at.reduce<unknown>((o, k) => field(o, k), data);
// 3.0.2: a list's entries are measured, thinned, only when the cut first asks how many characters
// some of them take (chars), each thinned, measured and let go; and thinned to be kept only when
// the cut asks for them (keep), only those it keeps, each once. Through 3.0.1 every list the cut
// tried held every entry thinned for as long as the cut ran, and a level that caps a list inside
// each entry thinned every entry at no cap before it tried any: on a 2,000-row check_sbom answer
// (test/http-memory.test.mjs's) the structured cut allocated 108 MB, against 18 MB on 3.0.0 and 24
// MB now (V8's sampling heap profiler, collected objects included). What is measured and kept is
// the same: each entry thinned as before, its characters summed as before.
// #3269: with `outLevel`, the entries firstOut names are cut to it instead (DataCutStep.outFirst).
// #3269's second review: with `last`, the entries not named that it holds leave after those it does
// not (DataCutStep.leaveLast); with `below`, each entry is cut to `cap` under its floor.
function listAt(
  data: Record<string, unknown>,
  path: string,
  firstOut?: LeaveOutFirst,
  level?: ThinLevel,
  newest?: true,
  cap = Number.POSITIVE_INFINITY,
  levelAt?: number,
  outLevel?: ThinLevel,
  last?: LeaveLast,
  below?: true,
  ordered?: readonly number[],
  shared?: { made: unknown[]; lens?: number[] },
): CutList | undefined {
  const at = path.split(".");
  const v = listOf(data, at);
  if (!Array.isArray(v) || v.length === 0) return undefined;
  const n = v.length;
  const isNamed = (i: number): boolean => firstOut !== undefined && firstOut.values.includes(field(v[i], firstOut.field) as string);
  const cutOne = (i: number): unknown => (outLevel && isNamed(i) ? thinned(v[i], outLevel) : level ? thinned(v[i], level, cap, below) : v[i]);
  const cache = shared ?? { made: [] as unknown[] };
  const made = cache.made;
  const entry = (i: number): unknown => {
    if (!level && !outLevel) return v[i];
    if (!(i in made)) made[i] = cutOne(i);
    return made[i];
  };
  const thin = level ? levelOf(level).keep : undefined;
  // A capped level's clause only where its cap cuts an entry's list (#3139's review: a package
  // with one range is not "at most its first 1"), each entry at its own floor or more (#3269's
  // second review), and told whether some entry's floor is above the cap.
  const lv = level ? levelOf(level) : undefined;
  const bites = lv?.capped === undefined || v.some((e) => innerOf(e, lv.capped) > capFor(lv, e, cap, below));
  const raised = lv?.capped !== undefined && lv.floor !== undefined && !below && v.some((e) => innerOf(e, lv.capped) > cap && (lv.floor as (e: unknown) => number)(e) > cap);
  const thinSaid = lv && bites ? (below ? (lv.below ?? lv.said)?.(cap) : lv.said?.(cap, raised)) : undefined;
  // The indices in the order they leave: from the end, or, for a series kept newest, from the start;
  // those firstOut names first, value by value; then, with `last`, the others it does not hold,
  // then those it holds.
  const leavingOrder = (i: number) => (newest ? i : n - 1 - i);
  const order: number[] = [];
  for (const value of firstOut?.values ?? []) for (let j = 0; j < n; j++) if (field(v[leavingOrder(j)], firstOut?.field ?? "") === value) order.push(leavingOrder(j));
  const named = order.length;
  const queued = new Set(order);
  const held = (i: number): boolean => last !== undefined && last.has(v[i]);
  for (const late of last ? [false, true] : [false]) for (let j = 0; j < n; j++) if (!queued.has(leavingOrder(j)) && (!last || held(leavingOrder(j)) === late)) order.push(leavingOrder(j));
  // #3269's second review: an order the cut chose (the rows kept by fit, cutData), named first.
  if (ordered && ordered.length === n) order.splice(0, n, ...ordered);
  // The characters of the entries in the order they leave, summed: leaving[j] is the first j's.
  let leaving: number[] | undefined;
  const lensOf = (): number[] => {
    if (cache.lens) return cache.lens;
    const lens: number[] = [];
    for (let i = 0; i < n; i++) lens.push(entryChars(i in made ? made[i] : cutOne(i)));
    cache.lens = lens;
    return lens;
  };
  const sums = (): number[] => {
    if (leaving) return leaving;
    const ls = lensOf();
    leaving = [0];
    for (const i of order) leaving.push(leaving[leaving.length - 1] + ls[i]);
    return leaving;
  };
  const kept = (k: number) => Math.max(0, Math.min(n, k));
  const over = new Map<number, GivenBack>();
  const keptAt = (k: number): number[] => {
    const out = new Set(order.slice(0, n - kept(k)));
    return Array.from({ length: n }, (_, i) => i).filter((i) => !out.has(i));
  };
  return {
    path,
    at,
    n,
    firstOut,
    thin,
    ...(thinSaid ? { thinSaid } : {}),
    ...(newest ? { newest } : {}),
    named,
    ...(levelAt !== undefined ? { level: levelAt } : {}),
    cap,
    over,
    ...(outLevel && named > 0 ? { outThin: levelOf(outLevel).keep } : {}),
    isNamed,
    ...(last ? { leaveLast: last } : {}),
    othersOut: (k) => {
      const out = order.slice(0, n - kept(k)).filter((i) => !isNamed(i));
      const own = (i: number): unknown => (last ? field(v[i], last.id) : undefined);
      const byPosition = out.some((i) => typeof own(i) !== "number" || !Number.isFinite(own(i) as number));
      const id = (i: number): number => (byPosition ? i + 1 : (own(i) as number));
      const asc = (xs: number[]) => xs.sort((a, b) => id(a) - id(b));
      return { held: asc(out.filter(held)), rest: asc(out.filter((i) => !held(i))), id, byPosition };
    },
    ...(below ? { below } : {}),
    order,
    charsOf: (i) => lensOf()[i],
    withOrder: (o) => listAt(data, path, firstOut, level, newest, cap, levelAt, outLevel, last, below, o, cache) as CutList,
    chars: (k) => {
      const l = sums();
      return l[n] - l[n - kept(k)] + Math.max(0, kept(k) - 1);
    },
    kept: keptAt,
    keep: (k) => keptAt(k).map((i) => (over.has(i) ? over.get(i)?.entry : entry(i))),
  };
}
// `o` with the list at `at` replaced by `v`, each object on the way copied, its keys in their order.
function withList(o: Record<string, unknown>, at: readonly string[], v: unknown[]): Record<string, unknown> {
  const [k, ...rest] = at;
  return { ...o, [k]: rest.length ? withList(o[k] as Record<string, unknown>, rest, v) : v };
}
const orListed = (xs: readonly string[]): string => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} or ${xs[xs.length - 1]}`);
// The fields a thinning level keeps, as a sentence says them.
const keepSaid = (keep: RowKeep): string => listed(keep.map((x) => (typeof x === "string" ? x : `${x[0]} (each with ${listed([...x[1]])})`)));

// The clause on the entries that took back detail (#3132's review): their positions among those
// kept, in their order in data, grouped where one level and cap holds a run of them (#3132's second
// review: not always the first kept, since give-back passes an entry that cannot take any back).
function givenBackSaid(list: CutList, k: number): string {
  if (list.over.size === 0) return "";
  const kept = list.kept(k);
  const runs: { from: number; to: number; g: GivenBack }[] = [];
  kept.forEach((i, pos) => {
    const g = list.over.get(i);
    if (!g) return;
    const last = runs[runs.length - 1];
    if (last && last.to === pos && last.g.level === g.level && last.g.cap === g.cap) last.to = pos + 1;
    else runs.push({ from: pos + 1, to: pos + 1, g });
  });
  if (runs.length === 0) return "";
  const n = runs.reduce((t, r) => t + r.to - r.from + 1, 0);
  const one = (r: (typeof runs)[number]) =>
    `${r.from === r.to ? `entry ${r.from}` : `entries ${r.from} to ${r.to}`} cut to ${keepSaid(r.g.keep)}${r.g.said ? `, ${r.g.said}` : ""}`;
  return `; with the room left, ${n} of the entries kept take back detail (by position among those kept, in their order in data): ${runs.map(one).join("; ")}`;
}

// The most ids, or runs of them, the clause on the entries not named that left lists (#3269's
// second review): a client calls those again a few calls' worth at a time (workload_triage: at
// most 5 calls), and past this many it says how many more. #3269's third review: those LeaveLast
// holds and the others share it, the held ones first.
export const OTHERS_LEFT_LISTED = 100;
// Integers, ascending, as a sentence names them, runs of three or more as "a to b", at most `max`
// parts: the parts, how many integers they say (`n`) and leave out (`more`), and the last said.
const runsSaid = (xs: readonly number[], max = OTHERS_LEFT_LISTED): { said: string; parts: number; n: number; more: number; last: number } => {
  const parts: string[] = [];
  // xs[0..j) are said.
  let j = 0;
  while (j < xs.length && parts.length < max) {
    let e = j;
    while (e + 1 < xs.length && xs[e + 1] === xs[e] + 1) e++;
    if (e - j >= 2) {
      parts.push(`${xs[j]} to ${xs[e]}`);
      j = e + 1;
    } else {
      parts.push(String(xs[j]));
      j++;
    }
  }
  return { said: listed(parts), parts: parts.length, n: j, more: xs.length - j, last: xs[j - 1] };
};
// The clause on the `g` entries not named that left, with LeaveLast: how many, the order they are
// kept in, and which (by its id), those LeaveLast holds first and apart (#3269's third review);
// and, where LeaveLast.again gives it, the sentence on checking them again: in that order, in calls
// of the sizes PageAt.againFit gives.
// With `counted` false the clause leaves out the count (the sentence has just said it). The order
// they were kept in is said where it shows (some entry kept after one that left, in input order).
function othersLeftSaid(list: CutList, k: number, g: number, fit: Omit<PageAt, "keeps">, counted = true): { said: string; again: string } {
  const ll = list.leaveLast as LeaveLast;
  const { held, rest, id, byPosition } = list.othersOut(k);
  const by = byPosition ? `position in ${list.path} (from 1)` : ll.id;
  const h = runsSaid(held.map(id));
  const r = runsSaid(rest.map(id), OTHERS_LEFT_LISTED - h.parts);
  const at = (x: ReturnType<typeof runsSaid>) =>
    x.n === 0 ? `not named here (the note names at most ${OTHERS_LEFT_LISTED} of them, or runs of them)` : `at ${by} ${x.said}${x.more > 0 ? `, and ${x.more} more past ${by} ${x.last}` : ""}`;
  const which =
    held.length === 0
      ? `, ${g === 1 ? "without" : "none with"} ${ll.said}, ${at(r)}`
      : rest.length === 0
        ? `, ${g === 1 ? "with" : "all with"} ${ll.said}, ${at(h)}`
        : `: the ${held.length === 1 ? "one" : held.length} with ${ll.said} ${at(h)}; the other ${rest.length} ${at(r)}`;
  // Where none of them is one LeaveLast holds and each left after every entry kept (the last
  // ones), the order shows nothing to say (the synthetic's 201-purl probe: 43 rows kept with it
  // unsaid, 42 with it said).
  const kept = list.kept(k).filter((i) => !list.isNamed(i));
  const last = held.length === 0 && (kept.length === 0 || rest.every((i) => i > kept[kept.length - 1]));
  const said = `${counted ? `${g} ` : ""}${g === 1 ? ll.rest[0] : ll.rest[1]}${which}${last ? "" : ` (${ll.chosen})`}`;
  if (!ll.again || byPosition) return { said, again: "" };
  // The entries the note names, in the order it names them.
  const seq = [...held.slice(0, h.n), ...rest.slice(0, r.n)];
  const { sizes, m, alone } = fit.againFit(list.path, seq);
  const a = runsSaid(alone.map(id), Number.POSITIVE_INFINITY);
  return { said, again: ll.again({ k: seq.length, sizes, m, alone: a.said, aloneCount: alone.length }) };
}

// What a cut keeps of each list it has cut so far, as truncated and as the DATA CUT sentences.
function cutSaid(
  cut: DataCut,
  kept: readonly { list: CutList; k: number }[],
  wholeChars: number,
  data: object,
  over: boolean,
  fit: Omit<PageAt, "keeps">,
): { truncated?: Truncated; said: string } {
  const isThinned = ({ list, k }: { list: CutList; k: number }) => list.thin !== undefined && k > 0;
  const cutOnes = kept.filter((x) => x.k < x.list.n || isThinned(x));
  if (cutOnes.length === 0) return { said: "" };
  const truncated: Truncated = Object.fromEntries(cutOnes.map((x) => [x.list.path, { total: x.list.n, returned: x.k, ...(isThinned(x) ? { thinned: true as const } : {}) }]));
  // In the order cut: one part per list that is thinned or leaves entries named first, and one per
  // number kept for the rest, at its first list's place (lists that keep the same number, at the
  // same end, share a part, and truncated gives each one's total). A series kept newest (#3013's
  // review) says it keeps its newest entries, and that its oldest left.
  type Group = { k: number; newest: boolean; lists: CutList[] };
  const parts: (string | Group)[] = [];
  const again: string[] = [];
  const byKept = new Map<string, Group>();
  for (const x of cutOnes) {
    const { list, k } = x;
    const out = list.n - k;
    const first = Math.min(out, list.named);
    const end = list.newest ? "oldest" : "last";
    const which = list.firstOut ? `whose ${list.firstOut.field} is ${orListed(list.firstOut.values)} (${list.firstOut.why})` : "";
    // #3269's second review: with LeaveLast, the entries not named that left are named by its id,
    // so a client can call them alone again, and the order they leave in is said. #3269's third
    // review: and how many of them, in the order named, a call of them alone keeps every one of.
    const others = list.leaveLast && out > first ? othersLeftSaid(list, k, out - first, fit, first > 0) : undefined;
    const rest = others?.said ?? "";
    if (others?.again) again.push(others.again);
    const leftOut =
      out === 0
        ? ""
        : rest
          ? first === 0
            ? `, the ${out} left out being ${rest}`
            : `, the ${out} left out being the ${first} ${which} and ${rest}`
          : first === 0
            ? `, the ${end} ${out} left out`
            : first === out
              ? `, the ${out} left out being entries ${which}`
              : `, the ${out} left out being the ${first} ${which} and the ${end} ${out - first} of the rest`;
    if (isThinned(x)) {
      // #3269: the entries outFirst cut apart, those of them kept.
      const apart = list.outThin ? list.kept(k).filter((i) => list.isNamed(i)).length : 0;
      const apartSaid =
        apart > 0 && list.firstOut ? `, except the ${apart} kept whose ${list.firstOut.field} is ${orListed(list.firstOut.values)}, each cut to ${keepSaid(list.outThin as RowKeep)}` : "";
      parts.push(
        `${list.path} keeps ${k === list.n ? `all ${k}` : `${k} of its ${list.n}`} entries, each cut to ${keepSaid(list.thin as RowKeep)}${list.thinSaid ? `, ${list.thinSaid}` : ""}${apartSaid}${leftOut}${givenBackSaid(list, k)}`,
      );
      continue;
    }
    if (!list.firstOut || first === 0 || k === 0) {
      const newest = list.newest === true && k > 0;
      const key = `${k}:${newest}`;
      const group = byKept.get(key);
      if (group) group.lists.push(list);
      else {
        const g = { k, newest, lists: [list] };
        byKept.set(key, g);
        parts.push(g);
      }
      continue;
    }
    parts.push(`${list.path} keeps ${k} of its ${list.n} entries${leftOut}`);
  }
  const cuts = parts.map((p) => {
    if (typeof p === "string") return p;
    const paths = listed(p.lists.map((l) => l.path));
    const which = p.newest ? "newest" : "first";
    if (p.lists.length === 1) return p.k === 0 ? `${paths} keeps none of its ${p.lists[0].n} entries` : `${paths} keeps its ${which} ${p.k} of ${p.lists[0].n} entries`;
    return p.k === 0 ? `${paths} keep none of their entries` : `${paths} keep their ${which} ${p.k} entries each`;
  });
  const keeps: Record<string, RowKeep> = Object.fromEntries(cutOnes.filter(isThinned).map((x) => [x.list.path, x.list.thin as RowKeep]));
  const page = cut.page?.(truncated, data, { keeps, ...fit }) ?? "";
  const said = [
    `DATA CUT: with data whole, this structured result is ${wholeChars} characters of JSON, more than the ${STRUCTURED_BUDGET} it holds unless the call says full: true, so its data is cut: ${cuts.join("; ")}.`,
    ...again,
    "truncated gives the total and the number returned of each list cut, and thinned where its entries are cut to some of their fields.",
    page,
    over ? `Cut so, the structured result is still past ${STRUCTURED_BUDGET} characters: data holds no other list to cut.` : "",
    "The same call with full: true returns data whole.",
  ];
  return { truncated, said: said.filter(Boolean).join(" ") };
}

/**
 * The structured result for `data` cut to STRUCTURED_BUDGET, as `cut` says (see "The structured
 * result, per client" above): `structured` builds the result for a data, its truncated and the DATA
 * CUT sentences, and is called with data null to size the rest of it. `wholeChars` is the result's
 * size with data whole. undefined when data holds no list to cut.
 */
export function cutData(
  data: object,
  cut: DataCut,
  wholeChars: number,
  structured: (data: object | null, truncated: Truncated | undefined, said: string) => object,
): { data: object; truncated: Truncated; said: string; structured: object } | undefined {
  if (!isPlainObject(data)) return undefined;
  // #3672's review (DataCut.maps): each map named is cut as the list of its entries, and every data
  // the cut sizes, and the one it returns, has it back as a map, so the sizes are the result's own.
  const maps = (cut.maps ?? []).filter((k) => isPlainObject(data[k]));
  if (maps.length > 0) {
    const asMaps = <T extends object | null>(d: T): T => {
      if (!isPlainObject(d)) return d;
      const o: Record<string, unknown> = { ...d };
      for (const k of maps) if (Array.isArray(o[k])) o[k] = Object.fromEntries((o[k] as unknown[]).flatMap((e) => (isPlainObject(e) ? Object.entries(e) : [])));
      return o as T;
    };
    const asLists: Record<string, unknown> = { ...data };
    for (const k of maps) asLists[k] = Object.entries(data[k] as Record<string, unknown>).map(([key, v]) => ({ [key]: v }));
    const c = cutData(asLists, { ...cut, maps: undefined }, wholeChars, (d, truncated, said) => structured(asMaps(d), truncated, said));
    return c && { ...c, data: asMaps(c.data) };
  }
  const named = new Set(cut.steps.flatMap((s) => s.lists));
  const steps: readonly DataCutStep[] = [...cut.steps, { lists: Object.keys(data).filter((k) => !named.has(k)) }];
  // Each list cut so far, in the order cut, at the level it was thinned to, how many entries it
  // keeps, and the step that cut it.
  // `gone` (#3269): the list's entries outFirst names left before the others were cut further, and
  // may come back once the cut is settled.
  const kept = new Map<string, { list: CutList; k: number; step: number; gone?: true }>();
  const apply = (also: readonly { list: CutList; k: number }[] = []): Record<string, unknown> =>
    [...kept.values(), ...also].reduce((d, { list, k }) => withList(d, list.at, list.keep(k)), data);
  // PageAt.wholeFit: of the list at `path`, the most first entries, each whole, that the result
  // holds within the budget with the rest of data whole and no DATA CUT sentence (structured with
  // truncated undefined): the shape of the same call at that page size. Counted once per path.
  const wholeFits = new Map<string, number>();
  const wholeFit = (path: string): number => {
    const known = wholeFits.get(path);
    if (known !== undefined) return known;
    const at = path.split(".");
    const v = listOf(data, at);
    let k = 0;
    if (Array.isArray(v)) {
      let chars = JSON.stringify(structured(withList(data, at, []), undefined, "")).length;
      for (const e of v) {
        chars += entryChars(e) + (k > 0 ? 1 : 0);
        if (chars > STRUCTURED_BUDGET) break;
        k++;
      }
    }
    wholeFits.set(path, k);
    return k;
  };
  // PageAt.firstFit (#3269's review): of the list at `path`, which a step thins, the most first
  // entries n such that, for every n' up to n, a call answering only the first n' of them keeps
  // every one of them, as this cut would cut that call: it does where
  //   - every entry fits thinned (thin[0]), those leaveOutFirst names cut to outFirst's level; or
  //   - every entry fits at the floor (thin[floor.at] at its least, each entry at its own
  //     EntryLevel.floor or more: #3269's second review), those named so cut, and either none is
  //     named or the entries not named, thinned, are past the budget on their own (so the call
  //     cannot keep them uncapped by sending the named ones out, and keeps them at the floor
  //     instead).
  // A step without a floor is held to its leaveAt level and cap instead, so a page of that size
  // comes back with that level's detail, as #3132's review asked. Each size is counted as this
  // call's: the entries as they are (the first n of a call are these, at the same index), data
  // beside them with this list and the lists of the steps before it empty (a cut empties those
  // first, and a call of fewer purls sends them all), and this call's envelope and note, with the
  // longest DATA CUT sentence such a call can carry while it keeps every entry. A call of fewer
  // purls has a note no longer than this one's (its counts are no larger, the affected components
  // it names are the first of these), but for its TEXT CUT sentences, which can be cut no further
  // than this call's text but can take another form: FIRST_FIT_SLACK holds the difference.
  const FIRST_FIT_SLACK = 600;
  // How firstFit and againFit count a call of some of a thinned list's entries (#3269's third
  // review: one measure for both): the list whole, its step, the characters of a call's result
  // without the list's entries (`env`: the rest of data, the envelope and note, the longest DATA
  // CUT sentence, FIRST_FIT_SLACK), and each entry's characters thinned (thin[0]; one leaveOutFirst
  // names at outFirst's level) and at its floor, each measured once.
  type Measure = {
    v: readonly unknown[];
    step: DataCutStep;
    env: number;
    named: (i: number) => boolean;
    thinChars: (i: number) => number;
    floorChars: (i: number) => number;
  };
  const measures = new Map<string, Measure | null>();
  const measureOf = (path: string): Measure | null => {
    const known = measures.get(path);
    if (known !== undefined) return known;
    const s = steps.findIndex((st) => st.lists.includes(path));
    const v = listOf(data, path.split("."));
    const m = s >= 0 && steps[s].thin?.length && Array.isArray(v) && v.length > 0 ? measureFor(steps[s], s, path, v) : null;
    measures.set(path, m);
    return m;
  };
  const measureFor = (step: DataCutStep, s: number, path: string, v: readonly unknown[]): Measure => {
    const thin = step.thin as readonly ThinLevel[];
    const first = step.leaveOutFirst;
    const out = first ? step.outFirst : undefined;
    const floor = out?.floor;
    const lean = out?.level;
    const n = v.length;
    const isNamed = (e: unknown): boolean => first !== undefined && first.values.includes(field(e, first.field) as string);
    const bare = [path, ...steps.slice(0, s).flatMap((st) => st.lists)].reduce<Record<string, unknown>>(
      (d, p) => (Array.isArray(listOf(d, p.split("."))) ? withList(d, p.split("."), []) : d),
      data as Record<string, unknown>,
    );
    const base = JSON.stringify(bare).length;
    // The level and cap every entry is held to where they are not all kept thinned.
    const atFloor = floor ? floor.at : step.leaveAt ? step.leaveAt.level : thin.length - 1;
    const floorCap = floor ? (levelOf(thin[atFloor]).least ?? 0) : step.leaveAt ? step.leaveAt.cap : Number.POSITIVE_INFINITY;
    // The envelope, its note and the longest DATA CUT sentence of a call that keeps every entry,
    // at each level it can stop at (a capped level's clause said at its least, where it bites).
    const noPage: DataCut = { steps: cut.steps };
    const stops = [0, ...(floor && out ? Array.from({ length: floor.at - out.before + 1 }, (_, j) => out.before + j) : [atFloor])];
    const env =
      Math.max(
        ...stops.map((j) => {
          const lv = levelOf(thin[j]);
          const list = listAt(data as Record<string, unknown>, path, first, thin[j], step.keepNewest, lv.capped ? (lv.least ?? 0) : Number.POSITIVE_INFINITY, j, lean, step.leaveLast);
          if (!list) return 0;
          const { said } = cutSaid(noPage, [{ list, k: n }], wholeChars, data, false, { wholeFit, firstFit: () => 0, againFit: () => ({ sizes: [], m: 0, alone: [] }) });
          return JSON.stringify(structured(null, { [path]: { total: n, returned: n, thinned: true } }, said)).length - "null".length;
        }),
      ) +
      base +
      FIRST_FIT_SLACK;
    const chars = (e: unknown, level: ThinLevel, cap = Number.POSITIVE_INFINITY): number => entryChars(thinned(e, level, cap));
    const once = (f: (i: number) => number) => {
      const got = new Map<number, number>();
      return (i: number): number => {
        let c = got.get(i);
        if (c === undefined) got.set(i, (c = f(i)));
        return c;
      };
    };
    const named = (i: number) => isNamed(v[i]);
    return {
      v,
      step,
      env,
      named,
      thinChars: once((i) => chars(v[i], named(i) && lean !== undefined ? lean : thin[0])),
      floorChars: once((i) => (named(i) && lean !== undefined ? chars(v[i], lean) : chars(v[i], thin[atFloor], floorCap))),
    };
  };
  const firstFits = new Map<string, number>();
  const firstFit = (path: string): number => {
    const known = firstFits.get(path);
    if (known !== undefined) return known;
    const ms = measureOf(path);
    const fit = ms ? firstFitOf(ms) : 0;
    firstFits.set(path, fit);
    return fit;
  };
  const firstFitOf = ({ v, step, env, named: isNamed, thinChars, floorChars }: Measure): number => {
    const out = step.leaveOutFirst ? step.outFirst : undefined;
    const floor = out?.floor;
    const n = v.length;
    let thinnedAll = 0;
    let atFloorAll = 0;
    let others = 0;
    let othersAlone = 0;
    let named = 0;
    for (let i = 0; i < n; i++) {
      const nm = isNamed(i);
      if (nm) named++;
      thinnedAll += thinChars(i);
      atFloorAll += floorChars(i);
      if (!nm) {
        others++;
        othersAlone += thinChars(i);
      }
      const commas = i;
      const keepsThinned = env + thinnedAll + commas <= STRUCTURED_BUDGET;
      const keepsAtFloor = env + atFloorAll + commas <= STRUCTURED_BUDGET;
      // The entries not named, thinned, without the rest of the result: a lower bound.
      const othersPast = othersAlone + Math.max(0, others - 1) + 2 > STRUCTURED_BUDGET;
      if (!(keepsThinned || (keepsAtFloor && (named === 0 || !out || (floor !== undefined && othersPast))))) return i;
    }
    return n;
  };
  // PageAt.againFit (#3269's third review): of the entries `seq` names (none of them one
  // leaveOutFirst names, so a call of them alone keeps every one where they fit at their floor, as
  // firstFit counts), those that do not fit at it even alone leave `seq` (`alone`). Of the rest,
  // each of the first LeaveLast.againCalls calls takes the most of those left, in order, that fit
  // at the floor beside the result's envelope (this call's, its note with LeaveLast.noteOver's
  // characters for a call of that many, and a DATA CUT sentence keeping them all); of the entries
  // after those, m is the most such that every m of them in a row fit so. So each call of those
  // sizes keeps every one, and so does a call of fewer of them in a row. Counted once per `seq`
  // (the cut sizes the same note many times).
  const againFits = new Map<string, AgainFit>();
  const againFit = (path: string, seq: readonly number[]): AgainFit => {
    const key = `${path}:${seq.join(",")}`;
    const known = againFits.get(key);
    if (known) return known;
    const got = againFitOf(path, seq);
    againFits.set(key, got);
    return got;
  };
  const againFitOf = (path: string, seq: readonly number[]): AgainFit => {
    const ms = measureOf(path);
    if (!ms || seq.length === 0) return { sizes: [], m: 0, alone: [] };
    const ll = ms.step.leaveLast;
    const over = ll?.noteOver?.(seq.map((i) => ms.v[i]), ms.v) ?? (() => 0);
    const room = (m: number) => STRUCTURED_BUDGET - ms.env - over(m);
    const one = room(1);
    const alone = seq.filter((i) => ms.floorChars(i) > one);
    const rest = alone.length ? seq.filter((i) => ms.floorChars(i) <= one) : seq;
    const calls = ll?.againCalls ?? 0;
    // sums[j]: the characters of rest's first j entries; rest[a..b) fits as one call.
    const sums = [0];
    for (const i of rest) sums.push(sums[sums.length - 1] + ms.floorChars(i));
    const fitsAt = (a: number, b: number): boolean => sums[b] - sums[a] + (b - a - 1) <= room(b - a);
    const sizes: number[] = [];
    let at = 0;
    while (sizes.length < calls && at < rest.length) {
      let b = at + 1;
      while (b < rest.length && fitsAt(at, b + 1)) b++;
      sizes.push(b - at);
      at = b;
    }
    // Every m of rest[at..] in a row fits (fewer, at its end, are within the last m).
    const fits = (m: number): boolean => {
      for (let a = at; a + m <= rest.length; a++) if (!fitsAt(a, a + m)) return false;
      return true;
    };
    let m = rest.length > at ? 1 : 0;
    let hi = rest.length - at;
    while (m < hi) {
      const mid = Math.ceil((m + hi) / 2);
      if (fits(mid)) m = mid;
      else hi = mid - 1;
    }
    return { sizes, m, alone };
  };
  const fit = { wholeFit, firstFit, againFit };
  // The result's size with this step's lists at k entries each: the rest of the result (data
  // null), data with this step's lists empty (`base`), and their entries.
  const size = (lists: readonly CutList[], k: number, base: number): number => {
    const all = [...kept.values(), ...lists.map((list) => ({ list, k: Math.min(k, list.n) }))];
    const { truncated, said } = cutSaid(cut, all, wholeChars, data, false, fit);
    return JSON.stringify(structured(null, truncated, said)).length - "null".length + base + lists.reduce((t, l) => t + l.chars(k), 0);
  };
  // #3269's second review: whether an entry of a step's lists that leaveOutFirst does not name holds
  // any entry of the list leaveAt's level caps (DataCutStep.leaveAt's floor).
  const holdsInner = (step: DataCutStep): boolean => {
    const inner = step.thin && step.leaveAt ? levelOf(step.thin[step.leaveAt.level]).capped : undefined;
    if (inner === undefined) return false;
    const first = step.leaveOutFirst;
    const named = (e: unknown) => first !== undefined && first.values.includes(field(e, first.field) as string);
    return step.lists.some((p) => {
      const v = listOf(data, p.split("."));
      return Array.isArray(v) && v.some((e) => !named(e) && innerOf(e, inner) > 0);
    });
  };
  // #3269's second review: with leaveAt's floor and LeaveLast, the entries kept are chosen in the
  // reverse of the order they leave in (LeaveLast's first, then the rest, each from the start),
  // each one kept that fits beside those chosen before it, and the rest leave first: the list so
  // reordered, and how many it keeps. In the plain order a row too large to fit beside the rows kept
  // sent every row before it in that order out with it, and left their room empty: a row of 200
  // KEV-listed matches after 150 purls of an image (40 affected) kept 1 row of 151, in 7,572
  // characters. The choice is made on the room the result leaves with none kept, then checked as
  // the result is (its note names the entries left out, by index), the last chosen leaving while it
  // does not fit, and topped up, each entry not chosen that fits now, in the same order.
  const keptByFit = (l: CutList, base: number): { list: CutList; k: number } | undefined => {
    if (size([l], 0, base) > STRUCTURED_BUDGET) return undefined;
    const named = l.order.filter((i) => l.isNamed(i));
    const pri = [...l.order].reverse().filter((i) => !l.isNamed(i));
    const orderOf = (chosen: ReadonlySet<number>) => [...named, ...l.order.filter((i) => !l.isNamed(i) && !chosen.has(i)), ...l.order.filter((i) => chosen.has(i))];
    const chosen = new Set<number>();
    let room = STRUCTURED_BUDGET - size([l], 0, base);
    for (const i of pri) {
      const c = l.charsOf(i) + (chosen.size > 0 ? 1 : 0);
      if (c > room) continue;
      chosen.add(i);
      room -= c;
    }
    let cur = l.withOrder(orderOf(chosen));
    let k = chosen.size;
    while (k > 0 && size([cur], k, base) > STRUCTURED_BUDGET) k--;
    for (let tries = 0; tries < 64; tries++) {
      const kept = new Set(cur.kept(k));
      const left = STRUCTURED_BUDGET - size([cur], k, base);
      const next = pri.find((i) => !kept.has(i) && cur.charsOf(i) + 1 <= left && size([cur.withOrder(orderOf(new Set([...kept, i])))], k + 1, base) <= STRUCTURED_BUDGET);
      if (next === undefined) break;
      cur = cur.withOrder(orderOf(new Set([...kept, next])));
      k++;
    }
    return { list: cur, k };
  };
  let fits = false;
  for (const [s, step] of steps.entries()) {
    // Every entry whole, then each thinning level in turn, every entry kept; at the leanest level
    // the entries leave until the result fits (with keepAll, #3139, not in this step: see below).
    const levels: readonly (ThinLevel | undefined)[] = [undefined, ...(step.thin ?? [])];
    let lists: CutList[] = [];
    let k = 0;
    // #3269: once the entries outFirst names have left (gone), each later level cuts them to its
    // level, so that they can come back so cut, and keeps at most the others (they leave first).
    const out = step.leaveOutFirst ? step.outFirst : undefined;
    let gone = false;
    const at = (level: ThinLevel | undefined, cap?: number, levelAt?: number, outLevel = gone ? out?.level : undefined, below?: true) =>
      step.lists
        .map((p) => listAt(data, p, step.leaveOutFirst, level, step.keepNewest, cap, levelAt, outLevel, step.leaveLast, below))
        .filter((l): l is CutList => l !== undefined && !kept.has(l.path));
    // #3269's second review: with leaveAt's floor, the last level tried with every entry kept is
    // leaveAt's while an entry not named holds inner entries (DataCutStep.leaveAt): no later level
    // keeps any of them, so the entries leave there, whole, instead.
    const end = step.leaveAt?.floor && step.thin && holdsInner(step) ? step.leaveAt.level + 1 : levels.length - 1;
    for (const [i, thin] of levels.entries()) {
      if (i > end) break;
      // #3269: before any entry is cut to thin[out.before], the entries leaveOutFirst names are cut
      // to out.level, the others kept at the level before; then they leave, as many as must.
      if (out && !gone && i === out.before + 1) {
        const apart = at(levels[i - 1], undefined, i - 2, out.level);
        if (apart.some((l) => l.named > 0)) {
          const base = JSON.stringify(apply(apart.map((list) => ({ list, k: 0 })))).length;
          const rest = Math.max(...apart.map((l) => l.n - l.named));
          const all = Math.max(...apart.map((l) => l.n));
          // The most entries each list keeps, `lo` at least, cut as `ls` is.
          const most = (ls: readonly CutList[], lo: number): number => {
            let kk = lo;
            let hi = all;
            while (kk < hi) {
              const mid = Math.ceil((kk + hi) / 2);
              if (size(ls, mid, base) <= STRUCTURED_BUDGET) kk = mid;
              else hi = mid - 1;
            }
            return kk;
          };
          if (size(apart, rest, base) <= STRUCTURED_BUDGET) {
            k = most(apart, rest);
            lists = apart;
            fits = true;
            break;
          }
          // #3269's review: the others are capped anyway, so the named entries stay while the
          // others fit at the floor (OutFirst.floor). #3269's second review: each capped level
          // holds each entry's own floor (EntryLevel.floor), so the cap starts at its least.
          const floor = out.floor;
          if (floor) {
            const last = floor.at + 1;
            // With kk entries kept, the richest capped level from thin[before] to thin[floor.at]
            // that fits at the floor or more, at the most inner entries that fit; none where none.
            const capped = (kk: number): CutList[] | undefined => {
              for (let j = i; j <= last; j++) {
                const lv = levelOf(levels[j] as ThinLevel);
                if (lv.capped === undefined) continue;
                const ls = (c: number) => at(levels[j], c, j - 1, out.level);
                let m = lv.least ?? 0;
                if (size(ls(m), kk, base) > STRUCTURED_BUDGET) continue;
                let hi = Math.max(m, ...step.lists.map((p) => longestInside(listOf(data, p.split(".")), lv.capped as string)));
                while (m < hi) {
                  const mid = Math.ceil((m + hi) / 2);
                  if (size(ls(mid), kk, base) <= STRUCTURED_BUDGET) m = mid;
                  else hi = mid - 1;
                }
                return ls(m);
              }
              return undefined;
            };
            let kk = all;
            let got = capped(all);
            if (!got) {
              // Even the floor does not fit with every named entry: they leave, as many as must
              // for it to, and the others then take the most that fits.
              const lv = levelOf(levels[last] as ThinLevel);
              const atLeast = at(levels[last], lv.least ?? 0, last - 1, out.level);
              if (size(atLeast, rest, base) <= STRUCTURED_BUDGET) {
                kk = most(atLeast, rest);
                got = capped(kk);
              }
            }
            if (got) {
              lists = got;
              k = kk;
              if (kk < all) gone = true;
              fits = true;
              break;
            }
          }
          gone = true;
        }
      }
      lists = at(thin, undefined, i - 1);
      if (lists.length === 0) break;
      const base = JSON.stringify(apply(lists.map((list) => ({ list, k: 0 })))).length;
      const top = Math.max(...lists.map((l) => (gone ? l.n - l.named : l.n)));
      // #3132: a level that caps a list inside each entry, every entry kept: the most entries of
      // that inner list, the same number in each, that fit; a level where even none fits is passed.
      // #3132's review: a level with `least` is taken at that cap or more, or passed.
      const capped = thin === undefined ? undefined : levelOf(thin).capped;
      if (capped !== undefined) {
        const longest = Math.max(0, ...step.lists.map((p) => longestInside(listOf(data, p.split(".")), capped)));
        const least = (thin === undefined ? undefined : levelOf(thin).least) ?? 0;
        if (longest > least && size(at(thin, least, i - 1), top, base) <= STRUCTURED_BUDGET) {
          let m = least;
          let hi = longest - 1;
          while (m < hi) {
            const mid = Math.ceil((m + hi) / 2);
            if (size(at(thin, mid, i - 1), top, base) <= STRUCTURED_BUDGET) m = mid;
            else hi = mid - 1;
          }
          lists = at(thin, m, i - 1);
          k = top;
          fits = true;
          break;
        }
        if (i < end) continue;
        // The last level, and even its least cap does not fit: the entries go on at that cap.
        lists = at(thin, least, i - 1);
      }
      if (i < end) {
        if (size(lists, top, base) <= STRUCTURED_BUDGET) {
          k = top;
          fits = true;
          break;
        }
        continue;
      }
      if (step.keepAll) {
        // #3139: every entry stays, at this level; the later steps are cut first.
        k = top;
        fits = size(lists, top, base) <= STRUCTURED_BUDGET;
        break;
      }
      // #3132's review: entries leave at the step's leaveAt level, where it names one. Round 11 (the round-10
      // verify's d5 F6): only when not even the leanest level keeps every entry, as leaveAt says: where it does, every
      // entry is kept at it (check_affected's note-less level, which exists to keep every match).
      if (step.leaveAt && step.thin) {
        if (size(lists, top, base) <= STRUCTURED_BUDGET) {
          k = top;
          fits = true;
          break;
        }
        const { level, cap } = step.leaveAt;
        lists = at(step.thin[level], cap, level);
      }
      if (step.whole) {
        // Every entry or none (#3132's review: data.not_sent_purls).
        if (size(lists, 0, base) <= STRUCTURED_BUDGET) {
          k = size(lists, top, base) <= STRUCTURED_BUDGET ? top : 0;
          fits = true;
        }
        break;
      }
      const chosen = step.leaveAt?.floor && step.leaveLast && lists.length === 1 ? keptByFit(lists[0], base) : undefined;
      if (chosen) {
        lists = [chosen.list];
        k = chosen.k;
        fits = true;
      } else if (size(lists, 0, base) <= STRUCTURED_BUDGET) {
        // The most entries each list of the step keeps with the result inside the budget.
        let hi = top;
        while (k < hi) {
          const mid = Math.ceil((k + hi) / 2);
          if (size(lists, mid, base) <= STRUCTURED_BUDGET) k = mid;
          else hi = mid - 1;
        }
        fits = true;
      }
      // #3269's second review: not even one entry fits at its floor (one extreme row, its KEV-listed
      // matches alone past the budget). The one the leaving order keeps last stays, its capped list
      // at the most that fit below its floor, at least one; where not even one fits, at the first
      // later level that fits; and only where none does, no entry.
      if (fits && k === 0 && top > 0 && step.leaveAt?.floor && step.thin) {
        const { level } = step.leaveAt;
        const inner = levelOf(step.thin[level]).capped;
        let got: CutList[] | undefined;
        if (inner !== undefined) {
          const ls = (c: number) => at(step.thin?.[level], c, level, undefined, true);
          if (size(ls(1), 1, base) <= STRUCTURED_BUDGET) {
            let c = 1;
            let hi = Math.max(1, ...step.lists.map((p) => longestInside(listOf(data, p.split(".")), inner)) ) - 1;
            while (c < hi) {
              const mid = Math.ceil((c + hi) / 2);
              if (size(ls(mid), 1, base) <= STRUCTURED_BUDGET) c = mid;
              else hi = mid - 1;
            }
            got = ls(c);
          }
        }
        for (let j = level + 1; !got && j < step.thin.length; j++) {
          const ls = at(step.thin[j], undefined, j);
          if (size(ls, 1, base) <= STRUCTURED_BUDGET) got = ls;
        }
        if (got) {
          lists = got;
          k = 1;
        }
      }
    }
    for (const list of lists) kept.set(list.path, { list, k: Math.min(k, list.n), step: s, ...(gone ? { gone: true as const } : {}) });
    if (fits) break;
  }
  const exact = (): number => {
    const { truncated, said } = cutSaid(cut, [...kept.values()], wholeChars, data, false, fit);
    return JSON.stringify(structured(apply(), truncated, said)).length;
  };
  // #3139: every step cut and the result still past the budget: a keepAll step's entries leave now,
  // the step's first, as many as must, the rest of data as the steps after it left it. The steps
  // after it then take back what room is left (below), as though it were the step that fits.
  // #3139's review: with more than one keepAll step, the last one's entries leave first
  // (cve_remediation's fixed_branches before any vendor advisory).
  if (!fits) {
    for (const [s, step] of [...steps.entries()].reverse()) {
      if (!step.keepAll || fits) continue;
      const entries = [...kept.values()].filter((e) => e.step === s);
      if (entries.length === 0) continue;
      const set = (k: number) => {
        for (const e of entries) e.k = Math.min(k, e.list.n);
      };
      set(0);
      if (exact() > STRUCTURED_BUDGET) continue;
      let k = 0;
      let hi = Math.max(...entries.map((e) => e.list.n));
      while (k < hi) {
        const mid = Math.ceil((k + hi) / 2);
        set(mid);
        if (exact() <= STRUCTURED_BUDGET) k = mid;
        else hi = mid - 1;
      }
      set(k);
      for (const e of entries) e.step = steps.length;
      fits = true;
    }
  }
  // The room the step that fits leaves goes back to the steps emptied before it, the last first,
  // each step's lists keeping at most the same number of their entries, as many as fit, at the
  // level they were thinned to (scan_manifest's not_checked, emptied while its rows were whole,
  // keeps its entries once the thinned rows fit).
  if (fits) {
    const last = Math.max(...[...kept.values()].map((e) => e.step));
    for (let s = last - 1; s >= 0; s--) {
      const entries = [...kept.values()].filter((e) => e.step === s);
      if (entries.length === 0) continue;
      const at = (k: number) => {
        for (const e of entries) e.k = Math.min(k, e.list.n);
      };
      let k = Math.min(...entries.map((e) => e.k));
      let hi = Math.max(...entries.map((e) => e.list.n));
      if (steps[s].whole) {
        // Every entry or none (#3132's review).
        at(hi);
        if (exact() > STRUCTURED_BUDGET) at(k);
        continue;
      }
      while (k < hi) {
        const mid = Math.ceil((k + hi) / 2);
        at(mid);
        if (exact() <= STRUCTURED_BUDGET) k = mid;
        else hi = mid - 1;
      }
      at(k);
    }
  }
  // #3132's review: then a giveBack step's entries, in their order in data, take back detail (see
  // DataCutStep): each the richest level above its own that fits. A RowKeep level is tried whole;
  // of the capped levels, only the leanest at or above the entry's own (check_sbom's compact one,
  // or the entry's own), uncapped and then at the most inner entries that fit, so a row takes back
  // more of its matches compact before fewer of them thinned. #3132's second review: an entry that
  // takes back nothing is passed, not an end (through round 2 it ended give-back, so a row at the
  // compact level holding every match, too large to move up, kept every later capped row at its
  // cap while room was left); the entries that took some are named by position (givenBackSaid).
  if (fits) {
    for (const [s, step] of steps.entries()) {
      if (!step.giveBack || !step.thin) continue;
      const thin = step.thin;
      for (const e of [...kept.values()].filter((x) => x.step === s)) {
        const { list } = e;
        const own = list.level;
        // #3269's second review: the one entry kept below its floor takes back nothing (more did not fit).
        if (own === undefined || list.thin === undefined || list.below) continue;
        const whole = listOf(data, list.at);
        if (!Array.isArray(whole)) continue;
        let leanestCapped = -1;
        for (let j = 0; j <= own; j++) if (levelOf(thin[j]).capped !== undefined) leanestCapped = j;
        const tryAt = (i: number, j: number, c: number): boolean => {
          const l = levelOf(thin[j]);
          list.over.set(i, { entry: thinned(whole[i], thin[j], c), level: j, cap: c, keep: l.keep, ...(l.said && l.capped && c < Number.POSITIVE_INFINITY ? { said: l.said(c) } : {}) });
          if (exact() <= STRUCTURED_BUDGET) return true;
          list.over.delete(i);
          return false;
        };
        for (const i of list.kept(e.k)) {
          // #3269: an entry outFirst cut apart takes back nothing (the others come first).
          if (list.outThin && list.isNamed(i)) continue;
          // An entry its own level already keeps as the richest would is passed, not an end.
          if (JSON.stringify(thinned(whole[i], thin[0])) === JSON.stringify(thinned(whole[i], thin[own], list.cap))) continue;
          let took = false;
          for (let j = 0; j <= own && !took; j++) {
            const l = levelOf(thin[j]);
            const inner = innerOf(whole[i], l.capped);
            if (l.capped === undefined) {
              if (j < own) took = tryAt(i, j, Number.POSITIVE_INFINITY);
              continue;
            }
            if (j !== leanestCapped) continue;
            // #3269's second review: the cap the entry is cut to, its floor where that is more.
            const now = capFor(l, whole[i], list.cap);
            if (j < own || now < inner) took = tryAt(i, j, Number.POSITIVE_INFINITY);
            if (took) break;
            let c = j === own ? now + 1 : capFor(l, whole[i], l.least ?? 0);
            let hi = inner - 1;
            if (c > hi || !tryAt(i, j, c)) continue;
            while (c < hi) {
              const mid = Math.ceil((c + hi) / 2);
              if (tryAt(i, j, mid)) c = mid;
              else hi = mid - 1;
            }
            took = tryAt(i, j, c);
          }
        }
      }
    }
  }
  // #3269: last, the entries outFirst sent out come back with the room left, cut to its level, the
  // last to leave first (they leave first of all, so they come back only where every other entry
  // stayed), as many as fit.
  if (fits) {
    for (const e of kept.values()) {
      if (!e.gone || e.k < e.list.n - e.list.named) continue;
      let hi = e.list.n;
      let k = e.k;
      while (k < hi) {
        const mid = Math.ceil((k + hi) / 2);
        e.k = mid;
        if (exact() <= STRUCTURED_BUDGET) k = mid;
        else hi = mid - 1;
      }
      e.k = k;
    }
  }
  const { truncated, said } = cutSaid(cut, [...kept.values()], wholeChars, data, !fits, fit);
  if (truncated === undefined) return undefined;
  const d = apply();
  return { data: d, truncated, said, structured: structured(d, truncated, said) };
}
