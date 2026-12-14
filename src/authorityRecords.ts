// The display lane's three national authorities in get_cve (#3793, #3801, #3500): JPCERT/CC's alerts and
// Weekly Report items (jpcert_records), CERT.at's warnings (cert_at_records) and KISA KNVD's posts
// (kisa_knvd_records), as GET /api/v1/public/cves/{id} serves them (core-backend internal/cve jpcert_display.go,
// certat_display.go, knvd_display.go), and a JPCERT/CC alert id's resolved_from (vuln_ids.go
// resolveJPCERTAlert), and NCSC (Korea)'s security advisories (ncsc_kr_records, #4054: core-backend internal/cve
// ncsckr_display.go, on the free public route only). TWCERT/CC TVN's record shape (TVN_RECORD: get_cve's tvn_records, whose description and
// mask statement are src/index.ts's, and our record page's, #3878) is here too, and so is JVN iPedia's (JVN_RECORD:
// get_cve's authority_records, whose description and gate statement are src/index.ts's, and our record page's).
// Each is served only while EchelonGraph displays that authority's data: its display
// switch AND its renderer (core-backend jpcert.Served, certat.Served, knvd.Served). Relayed, never read
// here: the record is the API's, credited word for word ("Source: JPCERT/CC", "Source: CERT.at", "Source:
// KISA KNVD", "Source: National Cyber Security Center (NCSC)"), in the authority's language, never translated.
// NCSC (Korea)'s title and text are relayed WHOLE or not at all (NCSC's "No derivative works"): src/textBudget.ts
// keeps an NCSC-KR record whole in a cut text, or leaves it out whole and says so, never shortening a string of it,
// and the structured cut never shortens a string (test/authority-records.test.mjs holds both).
//
// src/index.ts registers each in get_cve's CVERecord with one line, and resolvedVia asks
// authorityResolvedVia first. src/tools/vendor_advisories.ts declares AUTHORITY_RECORD and AUTHORITY_RECORDS in
// get_vendor_advisory's data and answers a record page's read (#3878: vendor jpcert, cert-at, knvd, twcert, jvn or
// ncsc-kr)
// with authorityRecordAnswer's text and method: the authority's credit and original link, never "vendor advisory". test/authority-records.test.mjs holds the descriptions to the credits, the
// languages and the links, relays each record whole, and holds the descriptions' credits to core-backend's.
import * as z from "zod";

const opt = <T extends z.ZodType>(t: T) => t.nullable().optional();
/** A record's kind: the values core-backend serves today, and any string a later API adds (admitted, never a failed call). */
const kindOf = (values: [string, ...string[]]) => opt(z.union([z.enum(values), z.string()]));

/** core-backend vulnalias.JPCERTAttribution, certat.Attribution and knvd.Attribution, word for word. */
export const JPCERT_ATTRIBUTION = "Source: JPCERT/CC";
export const CERT_AT_ATTRIBUTION = "Source: CERT.at";
export const KNVD_ATTRIBUTION = "Source: KISA KNVD";
/** core-backend ncsckr.Attribution, word for word (#4054: NCSC's written scope of 2026-12-05). */
export const NCSC_KR_ATTRIBUTION = "Source: National Cyber Security Center (NCSC)";
/** core-backend ncsckr.Conditions, word for word: NCSC's conditions for its materials, as NCSC wrote them, served on
 *  every NCSC-KR record as `conditions` (test/authority-records.test.mjs holds it to the Go source). */
export const NCSC_KR_CONDITIONS = "For non-commercial purposes only; Cite the source; No derivative works (modifications) allowed";
/** core-backend ncsckr.Statement, word for word (its TestEveryCopyOfTheStatementIsTheStatement reads this file; so does
 *  test/authority-records.test.mjs): what EchelonGraph shows of NCSC's advisories and how, the API's description's too. */
export const NCSC_KR_STATEMENT =
  "Source: National Cyber Security Center (NCSC). " +
  "NCSC's own Korean, as NCSC published it, as plain text: not translated and not changed. " +
  "These are NCSC's statements, not EchelonGraph's. " +
  "EchelonGraph shows them only on its free public pages, its free public API and its free MCP server, for non-commercial use. " +
  "NCSC's conditions for its materials: 'For non-commercial purposes only; Cite the source; No derivative works (modifications) allowed'. " +
  "EchelonGraph shows an advisory's title, its text and its files' names only whole and unchanged, or not at all: " +
  "one that could hold a person's name, an e-mail address or a telephone number, or a word EchelonGraph's closed vocabulary does not know, is not shown, " +
  "nor is a text NCSC published as an image, with a table or with other markup. " +
  "Where they are not shown, the advisory's date, its CVE IDs and the link to it are still shown: read the advisory on NCSC's website.";

// #3878: what EchelonGraph's page of a national authority's record answers for. A record naming no CVE EchelonGraph
// holds that is not rejected has a page only where EchelonGraph has cleared that authority for it: a licence decision
// per authority (core-backend authorityslugs.Clearances), some taking effect on a date with no deploy, some closed
// by a decision, and none of them read by this server. So no text here says which authorities are cleared, or
// from when: an npm version cannot be corrected once published, and a list or a date would be false the day a
// clearance starts or ends. KISA KNVD is named only as an example, under its grant. "only where" is a necessary
// condition, never a promise that a cleared authority's record has a page (its reader, switch and gate still apply).
// test/authority-records.test.mjs holds every text of src/, docs/ and tools/list that bounds a record page by the CVEs
// it names to carry "only where EchelonGraph has cleared" in the same sentence, written out (never through a const, so
// that the source reads as the text does).
/** What the record page answers for, `authority` the authority's name or "that authority". */
export const recordPageAnswers = (authority: string): string =>
  `answers for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where EchelonGraph has cleared ${authority} for it`;
export const RECORD_PAGE_EXAMPLE = "(for example KISA KNVD, whose grant allows it)";

const SHOWN_ONLY =
  `Each is served only while EchelonGraph displays the authority's data, per CVE, and on each record's own EchelonGraph page (https://echelongraph.io/pulse/vendor-advisories/<slug>/<id>), which ${recordPageAnswers("that authority")} ${RECORD_PAGE_EXAMPLE}: no list, export or search row carries it. echelongraph_url is EchelonGraph's own page of the record, beside the authority's own url.`;

export const JPCERT_RECORDS_FIELD = `JPCERT/CC's alerts (注意喚起) and Weekly Report items that name the CVE, each with authority jpcert-alerts, authority_name, kind (alert or weekly_report), id (at260035, wr261126), item (a Weekly Report item's number), url (the document's page on www.jpcert.or.jp), title and summary (JPCERT/CC's Japanese as published, or null where EchelonGraph's gate withheld them: title_withheld, summary_withheld), status (an alert's published or updated), language (ja), translated (false), date (the item's date in JPCERT/CC's feed), published_at (JPCERT/CC's publication time, where the feed states one), first_seen_at (when EchelonGraph first stored it; null for an item of the first answer EchelonGraph read, first_seen_backlog true), cve_ids, attribution, ${JPCERT_ATTRIBUTION}, document_title (JPCERT/CC's title, or the document's class and id when the title is withheld) and credit (the attribution, JPCERT/CC's title in its quote marks and the link; with no title served, the document's class and id in EchelonGraph's words outside any quotation, and that EchelonGraph withheld the title). ${SHOWN_ONLY} It is JPCERT/CC's text, not EchelonGraph's claim, and it is never translated. Absent where no JPCERT/CC document names the CVE, while EchelonGraph does not display JPCERT/CC's data, and from an API older than the field.`;

export const CERT_AT_RECORDS_FIELD = `CERT.at's warnings that name the CVE, each with authority cert-at, authority_name, kind (warning, or exploitation_notice with kind_stated_by CERT.at when CERT.at's title for the warning says it is being actively exploited: a statement of CERT.at's title about the warning as a whole, which may name several CVEs, not a statement that each CVE the warning names is exploited, and not EchelonGraph's), id (the warning's address below /de/warnungen/: CERT.at publishes no identifier), url (the warning on www.cert.at), title (CERT.at's German as published, or null with title_withheld true and title_withheld_by EchelonGraph: EchelonGraph's gate withheld it or, with text_served false, its current gate has not judged the warning yet, and nothing of EchelonGraph's stands in its place; document_title is null then too), text (the blocks of the warning's text EchelonGraph's gate served, each { kind: h, p, li or omitted, depth, segments }, a withheld sentence a null segment and a run of blocks withheld whole one omitted block), text_published, text_withheld (true only when the gate judged the text and served none of it), text_complete (false when anything was omitted), text_served (false for a warning this build's gate has not judged yet: then its facts alone, its link, dates, kind and CVE ids, without its title or text), language (de), translated (false), published_at (CERT.at's pubDate as last read), published_on (its date in Vienna), first_published_at (the pubDate EchelonGraph first read, which does not move), first_seen_at (when EchelonGraph first stored it; null for a warning of the first answer EchelonGraph read, first_seen_backlog true), cve_ids, attribution, ${CERT_AT_ATTRIBUTION}, document_title and credit (the attribution, CERT.at's title in its quote marks, or, when it is not shown, the warning's date and that EchelonGraph withheld its title, in EchelonGraph's words outside any quotation, and the link). ${SHOWN_ONLY} It is CERT.at's text, not EchelonGraph's claim, and it is never translated. Absent where no CERT.at warning names the CVE, while EchelonGraph does not display CERT.at's data, and from an API older than the field.`;

export const KNVD_RECORDS_FIELD = `KISA KNVD's posts that name the CVE, each with authority kisa-knvd, authority_name, kind (vulnerability_info or security_notice: KNVD's two feeds), feed, post_id, url (the original post on knvd.krcert.or.kr: every served post carries it, and a post without it is never served), title, summary and details (KISA's Korean as published, or null where EchelonGraph's gate withheld them: title_withheld, summary_withheld, details_withheld), text_served (false for a post this build's gate has not judged yet: its facts alone), scores (KISA's scores table: cve, cvss, severity, cwe, capec), products (the affected-versions rows the gate served: cve, product, affected, fixed) and products_withheld (how many it withheld), credits (each { kind: reported, provided or discovered, count, masked, via, via_withheld }: the people a post credits as masked names only, each word of a name its first character and ***; via the organisation the credit names as its coordinator, as KISA published it, only when it is on EchelonGraph's list of coordinators, else via_withheld true) and credits_withheld (a credit in any other shape is withheld), language (ko), translated (false), date and published_at (the post's pubDate), published_on (the post's day in Korea, YYYY-MM-DD, as ncsc_kr_records give it: for a date-only post the whole of KISA's date), published_time_known (false for a post KISA dated without a time of day: its pubDate is exactly midnight in Korea, 00:00:00 KST, and only that day in Korea is KISA's date, no time of day; absent from an API older than the field), first_seen_at (when EchelonGraph first stored it; null for a post of the first answer EchelonGraph read, first_seen_backlog true), cve_ids, attribution, ${KNVD_ATTRIBUTION}, document_title and credit (the attribution, KISA's title in its quote marks and the link; with no title shown, the post's id in EchelonGraph's words outside any quotation, and why). ${SHOWN_ONLY} It is KISA's text, not EchelonGraph's claim, and it is never translated. Absent where no KNVD post names the CVE, while EchelonGraph does not display KISA KNVD's data, and from an API older than the field.`;

export const NCSC_KR_RECORDS_FIELD = `NCSC (Korea)'s security advisories (보안권고문: Korea's National Cyber Security Center, not the UK's or the Netherlands' NCSC) that name the CVE, each with authority ncsc-kr, authority_name (NCSC (Korea)), id (the advisory's board id, BBSCTT00223476), url (the original advisory on www.ncsc.go.kr: every served advisory carries it, and an advisory without it is never served), title and text (NCSC's Korean as NCSC published it, as plain text: its formatting and its links' targets are not reproduced; WHOLE, its line breaks and non-breaking spaces kept, never shortened, masked, summarised or translated, not changed; or null where withheld: title_withheld, text_withheld and text_withheld_reason, a closed code: image when the text is or includes an image, table when it includes a table, markup when it includes other markup, gate when EchelonGraph's gate does not pass it (it holds a word EchelonGraph's closed vocabulary does not know, which could be a person's name, or something else the gate does not pass), empty when NCSC published no text in the advisory's body), text_served (false for an advisory this build's gate has not judged yet: its facts alone), language (ko), translated (false), published_on (NCSC's date, a day: no time of day is served) and published_time_known, first_seen_at (when EchelonGraph first stored it; null for an advisory of the first answer EchelonGraph read, first_seen_backlog true), cve_ids, attachments (each file's name as NCSC published it, or null with name_withheld true, its ext and size: the files are not copied, and are on NCSC's website), attribution, ${NCSC_KR_ATTRIBUTION}, document_title and credit (the attribution, NCSC's title in its quote marks and the link; with no title shown, the advisory's id in EchelonGraph's words outside any quotation, and why), conditions (NCSC's conditions for its materials, word for word: ${NCSC_KR_CONDITIONS}; absent from an API older than the field). ${SHOWN_ONLY} NCSC allows its advisories for non-commercial purposes only, with the source cited and no derivative works: EchelonGraph serves them on its free public surfaces only, and this server relays each record whole or not at all, never a part of NCSC's text. It is NCSC's text, not EchelonGraph's claim, and it is never translated. Absent where no NCSC advisory names the CVE, while EchelonGraph does not display NCSC (Korea)'s data, and from an API older than the field. EchelonGraph's statement of how it shows them: ${NCSC_KR_STATEMENT}`;

const dateFields = {
  published_at: opt(z.string()),
  first_seen_at: opt(z.string()),
  first_seen_backlog: opt(z.boolean()),
};
const creditFields = {
  echelongraph_url: opt(z.string()),
  cve_ids: opt(z.array(z.string())),
  attribution: opt(z.string()),
  document_title: opt(z.string()),
  credit: opt(z.string()),
};

const JPCERT_RECORD = z.looseObject({
      authority: opt(z.string()),
      authority_name: opt(z.string()),
      kind: kindOf(["alert", "weekly_report"]),
      id: opt(z.string()),
      item: opt(z.number()),
      url: opt(z.string()),
      title: opt(z.string()),
      title_withheld: opt(z.boolean()),
      summary: opt(z.string()),
      summary_withheld: opt(z.boolean()),
      status: opt(z.string()),
      language: opt(z.string()),
      translated: opt(z.boolean()),
      date: opt(z.string()),
      ...dateFields,
      ...creditFields,
    });
export const JPCERT_RECORDS = opt(z.array(JPCERT_RECORD)).describe(JPCERT_RECORDS_FIELD);

const CERT_AT_RECORD = z.looseObject({
      authority: opt(z.string()),
      authority_name: opt(z.string()),
      kind: kindOf(["warning", "exploitation_notice"]),
      kind_stated_by: opt(z.string()),
      id: opt(z.string()),
      url: opt(z.string()),
      title: opt(z.string()),
      title_withheld: opt(z.boolean()),
      title_withheld_by: opt(z.string()),
      text: opt(z.array(z.looseObject({ kind: opt(z.string()), depth: opt(z.number()), segments: opt(z.array(z.string().nullable())) }))),
      text_published: opt(z.boolean()),
      text_withheld: opt(z.boolean()),
      text_complete: opt(z.boolean()),
      text_served: opt(z.boolean()),
      language: opt(z.string()),
      translated: opt(z.boolean()),
      published_on: opt(z.string()),
      first_published_at: opt(z.string()),
      ...dateFields,
      ...creditFields,
    });
export const CERT_AT_RECORDS = opt(z.array(CERT_AT_RECORD)).describe(CERT_AT_RECORDS_FIELD);

const KNVD_RECORD = z.looseObject({
      authority: opt(z.string()),
      authority_name: opt(z.string()),
      kind: kindOf(["vulnerability_info", "security_notice"]),
      feed: opt(z.string()),
      post_id: opt(z.string()),
      url: opt(z.string()),
      title: opt(z.string()),
      title_withheld: opt(z.boolean()),
      summary: opt(z.string()),
      summary_withheld: opt(z.boolean()),
      details: opt(z.string()),
      details_withheld: opt(z.boolean()),
      text_served: opt(z.boolean()),
      scores: opt(
        z.array(z.looseObject({ cve: opt(z.string()), cvss: opt(z.string()), severity: opt(z.string()), cwe: opt(z.array(z.string())), capec: opt(z.array(z.string())) })),
      ),
      products: opt(z.array(z.looseObject({ cve: opt(z.string()), product: opt(z.string()), affected: opt(z.string()), fixed: opt(z.string()) }))),
      products_withheld: opt(z.number()),
      credits: opt(
        z.array(z.looseObject({ kind: opt(z.string()), count: opt(z.number()), masked: opt(z.array(z.string())), via: opt(z.string()), via_withheld: opt(z.boolean()) })),
      ),
      credits_withheld: opt(z.boolean()),
      language: opt(z.string()),
      translated: opt(z.boolean()),
      date: opt(z.string()),
      // #4112: false for a post KISA dated without a time of day; optional, so an older API's records still parse.
      published_time_known: opt(z.boolean()),
      // #4112: the post's day in Korea, YYYY-MM-DD (as ncsc_kr_records' published_on); optional for an older API.
      published_on: opt(z.string()),
      ...dateFields,
      ...creditFields,
    });
export const KNVD_RECORDS = opt(z.array(KNVD_RECORD)).describe(KNVD_RECORDS_FIELD);

// #4054: one NCSC (Korea) advisory as core-backend serves it (cve.NCSCKRRecord: ncsckr.Record and echelongraph_url).
const NCSC_KR_RECORD = z.looseObject({
      authority: opt(z.string()),
      authority_name: opt(z.string()),
      id: opt(z.string()),
      url: opt(z.string()),
      title: opt(z.string()),
      title_withheld: opt(z.boolean()),
      text: opt(z.string()),
      text_withheld: opt(z.boolean()),
      text_withheld_reason: opt(z.string()),
      text_served: opt(z.boolean()),
      language: opt(z.string()),
      translated: opt(z.boolean()),
      published_on: opt(z.string()),
      published_time_known: opt(z.boolean()),
      attachments: opt(z.array(z.looseObject({ name: opt(z.string()), name_withheld: opt(z.boolean()), ext: opt(z.string()), size: opt(z.number()) }))),
      first_seen_at: opt(z.string()),
      first_seen_backlog: opt(z.boolean()),
      // NCSC's conditions for its materials (ncsckr.Conditions); optional, so an older API's records still parse.
      conditions: opt(z.string()),
      ...creditFields,
    });
export const NCSC_KR_RECORDS = opt(z.array(NCSC_KR_RECORD)).describe(NCSC_KR_RECORDS_FIELD);

/** core-backend vulnalias.TVNAttribution, word for word. */
export const TVN_ATTRIBUTION = "Source: TWCERT/CC TVN";

/** One TWCERT/CC TVN record as core-backend serves it (cve.TVNRecord: tvn.Record and echelongraph_url): its identifiers
 *  and structured values alone, no title, vendor, Affected Products, description, solution or link from its page. */
export const TVN_RECORD = z.looseObject({
  authority: opt(z.string()),
  authority_name: opt(z.string()),
  id: opt(z.string()),
  url: opt(z.string()),
  echelongraph_url: opt(z.string()),
  language: opt(z.string()),
  translated: opt(z.boolean()),
  cve_ids: opt(z.array(z.string())),
  cvss: opt(
    z.array(
      z.looseObject({
        cve_id: opt(z.string()),
        score: opt(z.number()),
        severity: opt(z.string()),
        version: opt(z.string()),
        vector: opt(z.string()),
      }),
    ),
  ),
  public_date: opt(z.string()),
  page_date: opt(z.string()),
  credit: opt(z.string()),
  record_read: opt(z.boolean()),
  credit_masked: opt(z.boolean()),
  masking: opt(z.string()),
  revision: opt(z.number()),
  revised_at: opt(z.string()),
  page_read_at: opt(z.string()),
  read_at: opt(z.string()),
  first_seen_at: opt(z.string()),
  attribution: opt(z.string()),
});

/** core-backend vulnalias.JVNAttribution, word for word. */
export const JVN_ATTRIBUTION = "Source: JVN iPedia (IPA)";

/** One JVN iPedia record as core-backend serves it (cve.JVNRecord: apacadv.AuthorityRecord and echelongraph_url): IPA's
 *  English as EchelonGraph's closed templates leave it, credited, linked to the record on jvndb.jvn.jp. */
export const JVN_RECORD = z.looseObject({
  authority: opt(z.string()),
  authority_name: opt(z.string()),
  id: opt(z.string()),
  url: opt(z.string()),
  echelongraph_url: opt(z.string()),
  title: opt(z.string()),
  description: opt(z.string()),
  // summary is the text EchelonGraph derived from the record's
  // structured fields, in a withheld description's place, or beside a
  // served one of which no main statement is served.
  summary: opt(z.string()),
  description_excerpted: opt(z.boolean()),
  title_excerpted: opt(z.boolean()),
  description_withheld: opt(z.boolean()),
  title_withheld: opt(z.boolean()),
  language: opt(z.string()),
  translated: opt(z.boolean()),
  issued_at: opt(z.string()),
  modified_at: opt(z.string()),
  attribution: opt(z.string()),
});

// ── EchelonGraph's page of an advisory or a record: its URL, as the site's route writes it ──

/** The site every advisory and record page is on (core-backend's siteURL: the echelongraph_url it serves is on it). */
export const SITE_URL = "https://echelongraph.io";

/** Each record-page slug's id as the authority writes it: marketing-site lib/authorityRecordRoute.ts RECORD_ID_SHAPE and
 *  core-backend vendoradv's registered shapes (each table's CHECK), CERT.at's key at most RECORD_ID_MAX characters. */
export const RECORD_ID_SHAPE: Readonly<Record<string, RegExp>> = {
  jpcert: /^(?:at[0-9]{6}|wr[0-9]{6}#[1-9][0-9]{0,2})$/,
  "cert-at": /^20[0-9]{2}\/(?:1[0-2]|[1-9])\/[a-z0-9]+(?:-[a-z0-9]+)*$/,
  knvd: /^(?:info|notice)-[0-9a-f]{24}$/,
  twcert: /^TVN-[0-9]{9}$/,
  jvn: /^JVNDB-[0-9]{4}-[0-9]{6}$/,
  "ncsc-kr": /^BBSCTT[0-9]{8}$/,
};
export const RECORD_ID_MAX = 220;

/** Whether id is one the slug's authority writes (false for any other slug). */
export function isAuthorityRecordId(slug: string, id: string): boolean {
  const rx = RECORD_ID_SHAPE[slug];
  return !!rx && id.length <= RECORD_ID_MAX && rx.test(id);
}

/** The site's route admits a vendor's advisory id of this shape only (marketing-site lib/vendorAdvisoryRoute.ts: every id
 *  production holds; at most 128 characters, no URL scheme at its start), and a vendor slug of this shape that is not one
 *  of core-backend's own route words. */
const ROUTE_VENDOR = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const ROUTE_WORDS: ReadonlySet<string> = new Set(["by-cve", "sitemap", "summary", "coverage", "trends"]);
const ROUTE_ID = /^[A-Za-z0-9](?:[A-Za-z0-9 :._-]*[A-Za-z0-9])?$/;
const ROUTE_ID_MAX = 128;
const ROUTE_SCHEME = /^[A-Za-z]+:/;

/** EchelonGraph's own page of a vendor's advisory or a national authority's record:
 *  https://echelongraph.io/pulse/vendor-advisories/<vendor>/<id, percent-encoded as encodeURIComponent does>, the URL
 *  the site's route answers (marketing-site ourRecordURL and the advisory page's canonical; core-backend
 *  authorityslugs.OurRecordURL, whose echelongraph_url get_cve relays, writes the same). null when the site's route
 *  would answer no page for that vendor and id (lib/vendorAdvisoryRoute.ts isAdvisoryRoute's shapes). */
export function ourPageURL(vendor: unknown, id: unknown): string | null {
  if (typeof vendor !== "string" || typeof id !== "string" || !ROUTE_VENDOR.test(vendor) || ROUTE_WORDS.has(vendor)) return null;
  const ok = Object.hasOwn(RECORD_ID_SHAPE, vendor) ? isAuthorityRecordId(vendor, id) : id.length <= ROUTE_ID_MAX && ROUTE_ID.test(id) && !ROUTE_SCHEME.test(id);
  return ok ? `${SITE_URL}/pulse/vendor-advisories/${vendor}/${encodeURIComponent(id)}` : null;
}

/** A vendor-advisory row's echelongraph_url, in the outputSchema of every tool whose rows carry one. */
export const ROW_ECHELONGRAPH_URL_FIELD =
  "EchelonGraph's own page of this advisory: https://echelongraph.io/pulse/vendor-advisories/<vendor>/<vendor_advisory_id, percent-encoded>, beside the vendor's or the authority's own page. Absent where the vendor and vendor_advisory_id name no page EchelonGraph's site serves.";

/** row with its echelongraph_url (ourPageURL of its vendor and vendor_advisory_id), a new object; row as it is when it
 *  is no object or names no page. */
export function withOurPage<T>(row: T): T {
  if (row === null || typeof row !== "object" || Array.isArray(row)) return row;
  const r = row as Record<string, unknown>;
  const url = ourPageURL(r.vendor, r.vendor_advisory_id);
  return url ? ({ ...r, echelongraph_url: url } as T) : row;
}

// ── A record's own EchelonGraph page (#3878), read by vendor and id ──
// GET /api/v1/public/vendor-advisories/{jpcert|cert-at|knvd|twcert|jvn|ncsc-kr}/{id} answers EchelonGraph's page of one of
// these records (core-backend vendoradv authority_records.go): authority_record is the record exactly as the CVE's
// *_records key serves it. It is a national authority's record, not a vendor advisory. A TVN id can name more than
// one record (TWCERT/CC reused two ids, #3485): its page also answers authority_records, every record under it.

/** The six record-page slugs, and who each is: the authority value and credit its record carries, and what the
 *  record is. creditLine false: the record's credit key is not a credit line (TVN's is TWCERT/CC's Credit field,
 *  masked: the people a record credits; a JVN iPedia record has none), or (NCSC (Korea)'s) holds a title the note may
 *  not carry whole, so the answer's credit is the attribution and
 *  the link. */
export const AUTHORITY_RECORD_PAGES: Readonly<Record<string, { name: string; authority: string; attribution: string; what: string; creditLine: boolean }>> = {
  jpcert: { name: "JPCERT/CC", authority: "jpcert-alerts", attribution: JPCERT_ATTRIBUTION, what: "JPCERT/CC's text in Japanese as published, not translated", creditLine: true },
  "cert-at": { name: "CERT.at", authority: "cert-at", attribution: CERT_AT_ATTRIBUTION, what: "CERT.at's text in German as published, not translated", creditLine: true },
  knvd: { name: "KISA KNVD", authority: "kisa-knvd", attribution: KNVD_ATTRIBUTION, what: "KISA KNVD's text in Korean as published, not translated", creditLine: true },
  twcert: {
    name: "TWCERT/CC",
    authority: "twcert_tvn",
    attribution: TVN_ATTRIBUTION,
    what: "TWCERT/CC's identifiers and structured values as published, the Credit field's personal names masked, not translated",
    creditLine: false,
  },
  jvn: {
    name: "JVN iPedia",
    authority: "jvn_ipedia",
    attribution: JVN_ATTRIBUTION,
    what: "IPA's English as EchelonGraph's closed templates leave it (get_cve's authority_records states the rules), not translated",
    creditLine: false,
  },
  "ncsc-kr": {
    name: "NCSC (Korea)",
    authority: "ncsc-kr",
    attribution: NCSC_KR_ATTRIBUTION,
    what: "NCSC's Korean as NCSC published it, as plain text (its formatting and its links' targets are not reproduced), each title and text whole or withheld whole, not translated and not changed",
    // The answer's text names the advisory by its attribution and link, never by NCSC's title: the note's sentences
    // (index.ts sentences()) fold white space, U+00A0 among it, and split at ". ", so a title in them would reach the
    // reader changed. NCSC's title is whole in data.authority_record (its title, document_title and credit).
    creditLine: false,
  },
};

export const AUTHORITY_RECORD_FIELD = `Present only when vendor is jpcert, cert-at, knvd, twcert, jvn or ncsc-kr, only while EchelonGraph displays that authority's data: a national authority's record, not a vendor advisory, on EchelonGraph's page of the record, exactly as the CVE record's jpcert_records, cert_at_records, kisa_knvd_records, tvn_records, (for JVN iPedia) authority_records or ncsc_kr_records serves it: credited (attribution ${JPCERT_ATTRIBUTION}, ${CERT_AT_ATTRIBUTION}, ${KNVD_ATTRIBUTION}, ${TVN_ATTRIBUTION}, ${JVN_ATTRIBUTION} or ${NCSC_KR_ATTRIBUTION}; for the first three and NCSC (Korea) also credit, the attribution, the authority's title in its quote marks or, where EchelonGraph's gate withheld the title, the document named in EchelonGraph's words outside any quotation, and its link, and for TWCERT/CC TVN credit is the record's Credit field, masked), url (the record on the authority's own site), language (ja, de or ko; en or zh-Hant for TWCERT/CC TVN; en for JVN iPedia), translated (false), echelongraph_url (this page), which ${recordPageAnswers("that authority")} ${RECORD_PAGE_EXAMPLE}, cve_page_ids then empty; advisory_id and vendor_advisory_id are the record's id (JPCERT/CC's at260035 or wr261126#1, a CERT.at warning's <year>/<month>/<slug>, a KNVD post's feed and post id, info-<post id> or notice-<post id>, a TVN id, TVN-202611010, a JVNDB id, JVNDB-2026-000172, an NCSC (Korea) advisory's board id, BBSCTT00223476). NCSC (Korea)'s title and text are NCSC's Korean whole, or null where withheld, never a part of them. It is the authority's text, not EchelonGraph's claim, and it is never translated.`;

export const AUTHORITY_RECORD = opt(z.union([JPCERT_RECORD, CERT_AT_RECORD, KNVD_RECORD, TVN_RECORD, JVN_RECORD, NCSC_KR_RECORD])).describe(AUTHORITY_RECORD_FIELD);

export const AUTHORITY_RECORDS_FIELD = `Present only when vendor is twcert: every TWCERT/CC TVN record EchelonGraph serves under the TVN id that names at least one CVE EchelonGraph holds that is not rejected (one naming no such CVE only where EchelonGraph has cleared TWCERT/CC for it), each as tvn_records serves it, authority_record the first of them. A TVN id names one record, except where TWCERT/CC used it for more than one (TWCERT/CC has used a TVN id for more than one record); cve_ids then holds every CVE they name.`;

export const AUTHORITY_RECORDS = opt(z.array(TVN_RECORD)).describe(AUTHORITY_RECORDS_FIELD);

/** The method of an answer that is an authority's record: never "vendor advisory". */
export const AUTHORITY_RECORD_METHOD =
  "A national authority's record (JPCERT/CC's alerts and Weekly Report items, CERT.at's warnings, KISA KNVD's posts, TWCERT/CC's TVN records, JVN iPedia's records, NCSC (Korea)'s security advisories) as EchelonGraph holds it from that authority's own feed or pages, on EchelonGraph's page of the record: served only while EchelonGraph displays that authority's data, credited and linked to the authority's own page, in its own language, never translated. Not a vendor advisory.";

const strField = (o: Record<string, unknown>, k: string): string | null => (typeof o[k] === "string" && o[k] !== "" ? (o[k] as string) : null);

/** A record page's answer for vendor (one of the six slugs), or null for any other answer: the text's head (the
 *  authority's credit and its original link, then our page) and the record's first_seen_at. Fail closed: a record
 *  that is not the slug's authority's, or carries no credit of its, is no authority answer. */
export function authorityRecordAnswer(vendor: string, data: unknown): { text: string; firstSeen: string | null } | null {
  const page = AUTHORITY_RECORD_PAGES[vendor];
  if (!page || data === null || typeof data !== "object") return null;
  const rec = (data as Record<string, unknown>).authority_record;
  if (rec === null || typeof rec !== "object" || Array.isArray(rec)) return null;
  const r = rec as Record<string, unknown>;
  if (r.authority !== page.authority || r.attribution !== page.attribution) return null;
  const id = strField(data as Record<string, unknown>, "vendor_advisory_id") ?? strField(data as Record<string, unknown>, "advisory_id") ?? "";
  const url = strField(r, "url");
  const credit = (page.creditLine ? strField(r, "credit") : null) ?? [page.attribution, url].filter(Boolean).join(", ");
  const ours = strField(r, "echelongraph_url");
  // The authority's own conditions for its materials, where its record carries them (NCSC (Korea)'s), as served.
  const conditions = strField(r, "conditions");
  const all = (data as Record<string, unknown>).authority_records;
  // EchelonGraph's count of the records it serves under the id, never one of the authority's (#3878 review).
  const more = Array.isArray(all) && all.length > 1 ? ` EchelonGraph shows ${all.length} records ${page.name} published under this id; data.authority_records holds each, this one the first.` : "";
  const text =
    ` Returned ${page.name}'s record ${id}: a national authority's record, not a vendor advisory. ${credit}.` +
    (url ? ` The original: ${url}.` : "") +
    (ours ? ` EchelonGraph's page of it: ${ours}.` : "") +
    more +
    ` It is ${page.what}, and not EchelonGraph's claim.` +
    (conditions ? ` ${page.name}'s conditions for its materials: ${conditions}.` : "");
  return { text, firstSeen: strField(r, "first_seen_at") };
}

/** resolved_from's fields for an authority's own document (a JPCERT/CC alert): its title, link and credit. */
export const AUTHORITY_RESOLVED_FROM_FIELDS = {
  document_title: opt(z.string()),
  url: opt(z.string()),
  credit: opt(z.string()),
};

/** resolved_from's description of a JPCERT/CC alert id, appended to get_cve's. */
export const JPCERT_RESOLVED_FROM =
  "While EchelonGraph displays JPCERT/CC's data, the identifier asked for may also be a JPCERT/CC alert id (at260035, namespace jpcert_at); then source is jpcert-alerts, what mapped it is JPCERT/CC's own alert as EchelonGraph holds it, not the alias table, and it carries attribution Source: JPCERT/CC and the alert's document_title, url (its page on www.jpcert.or.jp) and credit. An alert that names more than one CVE is answered invalid_input, listing its CVEs and the alert's credit (the API's 300), and one of them is then asked for by its CVE ID.";

/** The note for an id resolved from an authority's own document (a JPCERT/CC alert), or null for any other:
 *  the alert's document_title and link, then JPCERT/CC's credit, whatever attribution field the API sent. The
 *  title is NOT put in JPCERT/CC's quote marks: with its title withheld, document_title is EchelonGraph's label
 *  of the document (its class and id), and nothing of ours goes in an authority's quotation. */
export function authorityResolvedVia(id: string, ns: string, source: string, title: string, url: string): { id: string; how: string; attribution: string } | null {
  if (source !== "jpcert-alerts") return null;
  const doc = [title, url].filter(Boolean).join(", ");
  return {
    id: `${id} (${ns})`,
    how: `from JPCERT/CC's own alert as EchelonGraph holds it${doc ? ` (${doc})` : ""}`,
    attribution: ` ${JPCERT_ATTRIBUTION}.`,
  };
}

/** The sentence get_cve's cve_id argument adds for a JPCERT/CC alert id. */
export const JPCERT_ARG = "A JPCERT/CC alert ID (at260035) is accepted only while EchelonGraph displays JPCERT/CC's data.";
