# echelongraph-mcp: how each tool reads its answer

Part of the [README](../README.md), whose Tools table says what each tool answers. This page says,
field by field, how `cve_summary`, `get_cve`, `search_cves`, `cve_exposure` and `check_affected`
read the API's answer, how `check_sbom` and `scan_manifest` cut their rows past the
structured result's budget, and how the vendor-advisory tools read each vendor's window; `exposure_radar` has [a page of its own](exposure-radar.md). It is kept out
of the README because npm keeps only the first 65,536 characters of a package's README, and the
package ships it in `docs/`. Exposure counts are derived from Shodan data. Shodan data is owned by
Shodan, which holds its copyright (© Shodan).

## How `cve_summary` reads its counts

`summary.critical`, `summary.high`, `summary.medium` and `summary.low` count the active CVEs by
severity band, and `summary.total` counts them all. `summary.none` counts the active CVEs with no
severity band from any source: CVEs not yet scored, not CVEs rated None. The answer sends the same
count again as `summary.unscored`.

`summary.nvd_critical`, `summary.nvd_high`, `summary.nvd_medium`, `summary.nvd_low` and
`summary.nvd_none` count the same active CVEs a second time, by NVD's CVSS severity label (v3.x,
else v4.0). Before NVD's record arrives, or where it gives none, a pre-NVD label from the CVE.org
record or a GitHub advisory can stand in. They are provenance, never EchelonGraph's severity band. `summary.nvd_none` counts the active CVEs with no
Critical, High, Medium or Low label there, and many of those carry an NVD CVSS v2 score instead, so
it is neither a count of CVEs rated None nor the count of CVEs with no severity, which is
`summary.none`.

`summary.rejected` counts the CVE records rejected (withdrawn) by their numbering authority.
`summary.total` and the other counts leave them out, and they are withdrawn records, never
vulnerabilities.

`poller` holds the in-memory counters of the NVD poller of the one API instance that answered,
counted since that instance last started and zeroed on every restart: they describe that instance,
never the feed's size, intake, reliability or freshness, and the note says so whenever the answer
carries `poller`. A `poller` field the answer sends in a JSON type other than the one the
outputSchema describes is left out and named in the note, and a `poller` that is neither a JSON
object nor null is left out whole; `summary` is relayed either way, so a change to that diagnostic
block never withholds the counts.

`nvd_poll` is when the fleet of API instances last completed an NVD poll: `last_completed_at` (the
end of the last window fetched and stored without an error), with `scope` `fleet` and the poll's
`interval`. The API leaves it out when that time is unknown, and never puts the answering
instance's counters in its place. It is the result's `freshness` (`freshness.nvd_poll`, its time as
`last_run_at`) where `last_completed_at` is a real RFC 3339 time at most 5 minutes after this
server's clock and `scope` is `fleet`. Otherwise `freshness` is `null`, and the note says whether
the answer carries no `nvd_poll` or one without such a time. `poller.last_poll_at` is never the
feed's freshness.

The tool relays the API's JSON as it was sent, less a `poller` field left out as above. When
`summary.none`, `summary.nvd_none` or `summary.rejected` is above zero, the note says what it
counts, with the number from the answer.
The note says the five NVD counts add up to `summary.total` only when the answer's do, and says
nothing about a field the answer does not carry.

## How `get_cve` and `search_cves` read the EchelonGraph score

`echelongraph_score` (0 to 10), its band `echelongraph_severity` and the risk priority
`echelongraph_risk` (0 to 100) are EchelonGraph's score only when the record's
`score_assessed` is `true`. A CVE EchelonGraph has not scored carries `score_assessed: false`,
and it is **not yet scored**, not scored 0. The API leaves those three fields out on it, or (an
API before that change) sends `0`, `NONE` and `0` as placeholders, which are not a rating and do
not mean the CVE is harmless. Its `score_confidence` is `NONE`, and `score_unassessed_reason`
says why: no source has yet published severity data EchelonGraph can score, or the record was
rejected (withdrawn) by its numbering authority, and a rejected record is never scored.

On a scored CVE, `score_confidence` says how confident EchelonGraph is in its score. It also counts
entries that GitHub copied from NVD's feed without review, so for those CVEs it can be higher than
it would be without the copy.

Both tools relay the API's JSON as it was sent, and the note says what the score is, for
`get_cve` per CVE and for `search_cves` per row, naming each CVE it is about:

| API answer | What the note says |
|---|---|
| `score_assessed: true` | Nothing more: the score is a score. |
| `score_assessed: false` | **NOT YET SCORED**, tagged "(score_assessed: false)": report the CVE as not yet scored, never as a zero or low score. Each of `echelongraph_score`, `echelongraph_severity` and `echelongraph_risk` it carries is named as a placeholder. A rejected record is **NOT SCORED** instead. |
| no `score_assessed` field | The answer does not say whether the CVE was scored (an API older than the field), and a zero `echelongraph_score` in it is not a rating. |

## How `get_cve` and `search_cves` take an EUVD, GHSA, OSV or GCVE-0 ID

`get_cve`'s `cve_id` may be a CVE ID or another identifier of the same vulnerability: an ENISA
EUVD ID (`EUVD-2026-90503`), a GCVE-0 ID (`GCVE-0-2024-3094`), a GitHub Security Advisory ID
(`GHSA-xxxx-xxxx-xxxx`) or an OSV ID (`PYSEC-`, `GO-`, `RUSTSEC-`, `GSD-`, `MAL-`), in any letter
case. The server sends it as asked, and EchelonGraph's API looks it up. Coverage differs by
namespace. ENISA EUVD and GCVE-0 IDs resolve to their CVE: an EUVD ID through EchelonGraph's alias
table (source `enisa_euvd`) while EchelonGraph displays ENISA's data, and a GCVE-0 ID by the GCVE
specification itself (source `gcve_gna0`), under which GCVE-0-YYYY-N is CVE-YYYY-N. 97.5% of a
random 200 reviewed GitHub advisories resolve to their CVE. An OSV ID resolves only where
EchelonGraph's alias table maps it to a CVE.

An ID the API maps to its CVE is answered with that CVE's record, carrying `resolved_from`: the ID
asked for, its `namespace`, and the `source` that mapped it — `enisa_euvd`, `github` or `osv`
through EchelonGraph's alias table, or `gcve_gna0`. The note says so:
"Resolved EUVD-2026-90503 (euvd) to CVE-2026-80276 through EchelonGraph's alias table (source enisa_euvd). Source: ENISA EUVD."
An ID the table maps to no CVE is the API's 404 and an alias table that could not be read its 503:
each is a failed result quoting the API's message, never an empty one. An ID that names several
CVEs (a GHSA can, and a JPCERT/CC alert often does) is the API's 300 (`ALIAS_AMBIGUOUS`) listing
them: an `invalid_input` result naming each candidate CVE (and, for a JPCERT/CC alert, the alert's
credit), never a failure to retry; ask for one of them by its CVE ID.

A `search_cves` search for such an ID lists exactly the CVEs it names, none for an ID the table
maps to no CVE, and the page carries `resolved_from` when it names any; the note says the rows are
exactly those CVEs.

The record's `aliases` lists the CVE's other identifiers with their sources. Its `eu_kev`, where
present, is the CVE's listing on ENISA's EU Known Exploited Vulnerabilities catalogue: ENISA's
date (`date_added`), the reporting source as ENISA records it (`reported_by`), and ENISA's
attribution on every listing. EUVD IDs in `aliases` and `eu_kev` are served only while
EchelonGraph displays ENISA's data; the note names an EU KEV listing as ENISA's data. `kev_listed`
remains CISA's catalog.

Every value of ENISA's EUVD carries the attribution "Source: ENISA EUVD": each EUVD ID in
`aliases`, a `resolved_from` whose `source` is `enisa_euvd`, and the `eu_kev` listing, whose
attribution begins with it. Each sentence of the note that names ENISA's data ends with that
attribution, and says it even where an older API answer carries no `attribution` field. GitHub's and
OSV's values carry none.

While EchelonGraph displays JVN iPedia's data, the record's `authority_records` holds IPA's JVN
iPedia records of the CVE and `stated_affected` the products they state. JVN iPedia (IPA) records
carry their own attribution, "Source: JVN iPedia (IPA)", and are shown in IPA's English, not
translated. IPA's title, and each sentence or list line of IPA's description, is shown
only when it matches, in full, one of a closed list of templates written from
IPA's own records: fixed wording, with slots that hold only the record's own
product and vendor names as its CPE product data states them, a version, a
CVE, CWE or JVN identifier, a number, or one entry of a closed list of
weakness and impact phrases (or MITRE's name for one of the record's CWE ids).
Every other word of IPA's text is left out, and nothing is cut from a sentence
or a title to make it match. A description that lost any of IPA's text ends
“[sentences omitted]”; when nothing of it matches, or none of its sentences
that say what is vulnerable does, EchelonGraph shows a summary, and in place
of a title a title, derived from the record's structured fields, with a link
to IPA's text. The structured fields are shown only inside closed grammars
(the CVSS version, severity, type, vector and score; the CPE name and its
version), and a value outside them is not shown. IPA's product data (each
product's vendor and product names and every part of its CPE name) is shown
only when it passes one closed check, which a value fails when it holds a
character outside ASCII (a no-break or other non-ASCII space included) or a
control character other than white space (tab, line feed, carriage return,
vertical tab, form feed are collapsed), an at-sign (“@”, “%40”, “(at)”, “[at]”
and other written forms, or “at” followed by “dot”), an address or a host name
(a scheme such as “https:”, “mailto:” or “skype:”, a double slash, “www.”, a
dot written in brackets such as “[.]” or “(dot)”, or as “-dot-” or “_dot_” in
lower case or capitals, an IP address outside a CPE name's version and update,
or a host on a public suffix or a special-use top-level name, wherever it
stands and whether its dots are written plainly, in any of those spellings, as
“ dot ” or “ DOT ”, or with a space beside them (an abbreviation's full stop
such as “Co. ” is no host's dot before a capitalised word when the abbreviation stands at the value's start or after a space, “(”, an ampersand, “,”, a quote or “/”, and no dot joins it to the word before it); a vendor's name may be a domain alone whose
name is its CPE vendor name, or that CPE vendor name followed by organisation
words such as “Foundation”), an e-mail address or a
telephone number in a shape the rule reads, or a credit cue on a closed list
(“reported by”, “thanks to”, “h/t” and others), or, for a part of a CPE name,
anything outside the CPE 2.2 grammar. A name that fails is replaced by its CPE
name's part, a CPE name with a part that fails is not shown, a record with a
vendor or a product no name of which passes is not shown at all, and products
shown otherwise than IPA published them are labelled so. The record's CPE
vendor and CPE product names are shown as IPA's structured product data names
them when they pass that check, even where one is a person's name, and a name
read from IPA's free text is never shown. A reference is shown as its address
only, and only when it is an authority's address on a closed list (cve.org,
nvd.nist.gov, jvn.jp, ipa.go.jp and others) in one of that authority's fixed
forms, whose only free part is an identifier, a number or a word of the
record's own product data; every other address is left out. This was measured
on IPA's feeds with every person's name replaced by an invented one, and on
four of IPA's year feeds held out of the build (counts only). A withheld description is absent and `summary`
carries the derived text (`description_withheld` true); a withheld title is the derived one
(`title_withheld`). `description_excerpted` and `title_excerpted` say whether the field served
differs from IPA's in any way, and a reference is its URL alone — IPA's source label, free-text
identifier and title are never served. Each record also carries `echelongraph_url`, EchelonGraph's own page
of the record (`https://echelongraph.io/pulse/vendor-advisories/jvn/<JVNDB id>`, which shows the record
as `authority_records` does and answers for a record naming at least one CVE EchelonGraph holds that is
not rejected, and for a record naming no such CVE only where EchelonGraph has cleared JVN iPedia for it),
beside IPA's `url`. A
JVNDB ID in `aliases` carries the same attribution. A JVNDB ID
(JVNDB-2026-000172) may be passed as `get_cve`'s `cve_id` only while EchelonGraph displays JVN
iPedia's data; the record's `resolved_from` then names source `jvn_ipedia` with the same
attribution, and get_cve's note carries it too. A stated product is IPA's statement
(`echelongraph_assertion` false), never matched against an inventory.

While EchelonGraph displays TWCERT/CC's TVN data, the record's `tvn_records` holds TWCERT/CC's
Taiwan Vulnerability Notes (TVN) that name the CVE, each credited "Source: TWCERT/CC TVN" with a
link to the record's own page on www.twcert.org.tw (`url`), where TWCERT/CC's full advisory is, and
`echelongraph_url`, EchelonGraph's own page of the record
(`https://echelongraph.io/pulse/vendor-advisories/twcert/<TVN id>`, which answers for a record naming
at least one CVE EchelonGraph holds that is not rejected, and for a record naming no such CVE only where
EchelonGraph has cleared TWCERT/CC for it), its `language` the language of the page its values were read from (`en` or
`zh-Hant`) and `translated` false. Each carries the record's identifiers and structured values alone:
`id` (TVN-), `cve_ids`, `cvss` (each `{ cve_id, score, severity, version, vector }`, `cve_id` set on a
record of several CVEs), `public_date` and `page_date` (YYYY-MM-DD), and `credit` (the Credit field,
masked; `credit_masked` true when the record has one). No title, vendor, Affected Products, description,
solution or link taken from the page is served or stored; the CVE's own vendor, product and
description are CVE.org's. EchelonGraph shows and stores of a TWCERT/CC TVN record only its TVN ID,
its CVE IDs, its CVSS scores, severities and vectors, its Public Date, the date its page shows and
its Credit field, each as TWCERT/CC published it, not translated, and the language its page was
served in, with a link to the record's own page on TWCERT/CC's site, where its full advisory is. No
other text of TWCERT/CC's is shown or stored, its title, its vendor, its Affected Products, its
Description and its Solution among it, nor is any link its page lists: a reporter's name could stand
in any of that text, and EchelonGraph does not search it for names. Of the record's title as
TWCERT/CC's list shows it EchelonGraph keeps only a hash, to see when it changes. The one change to
TWCERT/CC's text is to the Credit field, which names a record's reporters: at TWCERT/CC's request
their personal names are masked, and organisations' names are shown as published only when they are
on EchelonGraph's reviewed list of organisations. In it only white space and punctuation separate
words: every other character, a symbol or a number of any kind among them, is part of a word. A word
in it is shown as published only when it is a CVE ID, an "@" that is not part of a handle, one of
the words "and", "from", "of", "at", "the", "with", "for", "via", "by", "in", "on", "behalf" and
"working" written in lower case with a word that is not one of them before it and after it on its
line, or part of the name of an organisation on that list, written out in full as listed (in Latin
letters in any case, in Chinese characters exactly). Every other word is shown as its first
character followed by ***, an organisation's name that is not on the list included (a name is added
to the list only after review, never by the mask), and a handle keeps its @. Two masked words with
only white space between them, a line break included, are shown as one masked word when, on each
side of the space, the word is of a single character or the character beside the space is in Chinese
characters, kana or Hangul, and so are two masked words of a single character with white space or
punctuation but no bracket between them. An e-mail address written with @ or (at), a web address
that begins with a scheme such as https:// or with www., or a telephone number of seven or more
digits of any script in it is removed, read across its line breaks: a line break may stand after an
e-mail address's @ or (at), beside its host's full stops and between a telephone number's digits,
never before its @ or (at), and ends a web address. An e-mail address's name stops at white space, a
bracket, a quote, a comma, a semicolon, a colon, a slash and a Chinese character, kana or Hangul,
and a word an address takes with it is removed with it, never shown. A record whose page cannot be
read into these values (among other reasons, a field EchelonGraph does not know, a CVSS field or a
date it cannot read whole, or markup other than text in a field it reads) is shown as its TVN ID,
its CVE IDs and the link to its page only. Only what was read from TWCERT/CC in the last seven days
is shown, and `read_at` says when: a record whose page has not been read yet, could not be read into
its values, or was not read in the last seven days carries its list row alone (`record_read` false:
its `id`, `cve_ids` and `url`) while TWCERT/CC's list naming it was; a record neither of which was
read in the last seven days, or whose page answered 404 or 410 on three requests running, is not
shown. A TVN ID in `aliases` carries the same attribution, and a TVN ID (TVN-202611010) may be
passed as `get_cve`'s `cve_id` only while EchelonGraph displays TWCERT/CC's TVN data.

Three more national authorities' records reach `get_cve`'s record, each only while EchelonGraph
displays that authority's data, per CVE, and on each record's own
EchelonGraph page (`https://echelongraph.io/pulse/vendor-advisories/<slug>/<id>`), which answers
for a record naming at least one CVE EchelonGraph holds that is not rejected, and for a record naming no
such CVE only where EchelonGraph has cleared that authority for it (for example KISA KNVD, whose grant
allows it), `get_vendor_advisory`'s `cve_page_ids` then empty (no list, export or search row carries
them). Which authorities are cleared, and from when, is EchelonGraph's licence decision per authority
(#3878), and it can change with no new version of this server. Each is relayed
as the API serves it, in the authority's language and never translated (`translated` false), with
`echelongraph_url`, that page (slug `jpcert`, `cert-at` or `knvd`; the id JPCERT/CC's at260035 or
wr261126#1, a CERT.at warning's `<year>/<month>/<slug>`, a KNVD post's feed and post id,
`info-<post id>` or `notice-<post id>`), beside the authority's own `url`, the authority's time, `published_at`
(JPCERT/CC's is null where its feed states none), and `first_seen_at` (EchelonGraph's; null for an
item of the first answer EchelonGraph read, `first_seen_backlog` true):

- `jpcert_records`: JPCERT/CC's alerts (注意喚起) and Weekly Report items, each credited
  "Source: JPCERT/CC" with the document's title (or, where EchelonGraph's gate withheld the title, the
  document's class and id in EchelonGraph's words, outside any quotation) and a link to its page on
  www.jpcert.or.jp, its
  `kind` `alert` or `weekly_report`, its title and summary JPCERT/CC's Japanese (`language` `ja`)
  or null where EchelonGraph's gate withheld them (`title_withheld`, `summary_withheld`). A JPCERT/CC
  alert ID (at260035) may be passed as `get_cve`'s `cve_id` only while EchelonGraph displays
  JPCERT/CC's data; what maps it to its CVE is JPCERT/CC's own alert as EchelonGraph holds it, not the
  alias table, and `resolved_from` (source `jpcert-alerts`) carries the alert's `document_title`, `url`
  and `credit`; get_cve's note names the alert and ends with JPCERT/CC's credit. An alert that names
  more than one CVE is answered `invalid_input`, listing its CVEs and the alert's credit (the API's
  300), and one of them is then asked for by its CVE ID.
- `cert_at_records`: CERT.at's warnings, each credited "Source: CERT.at" with a link to the warning
  on www.cert.at, its `kind` `warning` or `exploitation_notice` (with `kind_stated_by` CERT.at: what
  CERT.at's TITLE says of the warning as a whole, which may name several CVEs, never a statement that
  each CVE it names is exploited), its title CERT.at's German (`language` `de`) or null with
  `title_withheld_by` EchelonGraph, so nothing of EchelonGraph's stands in CERT.at's title, its `text`
  the blocks EchelonGraph's gate served (a withheld sentence a null segment, a run withheld whole one
  `omitted` block), `published_on` (its date in Vienna) and `first_published_at` (the pubDate
  EchelonGraph first read, which does not move).
- `kisa_knvd_records`: KISA KNVD's posts, each credited "Source: KISA KNVD" with a link to the original
  post on knvd.krcert.or.kr (a post without it is never served), its `kind` `vulnerability_info` or
  `security_notice`, its title, overview and description KISA's Korean (`language` `ko`) or null where
  the gate withheld them, KISA's scores table and affected products, and its `credits` as each
  credit's kind, a count and the masked names only (each word of a name its first character and ***),
  with `via`, the organisation the credit names as its coordinator, as KISA published it, only when it
  is on EchelonGraph's list of coordinators (else `via_withheld` true). `published_time_known` is false
  for a post KISA dated without a time of day (its pubDate is exactly midnight in Korea, 00:00:00 KST):
  only that day in Korea is KISA's date, and `published_on` carries it: the post's day in Korea as
  YYYY-MM-DD, as `ncsc_kr_records` give it (#4112).

Since 3.2.9 (#4054), a fourth: `ncsc_kr_records`, the security advisories (보안권고문) of NCSC (Korea),
Korea's National Cyber Security Center (not the UK's or the Netherlands' NCSC), each credited "Source:
National Cyber Security Center (NCSC)" with a link to the original advisory on www.ncsc.go.kr (an
advisory without it is never served), with `echelongraph_url`, EchelonGraph's own page of the advisory
(`https://echelongraph.io/pulse/vendor-advisories/ncsc-kr/<id>`, the id the advisory's board id,
BBSCTT00223476). NCSC allows its advisories for non-commercial purposes only, with the source cited and
no derivative works: EchelonGraph serves them on its free public surfaces only, and `title` and `text`
are NCSC's Korean (`language` `ko`) as NCSC published it, as plain text (its formatting and its links'
targets are not reproduced), WHOLE, its line breaks and non-breaking spaces kept, never shortened,
masked, summarised or translated, not changed, or null where withheld (`title_withheld`;
`text_withheld` with `text_withheld_reason`: `image` when the text is or includes an image, `table`
when it includes a table, `markup` when it includes other markup, `gate` when EchelonGraph's gate does
not pass it: it holds a word EchelonGraph's closed vocabulary does not know, which could be a person's
name, or something else the gate does not pass; `empty` when NCSC published no text in the advisory's
body). `published_on` is NCSC's date, a day: no time of day is served. `cve_ids` are the CVEs it
names, and `attachments` its files' names, extensions and sizes (the files are not copied: they are on
NCSC's website). `conditions` is NCSC's conditions for its materials, word for word: "For
non-commercial purposes only; Cite the source; No derivative works (modifications) allowed" (absent
from an API older than the field). This server relays each NCSC-KR record whole or not at all: past
30,000 characters, the first text block keeps each record exactly as the API sent it while it fits,
in order, and leaves out whole only one that does not, naming it in the note; it never shortens a
string of one, and the structured cut never shortens a string. `get_vendor_advisory`'s note names an
NCSC (Korea) advisory by its attribution and link, never by NCSC's title (a note's sentences fold its
non-breaking spaces): the title is whole in `data.authority_record`. A 404 from a vendor whose window is on
record says what EchelonGraph holds of that vendor (its window, in `coverage.vendor_window`), so an advisory from
outside that window, such as an unreviewed GitHub advisory published before 2026-05-15, is not read as one that
does not exist (#3596).

`get_vendor_advisory` reads that page too: with `vendor` `jpcert`, `cert-at`, `knvd`, `twcert`, `jvn` or `ncsc-kr` and
`advisory_id` the record's id (for `twcert`, a TVN id; for `jvn`, a JVNDB id; for `ncsc-kr`, a board id such as
BBSCTT00223476), its `data.authority_record` is
the record exactly as the key above, `tvn_records`, (for JVN iPedia) `authority_records` or `ncsc_kr_records` serves it; for `twcert`, `data.authority_records` holds every TVN
record served under the id that names at least one CVE EchelonGraph holds that is not rejected (one naming no such CVE only where EchelonGraph has cleared TWCERT/CC for it; TWCERT/CC has used a TVN id for more than one record), `authority_record`
the first, and the note gives EchelonGraph's count of them, never one of TWCERT/CC's. It is a national authority's record, not a vendor advisory: the answer's `method` says so,
its note names the authority's credit, the original `url` and `echelongraph_url`, and
`coverage.vendor_window` is null. Its `advisory_id` and `vendor_advisory_id` are the authority's own
record id, and it carries none of a vendor advisory's other fields (no title, severity, remediation,
`our_first_seen_at` or `rejected_cve_ids`): `measured_at` is the record's `first_seen_at`. `advisory_id`
must be the id in the shape the authority writes it (a CERT.at key up to 220 characters, as
core-backend and the site take it), else the call is `invalid_input` and nothing is asked. While
EchelonGraph does not display that authority's data, holds no such record, or the record names no CVE
EchelonGraph holds that is not rejected and EchelonGraph has not cleared that authority for such a
record, the read is a 404, as for an advisory no vendor holds.

## What `patch_available` says

`patch_available` is `true` when EchelonGraph holds, or once held, evidence of a fix for the CVE,
and `patch_evidence` lists the sources it holds now, strongest first: `vendor_patch` (a vendor
patch on record, from Ubuntu or Red Hat), `fixed_version` (a fixed version recorded for an
affected package, or the fixed bound of an affected version range), `release_reference` (a
reference that EchelonGraph confirmed through the GitHub API is a published release containing
the fix, or a pull request or commit that a published release contains), `vendor_advisory_fix` (a
vendor advisory that lists a fix for the CVE under the vendor's own structured category: Red Hat's
CSAF `vendor_fix`, Cisco's signed CSAF `vendor_fix`, Microsoft's Vendor Fix; not a Cisco
`vendor_fix` that EchelonGraph stores as `no_fix_planned`, which its parser does only when the
advisory's Summary says, in wording the parser reads, that Cisco will not release a fix, and none of
its fix notes says one exists),
`nvd_patch_reference` (an NVD reference tagged Patch), `cna_patch_reference` (a reference the
CVE's CNA tagged `patch` in its CVE record), `cna_solution`
(a sentence of the CVE record's solutions, written by its CNA, that names a fixed version) and
`description_fix` (a sentence of the CVE description that names a fixed version). A reference page
that only mentions a patch, and a CVE's presence in CISA's KEV catalog, are not evidence.
`get_cve` relays the CNA's own sentence as `cna_solution`, which section of the record it is as
`cna_solution_section` (`solution` or `workaround`: a workaround's sentence is the record's
workaround, never its solution), its date for when the vulnerability was made public as
`date_public` (with `date_public_source` `cna`), and the CNA as `cna`, each only where the CVE
record has it, and the record's affected ranges as `affected_ranges`: each product as its CNA
(`source` `cna`) or CISA's ADP (`cisa-adp`) writes it, its `vendor`, `product` (the product or
package the entry names, as the API stores it), `default_status` and `versions`, the version entries
the API stores, each as written (`version`, `status`, `less_than` or `less_than_or_equal`,
`version_type`). Since EchelonGraph's API serves them (#3391, from 2026-11-07), a product also carries `package_name`
(the entry's `packageName`, where it names one), `collection_url` and `package_url` (the package
collection the entry names, as written), each version entry's `changes`, each `at` and `status`, with
`changes_truncated` where more were written than are kept, `versions_truncated` where the product held
more entries than are kept, `dropped_products` (with `dropped_products_truncated`) on the product kept
last before each cut, so a source's may be spread over several of its products, naming the cut
products a registry package's answer could read, `dropped_other_products` on the same products,
counting the other cut products (one whose purl or `collection_url` names a collection no registry
package is read from, such as a distro's packages, a container image, conda-forge or CPAN; a product
whose every version is rpm, deb, dpkg, apk or ebuild; or one with no `packageName` or purl whose
product name holds a space), which no registry package's answer reads, and `stored_form`.
A search row (`search_cves`) never carries `affected_ranges`: read them with `get_cve`. A product without
`stored_form` comes from an API or a writer that sends none of these: its versions, or its source's
products, may have been cut with no flag saying so. These are the record's own words, not a verdict
for any version, and fields a later API adds are relayed. `false` means no fix evidence is on record, which is **not** a
finding that no fix exists. Once `true`, `patch_available` is not set back to `false`, so it can be
`true` beside an empty `patch_evidence`: evidence of a fix once held has since been withdrawn, and
`remediation.fix_status` in the CVE's record is the current reading, not `patch_available` (since
3.0.2 the field's outputSchema text says so). An answer with no `patch_evidence` (an API older than that
field) does not name the evidence, and a `false` there is not a finding that no fix exists either.
Both tools relay the two fields as the API sends them.

## How `cve_exposure` counts

Every 12 hours, when Shodan query credits allow, the KEV-exposure radar runs one Shodan query
per tracked product, reads up to 100 ip:port services per query, and keeps a service when its
banner version matches a CISA-KEV or high-EPSS (>= 0.5) CVE. A service whose row has not been
written or refreshed for 21 days is dropped. A count is therefore a banner-version inference
over a sample: not an exploit test, and not an internet-wide census.

`last_seen` is when EchelonGraph last wrote or refreshed a service's row, not when the service
was observed, and not when its vulnerable version was last confirmed. It is set to the time of
the write when a search matches the banner, and again when a re-check finds the port still
listed by Shodan InternetDB, without re-reading the banner, so a patched service can stay
counted while its port stays open. Shodan's own time for the banner is stored, where Shodan gives a
usable one, for rows a search has matched since 2026-10-06 15:09Z, but this per-CVE answer does not
serve it: `exposure_radar`
serves its earliest and latest as `kev_exposure`'s `window` (or `dated_window`), on Shodan's clock,
over all KEV-listed rows together, never one CVE's alone, and over no row of a CVE tracked only for
its EPSS. So
`last_seen` dates the write, never the sighting, and it is never `measured_at` (see
[Structured results](../README.md#structured-results)).

The unit is a service, not a machine. Shodan returns one banner per port and the radar keys
each observation on ip:port, so a machine answering on two ports counts twice. The API's field
names are kept (`exposed_hosts` here; `distinct_hosts`, `ransomware_hosts` and each ranked
row's count in `exposure_radar`), but every one of them counts ip:port services.

The radar only looks for its **tracked** set of CVEs, so a zero means different things. The
note tags each case with its `exposure_state`, as "(exposure_state: …)"; that tag says what the
count is, and is not the result's `state`:

| API answer | What the tool says |
|---|---|
| `tracked: true`, `exposed_hosts` above 0 | `exposure_state` `exposed`: the count of services the radar has on record for the CVE. |
| `tracked: false` | `exposure_state` `not_assessed`, **NOT ASSESSED**: outside the radar's tracked set; 0 is not a measurement. |
| `tracked: true`, `exposed_hosts: 0` | `exposure_state` `measured_zero`, a zero in the radar's sample: none of the up to 100 services it read per tracked-product query matched. Not an internet-wide zero, and undated: the answer does not say when the radar looked. The backend does not send this answer today. |
| no `tracked` field | The API did not say whether the CVE is in the tracked set: an older API, or the radar cannot decide (for example a CISA-KEV or high-EPSS CVE in a tracked product with 0 services on record). 0 exposed services on record, with no claim either way (`exposure_state` `tracking_unknown`). |
| HTTP 400, or an id that is not `CVE-YYYY-NNNN…` | An error result tagged `invalid_input`; nothing was looked up. |

Whatever the `exposure_state`, the result's `state` is `not_assessed` with `measured_at` `null`:
the answer does not say when any service it counts was observed (see [Structured results](../README.md#structured-results)).

## How `check_affected` decides

`check_affected` asks the matcher behind
[echelongraph.io/am-i-affected](https://echelongraph.io/am-i-affected) whether a version is
affected, by one of two lookup paths:

- **CPE path** — `product` and `version`. `product` is the NVD CPE product token (`openssl`,
  `nginx`), which can differ from a package name. It returns the CVEs whose CPE data names
  that product with a version range that includes the version. That data is NVD's or, until NVD has added
  its own, built from the CVE record; the answer doesn't say which. It matches the
  token across vendors, so each match carries `cpe_vendor` and `vendor_unknown`: a match with
  `vendor_unknown` true is real, but its vendor is not verified to be yours. This path compares most
  versions it cannot really order, such as a Linux distribution's `3.0.11-1~deb12u2`, by their digits
  and letters, and can then answer "not affected" where it should say "undetermined". Look such a
  package up on the registry path (`Debian:12`, `Alpine:v3.20`), which orders Debian's and Alpine's.
- **Registry path** — `ecosystem` (`npm`, `PyPI`, `Maven`, …), `package` and `version`. Each CVE
  that the advisory ranges this check reads (from OSV.dev, which also carries GitHub's advisories) name the package for, and each
  CVE none of them does whose CVE record's CNA names the package by package URL (`match_method`
  `cna package url`, decided on that statement alone; below), is decided against the version
  once, as affected (one match), not affected (`not_affected_count`) or undetermined
  (`undetermined_count`). A package only CNA records name is never answered clean: it stays
  `assessed` false (`package_not_in_advisory_corpus`) unless one of them calls the version
  affected. When OSV publishes one CVE for the package in several records (a GHSA
  and a package repository's own advisory, say), EchelonGraph stores a row for each and decides
  them together, so the two counts count CVEs, while `advisories_considered` counts the stored
  rows, and each CVE only its CNA names the package for once, decided or not: a CVE stored as two
  rows and cleared counts 2 in `advisories_considered` and 1 in `not_affected_count`.

**0 matches is not proof that a version is safe.** The check does not read every range EchelonGraph
holds, and a new or corrected range can reach it later than its source published it. For one CVE,
`get_cve`'s `affected_ranges` gives the versions its own record names. `check_sbom` and
`scan_manifest` go through the same matcher, so the same holds for them.

**Credits.** Every answer of the registry path, and every answer of `check_sbom` and
`scan_manifest`, names the databases its ranges come from, with their licences, once in `notes`:
one line for language packages, one for Alpine and Debian packages, both where a list holds both.

Read `assessed` before `count`. `assessed` false means the lookup did not evaluate the
component, and `not_assessed_reason` says why: `product_not_in_cpe_corpus`,
`package_not_cpe_nameable`, `candidate_load_pending` (with `degraded` true),
`candidate_window_truncated`, `package_not_in_advisory_corpus` or `no_decidable_advisory`. The
result's `state` is then `not_assessed`, and its `count` of 0 never means "not affected".
`release_not_covered` is the one reason that can stand beside CVEs (below). A CVE
whose advisory range, or CNA statement, cannot be decided at this version is counted in
`undetermined_count` (up to 50 listed in `undetermined`, each with its `reason`) and is never
reported as safe. `capped`
says the match list stopped at its cap, and `candidates_capped` that not every candidate CVE was
loaded. A failed advisory lookup (`advisory_lookup_failed`) comes back as a failure. Each match
keeps `kev_listed`, `ransomware`, `epss_score`, `effective_score`, `effective_severity` and
`score_assessed` as the API sent them.

**Linux releases that are not covered.** Where a release's free security support has ended (Debian
10, Alpine 3.20), or EchelonGraph's source no longer covers it, CVEs published since then may be
missing. The answer is then never clean: `assessed` is false with `not_assessed_reason`
`release_not_covered`, `not_affected_count` is 0, and `release_coverage` gives the `release`, the
day `since` when, and `note`, the sentence for readers, which the result's note quotes. The CVEs
listed still apply. In `check_sbom` such a row keeps the verdict `affected` where it lists CVEs, and
is `not_assessed` where it lists none; the note names each release once, with its sentence, since a
cut of a long list drops `release_coverage` from the rows. An answer made of such rows alone has
the `state` `not_assessed`.

A registry match also carries `interval`, the affected interval that holds the version
(`introduced`, and `fixed`, exclusive, or `last_affected`, inclusive): the advisory's, or, where
`version_evidence` is `cna_affected_range`, the CVE record's CNA range (below); and `fixed_in`, the lowest
version above the one asked about that no affected interval of the same record holds: the
holding interval's fixed bound, moved past any overlapping interval that still holds that bound,
and `fixed_in_detail` then names the intervals it moved past (#3074). `fixed_in` is always above
the version asked about. It is null where no such version is recorded (the walk reaches an
interval that ends at `last_affected`, or has no end, with none beyond it) or no interval holds
the version, and `fixed_in_reason` then says which: a null is not a finding that no fix exists. When
a CVE is stored as several records (#3137), `fixed_in` is walked over the records that store
intervals. A record of the same CVE that stores none withholds it only when that record's versions
or recorded fix may hold it affected. A record that cannot decide it (no version data, a git commit
range, or one recorded fix that `fixed_in` is at or past) does not, so the same lookup at
`fixed_in` itself can come back undetermined rather than not affected. A CPE
match carries no `fixed_in`, since the end of a CPE version range is not a fix. Once
EchelonGraph's API serves it, a CPE match carries that end in its own field, as its source states it,
`cpe_version_end_excluding` (the first version the matched range no longer holds) or
`cpe_version_end_including` (the last one it holds), absent where the range sets no end. Only the
first cut level of the text and the first thinned level of `data` keep them, so a CPE answer cut
past those levels, as typical ones are, carries them only with `full: true`. Another range of the
same CVE, or a vendor backport, can sit past it, so it is never given as a fixed version. `check_sbom` and
`scan_manifest` relay the same fields (`interval`, `fixed_in`, `fixed_in_reason` and
`fixed_in_detail`) on each match.

Since EchelonGraph's API serves it (#3391, from 2026-11-07), a registry match carries `fixed_in_dispute` beside
`fixed_in` where the CVE record's numbering authority (CNA) and the advisory disagree on the range
that holds the version, as the API sends it: what differs (`kind`: `fixed`, where the package is fixed, or
`introduced`, the CNA's range starting below the advisory's), the advisory's bound in dispute
(exactly one of `advisory_fixed`, `advisory_last_affected` and `advisory_introduced`, with
`advisory_listed` where the advisory lists versions rather than a range) and the advisory
(`advisory_id`), the CNA (`cna`: `name`, `short_name`), what its entry names (`cna_product`) and the
CNA's range in dispute, as the API reads the record (`cna_range`: `version`, `less_than`
or `less_than_or_equal`, `status`, `version_type`, and `changes`, each `at` and `status`, with
`changes_truncated`; where `higher` is `cna`, the CNA's range that reaches past the advisory's
bound, which holds the version on a `cna_affected_range` match and, on an `advisory_interval` or
`exact_version_list` match, the advisory's bound past the version (its fix, or the versions just above
its last affected or listed version), so it may start above the version (lodash 4.17.15 under CVE-2026-2950:
the CNA's range is [4.17.23, 4.18.1)), and where it is `advisory`, the CNA's range that ends below
it, the CNA saying the version is fixed): an entry the
record writes or, with `cna_range_default` true, a span no entry
writes that the record's `defaultStatus` covers; the source the answer follows (`higher`, the more
conservative one: `cna` or `advisory`), and the API's sentence on the dispute and what the
answer does with it (`note`), which the note quotes verbatim beside the match's name (a dispute sent
without a note is a dispute all the same, and the note says none was sent). `fixed_in` follows the source `higher` names: where it is `cna`, `fixed_in` need not
be the advisory's own fix (lodash 4.17.15 under CVE-2026-4800 carries `fixed_in` 4.18.1, the CNA's
bound, where the advisory says 4.18.0; until #3391 reached the API, on 2026-11-07, it carried 4.18.0
and no dispute). A match whose version only the CNA's range holds says
`version_evidence` `cna_affected_range`, and its `interval` is that range. `check_sbom`,
`scan_manifest` and `cve_remediation` (on the installed version asked) relay it the same way; its
fields and values are open to what a later API adds. A match without `fixed_in_dispute` is not a
finding that the CNA agrees: an API that does not serve the field yet, or older than it, sends none,
and one that serves it reads a CNA's ranges only where it applies them and only from an entry it
matches to the package.

Since EchelonGraph's API serves it (#3757, from 2026-11-11), the registry path also decides a CVE
that no advisory range it reads names the package for, where the CVE record's CNA names the package by
its package URL (purl), for a language registry's package (npm, PyPI, Maven, Go, crates.io,
RubyGems, NuGet, Packagist, Hex, Pub, SwiftURL and GitHub Actions; never a Linux distribution's,
whose packages are fixed by backports a CNA's versions do not show, nor CRAN, Hackage, CocoaPods,
conda or Conan). The API reads these CNA records only while its CNA purl index is valid; while it
is not (rebuilding, or a failed build), its answers are the advisory records' alone, as before
2026-11-11, and nothing in an answer says which. The CNA's statement is then the only source: the
match says `match_method` `cna package url`, its `matched_criteria` is the CNA's purl as written,
its `version_evidence` is `cna_affected_range`, its `interval` the CNA's range, and its
`match_confidence` 0.8, below an advisory interval's 0.95; `fixed_in` names a version only where
the CNA calls that version unaffected. `npm` `suneditor` 3.3.0 is the example: on 2026-11-11 the
registry path answered CVE-2026-124494 and CVE-2026-124422 so, from VulnCheck's records, where it
had answered "assessed, 0 matches" before. Where the CNA's statements cannot decide the version,
the CVE is undetermined, with a `reason` the output schema's `undetermined` entry names: the CNA
states no status for the version, or states the package's versions in a version scheme the matcher
cannot order (`custom`, `git`), besides the reasons a CNA statement read beside an advisory gives.
A CNA statement alone never clears a package no advisory record names: where every record the
lookup read is such a CNA record and none calls the version affected, the answer stays `assessed`
false (`package_not_in_advisory_corpus`), with `not_affected_count` and `undetermined` saying what
the CNA records were read to; `check_sbom` and `scan_manifest` answer that component `not_assessed`,
and `cve_remediation`'s installed verdict for such a CVE is `affected` or `not_assessed`, never
`not_affected`. `check_affected`'s note names the matches made so, and the notes of `check_sbom` and
`scan_manifest` count them; where the answer stays `assessed` false with `advisories_considered`
above 0, `check_affected`'s note says how many CVE records' CNAs name the package, that the name
entered is the one those records use, and that none of them was decided to affect the version. It
does not say none calls the version affected: an `undetermined` row can carry a statement that does
(#3840).

Known gap (#3825): beside advisory records, `check_affected`, `check_sbom` and `scan_manifest`
count such a CVE in `not_affected_count` where its CNA calls the version unaffected (production,
npm `suneditor` 3.4.0: `not_affected_count` 4, two on VulnCheck's records alone), while
`cve_remediation` answers it `not_assessed`; and a package whose advisory CVEs are all undetermined
answers `assessed` true, not `no_decidable_advisory`, when such a CVE is decided not affected (its
undetermined CVEs are still listed, and the note still says never to report them as safe).
`check_affected`'s note on a registry answer of 0 matches says such a CVE may be among those
`not_affected_count` counts, and that `cve_remediation` answers it `not_assessed`.

`product`, `version`, `ecosystem` and `package` travel in the `X-EG-Product`, `X-EG-Version`,
`X-EG-Ecosystem` and `X-EG-Package` request headers, never in the URL, so request logs and
trace spans that record URLs do not hold what was looked up. The endpoint reads a CPE vendor
from the URL only, so this tool takes none.

## Long answers

A model pays for every character it reads, and clients differ in which part of a result they hand
it, so each part is held to the same budget, 30,000 characters, and each is cut on its own terms:

- **Claude Code** hands the model `structuredContent`, not the text blocks, and sizes it against
  `MAX_MCP_OUTPUT_TOKENS` (25,000 tokens by default): it warns past 10,000 tokens and, past the cap,
  saves the result to a file and hands the model its path instead. Through 2.7.x
  `structuredContent.data` was always the answer whole (`get_cve` CVE-2021-44228: 65,540
  characters on 2026-10-11, which Claude Code saved to a file). Since 3.0.0 it is cut to fit
  (below). `MAX_MCP_OUTPUT_TOKENS`, set in the environment Claude Code starts in, raises its cap.
- **A client that passes only the text blocks** (`content`) reads the first text block, cut to fit
  as described after the next item.
- **A program** that reads `structuredContent.data` and needs the answer whole, however long,
  passes `full: true`: every tool takes it. A client that sizes structured results, as Claude Code
  does, can refuse such an answer past its cap.

The structured result. When the whole of it (the envelope, its notes and `data`, as compact JSON)
would pass 30,000 characters and the call does not say `full: true`, `data` is cut, in an order each
tool states. Where one row is large, every row is first thinned, all rows kept: `check_sbom` and
`scan_manifest` keep each row's verdict and `cve_ids`, and every match field a prompt reads, and
their `not_affected` and `not_assessed` rows leave first where that lets every affected row keep
all its matches ([how](#how-check_sbom-and-scan_manifest-cut-their-rows));
`check_affected` keeps each
match's scores, flags, criteria and `fixed_in`, then fewer; `cve_remediation` drops each item's
`product_ids`, then its text, keeping every advisory's state, kinds, URLs and fixed builds
(`get_vendor_advisory` returns each text), thins `fixed_branches` (then caps each
package's ranges) and `patches`, then cuts `fix_references`, then `patches`, then
`fixed_branches`, advisories last, the note naming `vendor_advisories_for_cve`, which
lists them all; `search_cves` keeps each row's
description and scores, then the scores alone; the vendor-advisory
tools drop `affected_products`, then `summary`. Only then do rows leave (`check_sbom` and
`scan_manifest`: as that section says); `check_affected` drops its `excluded` and `undetermined` samples first and its
`cve_ids`, which names every match, last; the other row tools drop rows from the end, and those that
page say the `offset` or `limit` to read them from (`search_cves` and `search_vendor_advisories`
also the page size whose rows fit `data` whole, counted on the rows whole). `get_cve` cuts
`cpe_match` and `references`, each to at most the same number of entries, then
`cpe_configurations`; `exposure_radar` cuts its daily and weekly series, each keeping its newest
entries, then every ranking, then `kev_exposure.newest_kev`; then any other list at the top of
`data` is cut the same way. The room left once a list fits goes back to the lists emptied before
it, as many of their entries as fit (their first, a series its newest). No string is shortened and no value changes (a thinned row
keeps some of its fields, each optional in the outputSchema, so `data` still validates;
a cut adds only `matches_truncated` and `fixed_branches_truncated`). The result
then says `data_truncated: true` (`false` on every other success), `truncated` gives each list cut,
by its path in `data`, with its `total`, the number `returned` and, where its entries are thinned,
`thinned: true`, and the note ends with sentences starting `DATA CUT` that say what was cut, how to
read the rest and that the same call with `full: true` returns `data` whole.

The first text block. Through 2.6.2 it was the API's JSON whatever its size. So
when the API's JSON is longer than 30,000 characters, the first text block holds it
cut to fit, cut from the answer whole (not from the cut `data`), the same way with or without
`full: true`. First the same JSON is laid out with
each row on a line of its own, which drops no character of the answer but the indentation. If
that is still too long, a tool that returns a list of rows cuts each row to the fields it names,
most kept first (`search_cves` keeps `cve_id`, `severity`, `cvss_v3_score`, `echelongraph_score`,
`score_assessed`, `epss_score`, `kev_listed` and the first 200 characters of the description,
among others), with every long string ending in "…". A list beside the rows is cut before any
row leaves the text: `check_affected`'s
`excluded` and `undetermined` samples keep their first 10 entries, each its `cve_id` and
`reason`, and its `cve_ids` (each match's `cve_id`, in order) its first 10, so that every CPE
match stays in the text, each with at least `cve_id`, `kev_listed`, `ransomware`, `epss_score`,
`effective_score` and `score_assessed` (and `fixed_in` on a registry match; a registry list near
the cap of 200 can leave its last matches out, KEV-listed and ransomware ones last, and the note
says how many and names any of those), and `check_sbom`'s
`not_sent_purls` keeps its first 10, the note saying from which position of the input the purls
not sent run, and in what order the input's purls are counted, so that a second call can send
them without reading the list. `scan_manifest` cuts its rows as `check_sbom` does, and its
`not_checked` list keeps its first 20 entries. `cve_remediation` thins its advisories, then
`fixed_branches` and `patches`, then caps each package's ranges at the most that fit (a package so
cut carries `fixed_branches_truncated` and is named in the note, which says to read its fix with `full: true`), then drops `fix_references`,
`patches` and `fixed_branches` rows, in `data`'s order. When even the leanest cut is too long, rows are left out of the text
(`check_sbom` and `scan_manifest` leave out the `not_affected` rows first, then the `not_assessed` ones, and rows with a KEV-listed or ransomware match last, naming by `index` any that leave; those two kinds are cut to the leanest level and leave sooner where that lets the other rows keep their matches, and where it does not, every row is cut to that level first: see [How `check_sbom` and `scan_manifest` cut their rows](#how-check_sbom-and-scan_manifest-cut-their-rows)), and the
note says how to read them: the `offset` to call next, a smaller `limit`, or, for advisories,
`vendor_advisories_for_cve`. Any other answer
keeps the first entries of each of its lists (`get_cve`'s `cpe_match` and `references`). The note
then ends with one sentence starting `TEXT CUT` that says what the first text block leaves out
and which tool returns a row (`get_cve`, `get_vendor_advisory`, `check_affected`, and
`cve_intel` a CVE's fixed versions): whole in that tool's `structuredContent.data` with
`full: true`, since its own first text block is cut past 30,000 characters too. An answer that
fits is sent as before, pretty-printed and whole. The same answer is always cut the same way. The
`cve://{cve_id}` resource reads `get_cve`'s record whole and cuts its `data` as `get_cve`'s first
text block is cut, and says so: `data_truncated: true`, `truncated` naming each list it cut, and a
note starting `DATA CUT`. The prompts ask only for what the
text keeps: `kev_weekly_brief` reads `kev_recent` 50 rows a page, which the text holds whole;
`triage_cve` reads CISA's due date from `get_cve`; and `sbom_review` reads each match's `fixed_in`,
and `cve_intel`'s `fixed_branches` where the text keeps no match for a component.

## The client cut

The server instructions and every tool description are held to 2,048 characters
(`CLIENT_DESCRIPTION_CUT`, `src/requiredText.ts`), and the sentences a client must not lose sit in
the first 2,048 characters of each (`REQUIRED_IN_HEAD`). 2,048 is the shortest cut a client is
known to make:

- Claude Code from v2.1.280 sends the model at most `CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH`
  characters of each description and of the instructions. Its documented default was 2,048 when
  this budget was set (read 2026-10-05). On 2026-10-18 its documentation gives 4,096, and 16,384
  for a tool it loads through tool search, and v2.1.302's debug log shows a 4,096 cut ("Tool
  "exposure_radar" description truncated from 11807 to 4096 chars", from 2.6.8's 11,807-character
  description). Builds between v2.1.280 and that change still cut at 2,048.
- Cursor cuts tool descriptions at 6,500 characters. VS Code and Claude Desktop document no cap.

Text that fits 2,048 therefore reaches each of them whole. The tests hold every served text to it
over stdio (`test/tools.test.mjs`) and over the hosted endpoint (`test/http.test.mjs`), and the
synthetic writes an `mcp text cut` line per transport and era that an alert reads.

## How `check_sbom` and `scan_manifest` cut their rows

Past 30,000 characters of structured result, and without `full: true`, `check_sbom` and
`scan_manifest` cut `data` in this order (the note's `DATA CUT` sentences say where each answer
stopped):

1. `scan_manifest`'s `not_checked`, then `not_sent_purls`, which is kept whole or not at all (the
   note gives the positions of the purls not sent, so a second call can send them).
2. Every row is thinned, every row kept: each keeps `index`, `purl`, `verdict`,
   `not_assessed_reason`, `cve_ids`, `matched_package` and `matched_via` (and an upstream row's
   `matched_version_from` and `purl_name`), and each match `cve_id`, `kev_listed`, `ransomware`,
   `epss_score`, `effective_score`, `score_assessed`, `fixed_in` and `fixed_in_reason`: every field
   a prompt reads from a match.
3. Before any other row's matches are cut, the `not_affected` and `not_assessed` rows are cut to
   `index`, `purl`, `verdict`, `not_assessed_reason` and `cve_ids`, and leave, the `not_affected`
   ones first, as many as must for every other row to keep all its matches. `data.summary` counts
   every verdict, and the note says how many left (#3269).
4. Where the other rows' matches must be capped even with all of those rows gone, those rows stay
   instead, cut so, while every other row fits at its floor: its matches used in ransomware or
   KEV-listed, and 10 more (#3269's review). Each row's matches are capped at one number, the most
   that fit, never under 10, and a row whose floor is above that number keeps its floor. A row
   with more keeps the matches chosen used in ransomware first, then its other KEV-listed ones,
   then those of highest `effective_score`, listed in the API's order, and carries
   `matches_truncated`: its total, the number returned, and the KEV-listed and ransomware CVE IDs
   and `fixed_in` versions of all its matches (#3270). Only where even the floor does not fit with
   every one of those rows do they leave, as many as must for it to.
5. Each match is cut to the fields of step 2 less `fixed_in_reason`, still capped as step 4 says:
   every level that keeps matches keeps every field `workload_triage` ranks by. A null `fixed_in`
   there without its `fixed_in_reason` is a reason cut for size, and `sbom_review` never calls it
   no fix: it checks the purl again with `full: true`, or reads the fix from `cve_remediation` or
   `get_cve`. Kept here, the reason cost the 201-purl probe a row (43 to 42).
6. Where even that does not fit with all of those rows gone, no row's matches are cut below its
   floor (#3269's second review): the other rows leave instead, whole, at step 5's level and
   their floor. The rows kept are chosen those with a KEV-listed or ransomware match first, then
   the others, each in input order, each one that fits beside those chosen before it, so a row
   too large to fit beside them leaves and the rows after it can stay. The note names the
   `affected` and `undetermined` rows that left by `index`, those with a KEV-listed or ransomware
   match first and apart from the others (the first 100 indices or runs of them in all), and
   `check_sbom`'s note says how to check them again (#3269's third review): "Re-check these K
   purls in this order, in calls of 7, 5, 8, 8 and 16, then of at most 17: each such call keeps
   every row in data." Each of the first five sizes is the most of the rows left, in that order,
   that the cut's own measure counts as fitting at their floor with `FIRST_FIT_SLACK` (600
   characters) held back, so a lower bound: a real call of them often keeps more. The last is the
   most such that any that many of the rest in a row count so. Each is counted for those rows, as
   the cut would cut such a call, with this call's note longer by what such a call's note names of
   them (its affected components). A call of fewer of them in a row keeps every row too. A row whose floor alone is
   past the budget goes in a call of its own. Where not even one row fits at its floor (one row
   whose KEV-listed matches alone are past the budget), the row chosen first stays alone with the
   most of its matches that fit, chosen as in step 4, and the note says so; where not one match
   fits beside it, with none.
7. Only where no row but the `not_affected` and `not_assessed` ones has a match is each row cut
   further, to `index`, `purl`, `verdict`, `not_assessed_reason` and `cve_ids`, before rows leave.

Once the cut is settled, the rows kept take back detail in input order while room is left, and
then the rows steps 3 and 4 sent out come back, cut as step 3 says, as many as the room left
holds, where every other row stayed.

When rows leave `data`, the note names a page size N: "A call of the first N of these purls, or
of fewer, keeps every row in data; a call of other purls says in its own note what it leaves
out." (`scan_manifest`: a call whose files hold the first N of these purls.) N is counted for this
answer's own rows, as the cut above would cut a call of them, so it can be larger or smaller than
the number of rows this answer keeps; it is not a page size for the rest of the purls, whose rows
can be larger: round 2's "To read every row in data, check N or fewer purls per call" read as
one, and calls of the purls in chunks of N lost rows in 55% of such mixes (#3269's second review).
Nor is it a size for checking the rows left out again, which are the heavy ones: calls of N of
them dropped 504 of 2,540 rows on realistic Debian images (#3269's third review); the re-check
sentence of step 6 gives those sizes. `workload_triage` (its step 6) and `sbom_review` (its step
1) check again the `affected` and `undetermined` rows the note names, those with a KEV-listed or
ransomware match first, in calls of the sizes that sentence gives, at most 5 calls, and report the
rest as unchecked; `workload_triage` takes its counts from `data.summary`, which counts every row
whatever the cut. `scan_manifest` names its rows left out the same way and gives no re-check sizes:
its rows are checked again through `check_sbom`, by purls its note does not give.

The first text block, past its own 30,000 characters, keeps the same priority: before any row is
cut to `index`, `purl`, `verdict`, `not_assessed_reason` and `cve_ids`, the `not_affected` and
`not_assessed` rows are cut to that and leave the text, as many as must, so an affected row keeps
its matches while room allows; only where that cannot fit is every row cut so, and then rows
leave, those two kinds first, and the rows with a KEV-listed or ransomware match last, as `data`
keeps them (#3284: through 3.1.0's review the text left the rest from the end in input order, so a
KEV-bearing row `data` kept could leave the text unnamed; on 36 realistic Debian 12 images a client
reading the text alone missed 95 of 413 such rows). The note names by `index` each of those that
still leaves ("Of the rows left out of it, 30 have a KEV-listed or ransomware match: at index 511
to 513, …"). The note says what those rows leave out, and that each string in
them keeps its first 100 characters where one is longer. The text names no page size (through
#3269's review it said "check N or fewer purls per call", N the rows it kept, and a call of the
first N purls kept fewer in 34 of 89 mixes); its note says how many rows it leaves out, of which
kinds, and that `structuredContent.data` holds them.

## EchelonGraph's page of each advisory

Every vendor-advisory row `vendor_advisories_for_cve`, `search_vendor_advisories` and
`cve_remediation` (`vendor_remediations`) return, and `get_vendor_advisory`'s answer, carries
`echelongraph_url`: EchelonGraph's own page of the advisory,
`https://echelongraph.io/pulse/vendor-advisories/<vendor>/<vendor_advisory_id>`, the id
percent-encoded as the site's route writes it (`RHSA-2024:1234` as `RHSA-2024%3A1234`), for every
vendor and for NCSC-NL, beside the vendor's or the authority's own page. The server derives it from
`vendor` and `vendor_advisory_id`, as core-backend derives the `echelongraph_url` of each record
`get_cve` relays; a row whose vendor and id name no page the site's route serves carries none.

## How the vendor-advisory tools read each vendor's window

`vendor_advisories_for_cve`, `get_vendor_advisory` and `search_vendor_advisories` relay every
vendor's window in `coverage` (`vendor_windows`, or `vendor_window` for the detail): the advisories
held, the earliest and latest `vendor_published_at` among them, `held_since`, `feed_held_since`,
`history_backfill` and `history_scope`, and whether the vendor is being collected now:
`last_success_at`, `collection_state`, `failing_since`, `held_back` and `held_back_since`.

- `held_since` is the start of the window EchelonGraph has read the vendor's advisories from: one
  published before it may not be held. For a vendor with no history read (`history_backfill`
  `not_supported`) it can be years after the earliest advisory held: Cisco's poller first read the
  advisories changed in the last 90 days, Red Hat's and GitHub's in the last 7, so an older
  advisory revised later is held while those published beside it are not.
- `history_scope` says what a vendor's history read covers: `all`, or `reviewed` for GitHub, whose
  read covers its reviewed advisories and not its unreviewed ones. Once that read is done,
  `history_backfill` is `complete_reviewed_only` and `held_since` is where the reviewed advisories
  are held from (2017-10-24 in the coverage answer of 2026-11-07); the unreviewed ones are held only
  from `feed_held_since`, the start of the window GitHub's own feed has read every advisory from
  (2026-05-15). For a vendor with no history read, `feed_held_since` is its `held_since`; from an
  API older than the two fields, both are null and a window reads as it did before them.
- `vendor_advisories_for_cve` lists in `vendors_not_fully_held` each vendor with no advisory in the
  answer of which EchelonGraph holds none, whose `held_since` is after 1 January of the CVE ID's year
  or not known, whose history is still being read (`history_backfill` `in_progress` or
  `not_started`), or whose history read covers only part of its advisories with a
  `feed_held_since` after that 1 January or not known. The year is the CVE ID's: a CVE-2026 ID's
  year begins on 2026-01-01, before 2026-05-15, so GitHub is listed for a CVE-2026 ID whenever the
  answer holds no GitHub advisory. The note names each listed vendor with its dates, GitHub as
  "github (reviewed advisories held from 2017-10-24 to …; unreviewed advisories held only from
  2026-05-15)". No advisory from a listed vendor is not a finding that it published none.
- `search_vendor_advisories` and `get_vendor_advisory` name, in the note, each vendor whose history
  is still being read, and each whose history read covers only part of its advisories, with the
  same dates: none found from such a vendor is not a finding that it published none.
- A window says nothing of whether the vendor is still being collected: Cisco's polls were refused
  from 2026-10-12, and for 20 days its window read as held to 2026-10-07. `collection_state` says it,
  by the rule EchelonGraph's feed-state alert uses: `ok`; `partial`, the vendor's polls succeed but
  `held_back` of the documents it lists could not be used, the oldest since `held_back_since` (those
  advisories, or those revisions, may not be held, and the rest of its feed is); `failing`, it is not
  being collected, and an advisory it published after `failing_since`, its last successful poll, may
  not be held, whatever its window says; `disabled`, this deployment runs no collector for it (its
  held advisories are still served), so its window ends at `last_success_at`. All three tools name,
  in the note, each vendor whose `collection_state` is not `ok`, with its date ("Cisco PSIRT (cisco) collection has failed since
  2026-10-12 (…); advisories Cisco PSIRT published after that may not be held, whatever its window
  says."), and `vendor_advisories_for_cve` lists such a vendor in `vendors_not_fully_held` for any CVE
  year when the answer holds none of its advisories. A state the API adds later is relayed as sent
  and never read as `ok`. From an API older than the five fields, they are null, and nothing is said.
