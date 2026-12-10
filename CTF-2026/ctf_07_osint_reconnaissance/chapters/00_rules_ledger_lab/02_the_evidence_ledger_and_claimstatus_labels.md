## The evidence ledger and claim-status labels

### Advance Organizer

**Goal.** By the end you can turn any finding into one row of a Markdown ledger. You can give it one of four status labels using only the evidence in the row. You can also say in one sentence why a row is *Inference* and not *Confirmed*.

**Refresher (ch00.it01).** Collection in this course is passive (you read public pages and never touch the target), has a stated purpose, and uses only retired challenges or fictional or consenting personas, within the Data Privacy Act (RA 10173) boundary.

**Three new terms, defined now:**

- A **ledger row** is one line in a notes file with four fields: the *claim* (one sentence), the *source URL*, the *retrieval time* (when you opened the page, in UTC), and the *capture artifact* (a saved copy of the page plus a fingerprint of that copy).
- A **status label** says how well the evidence behind a claim holds up: **Confirmed**, **Inference**, **Speculation**, or **Unverified**.
- **Capture at collection time** means you save the evidence at the moment you read it. Doing it later means saving a different page.

**Use it** whenever you are about to rely on a finding: before you write it in notes, and before you submit an answer.

**Timebox for a novice:** 25 minutes for one question with about four sources, and at most 5 minutes per source, capture included.

**Stop and re-triage if** either of these happens (CTF 00 discipline):

- At minute 10 you still have no second source with a different origin. Mark the answer Unverified, write down what you would need, and re-triage.
- A page will not save in 5 minutes. Record "capture failed". The row is Unverified, and you move on.

### Entry Prediction

> [!question] Entry Prediction  
> Question: "Is upgrading to Log4j 2.15.0 enough to stop Log4Shell (CVE-2021-44228)?" Suppose the only page you read was a note from the week 2.15.0 shipped, telling people to upgrade to 2.15.0. You bookmark it and tell your team "yes." Predict **two separate ways** this goes wrong when a teammate asks, two weeks later, "what did you base that on?"

> [!check]- Answer & Why
>
> 1. **The bookmark stores an address, not what the page said.** Pages get edited. NVD's own entry for the follow-up flaw, CVE-2021-45046, lists several revisions made by the Apache Software Foundation. You cannot show what you saw on the day.
> 2. **One source, read at one moment, set the answer.** The "yes" turned out to be wrong, as the worked example shows. A single source, with no retrieval time on it, gave you no way to notice.  
>    [nist](https://nvd.nist.gov/vuln/detail/CVE-2021-45046)  
>    Bookmarking is not recording, because a record lets someone else check what you saw.

### Conceptual Why + Worked Example

**Why a ledger, and why these choices.** The trigger is the moment you find a claim you would rely on. Three alternatives fail:

| Alternative | Why rejected |
| --- | --- |
| Bookmark list | Stores the address only. Content can change under it. |
| Pasting text into notes | Loses where, when, and the surrounding page. Anyone can doubt it. |
| Screenshot alone | Not searchable and easy to dispute. Fine as a backup, weak as the main copy. |

The chosen method is a saved copy (a browser "Save as" or "Print to PDF") plus a SHA-256 hash of that file. A **hash** is a fixed-length fingerprint of a file's bytes. Change one character and the fingerprint changes. A hash proves *your copy* is unchanged. It says nothing about whether the page was true.

**Runnable capture check.** Observed in a Linux lab container (Ubuntu 24.04.5, `sha256sum` from GNU coreutils 9.4). Debian and Kali ship the same GNU tool, but I did not observe their version here `[Unverified]`. The file is a stand-in, not evidence.

```bash
mkdir -p ledger-demo/captures && cd ledger-demo
printf 'demo capture: NOT evidence, a stand-in file\n' > captures/L01_demo.txt
sha256sum captures/L01_demo.txt | tee captures/L01_demo.txt.sha256
date -u +%Y-%m-%dT%H:%MZ
sha256sum -c captures/L01_demo.txt.sha256
```

Observed output (the date line changes every run):

```text
d4decdb66f9840d576197d3ecd3b7b8d3482ae5285e5b81226aa4222c0337183  captures/L01_demo.txt
2026-12-05T02:55Z
captures/L01_demo.txt: OK
```

Now alter the file and re-check:

```bash
printf 'demo capture: NOT evidence, a stand-in file (edited)\n' > captures/L01_demo.txt
sha256sum -c captures/L01_demo.txt.sha256; echo "exit=$?"
```

```text
captures/L01_demo.txt: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit=1
```

The check fails loudly on any edit. That is what you want from an evidence file.

#### Worked example: building the ledger (Log4Shell trail)

**Artifact:** the public advisory trail for CVE-2021-44228 and CVE-2021-45046. It is a retired, heavily documented case with a known correction.

**Step 1: name the tempting wrong hypothesis.** H: "2.15.0 is a complete fix." It is tempting because 2.15.0 was released the week before to address CVE-2021-44228. Any page from that week would support H. The next steps test it. [darkreading](https://www.darkreading.com/application-security/original-fix-for-log4j-flaw-fails-to-fully-protect-against-dos-attacks-data-theft)

**Step 2: row L01, the project's own statement.** Apache says the 2.15.0 fix was incomplete in certain non-default configurations and could allow a denial-of-service attack, and that 2.16.0 addresses it. This kills H. [apache](https://blogsarchive.apache.org/foundation/entry/apache-log4j-cves)

Write each claim as "Source says X", narrowly. Someone else can check that sentence against your saved copy.

**Step 3: row L02, a second page that agrees.** A SANS Internet Storm Center diary says 2.15.0 and earlier mitigations do not fully close the hole. It also says it is relaying a new Apache Log4j security bulletin. [sans](https://isc.sans.edu/diary/Log4j+2150+and+previously+suggested+mitigations+may+not+be+enough/28134)[sans](https://isc.sans.edu/diary/Log4j+2150+and+previously+suggested+mitigations+may+not+be+enough/28134)

So L02 has the same **origin** as L01 (origin = where a claim first came from). Two pages that agree because one copied the other are one witness, not two.

**Step 4: row L03, a different origin.** Praetorian's researcher reports a bypass of the 2.15.0 localhost restriction, letting environment variables leak over DNS on hosts affected by CVE-2021-45046. This is a separate party's finding, reported secondhand by Dark Reading. The weak link is that it is secondhand. [darkreading](https://www.darkreading.com/application-security/original-fix-for-log4j-flaw-fails-to-fully-protect-against-dos-attacks-data-theft)

**Step 5: row L04, the registry entry.** NVD's current text for CVE-2021-45046 says the flaw can produce an information leak and remote code execution in some environments, and 2.16.0 (Java 8) and 2.12.2 (Java 7) fix it. The page notes the entry was modified by the Apache Software Foundation, so its origin is Apache, not an independent test. [nist](https://nvd.nist.gov/vuln/detail/cve-2021-45046)[nist](https://nvd.nist.gov/vuln/detail/cve-2021-45046)

### Worked Example: the ledger and the labels

Honesty note: the author read these sources as search-result text on 2026-12-05 and did not save the pages. The table shows a completed run, with the statuses you would get *if* each page were saved as named.

| ID | Claim | Source URL | Retrieved (UTC) | Capture | Status | Why |
| --- | --- | --- | --- | --- | --- | --- |
| L01 | Apache says 2.15.0's fix was incomplete in non-default configs (DoS); 2.16.0 addresses it | blogsarchive.apache.org/foundation/entry/apache-log4j-cves | 2026-12-05 | `captures/L01_apache.pdf` + `.sha256` | Unverified | One origin (Apache). |
| L02 | SANS ISC (14 Dec 2021) says 2.15.0 is not enough | isc.sans.edu/diary/28134 | 2026-12-05 | `captures/L02_sans.pdf` | Unverified | Relays Apache, so same origin as L01. |
| L03 | Praetorian (via Dark Reading) says 2.15.0 hosts can leak env vars via DNS | darkreading.com/application-security/original-fix-for-log4j-flaw-fails-to-fully-protect-against-dos-attacks-data-theft | 2026-12-05 | `captures/L03_dr.pdf` | Unverified | One origin (Praetorian), secondhand. |
| L04 | NVD says CVE-2021-45046 allows info leak and RCE in some environments | nvd.nist.gov/vuln/detail/CVE-2021-45046 | 2026-12-05 | `captures/L04_nvd.pdf` | Unverified | Origin is Apache's CVE record. |

Retrieval time has date resolution here only because the author did not note minutes. You should record `YYYY-MM-DDTHH:MMZ`.

Next come the **answer rows**. These are claims you actually report, and each lists the rows it rests on.

| ID | Claim | Depends on | Status | Why |
| --- | --- | --- | --- | --- |
| R1 | 2.15.0 alone was not a complete fix. | L01, L03 | **Confirmed** | Two different origins (Apache, Praetorian) each state it directly. |
| R2 | The leftover gap is a denial of service *only*. | L01, L02 | **Inference** (struck through) | No source says "only." L02 is not independent. L03 and L04 contradict it. |
| R3 | The gap includes an information leak, not just DoS. | L03, L04 | **Confirmed** | Praetorian and Apache's CVE record are different origins. |

**Answer, with confidence.** No. Upgrading to 2.15.0 alone was not enough (R1), and the gap was more than a denial of service (R3). Confidence is high on R1 and R3 because two origins state them directly. The recommended fix, 2.16.0 (Java 8), rests on Apache's own records, so its row is Unverified but the authority is the vendor. I read only this CVE pair. Later Log4j advisories may exist `[Unverified]`, and any of them could change this answer.

Keep the struck-through row R2 and list the rows that killed it. The four labels describe *how a claim is supported*, not whether it survived.

```mermaid
flowchart TD
  A[New finding] --> B{Does a captured source state the claim directly?}
  B -- No --> C{Does it follow from rows already in the ledger?}
  C -- Yes --> D[Inference: list the premise row IDs]
  C -- No --> E[Speculation]
  B -- Yes --> F{Second captured source with a different origin?}
  F -- No --> G[Unverified]
  F -- Yes --> H[Confirmed]
```

### Faded Example

**Question:** "Does setting the `formatMsgNoLookups` option to `true` protect against CVE-2021-45046?" Fill the missing parts, then open the key.

Three rows are given:

| ID | Claim | Source | Status |
| --- | --- | --- | --- |
| F1 | Apache says earlier mitigations, such as setting `log4j2.formatMsgNoLookups` to true, do **not** mitigate this specific CVE | blogsarchive.apache.org/foundation/entry/apache-log4j-cves | Unverified (one origin) |
| F2 | SANS ISC quotes Apache's advisory that other code paths still allow lookups; the flag is "not considered fully effective" | isc.sans.edu/diary/Log4j+2150+and+previously+suggested+mitigations+may+not+be+enough/28134 | **(you)** |
| F3 | Red Hat says the CVE-2021-44228 mitigation does not help "in most cases," and spells the property `log4j2.noFormatMsgLookup` | access.redhat.com/security/cve/CVE-2021-45046 | **(you)** |

> [!question] Fill in  
> (a) Give F2 and F3 a status and a one-line reason. (b) How many origins do you have? (c) Write the answer with confidence. (d) What do you do about the different spelling in F3?

> [!check]- Answer & Why  
> (a) **F2: Unverified.** It says it is quoting Apache's advisory, so it has the same origin as F1. **F3: Unverified.** Red Hat states that it matched Apache's CVSS score, so its analysis leans on Apache's. Its "in most cases" is also weaker than Apache's flat statement. I would treat it as derived `[Inference]`.  
> [redhat](https://access.redhat.com/security/cve/CVE-2021-45046)  
> (b) Effectively **one origin** (Apache), seen through three pages.
>
> (c) "No, that setting is not sufficient. Confidence high, because the maintainer states it directly and nothing contradicts it. Status stays Unverified. An independent technical write-up would upgrade it." The SANS and Debian tracker pages both link a LunaSec post for this, which I have not read `[Unverified]`.
>
> (d) **Record the discrepancy as a note. Do not silently correct it.** Apache and the SANS quote use `formatMsgNoLookups`, and only Red Hat differs. It probably reflects a transcription slip `[Inference]`. It does not change the answer, but your ledger should show you noticed.

### Boundary Conditions & Failure Modes

**1. Counting one origin twice.** Three pages can trace to one record. Count *origins*, not pages.

**2. Pages change.** The saved copy is the version you read. If a revised page differs from your copy, the retrieval time and hash explain why, and neither is "wrong."

**3. A hash proves integrity only.** It does not prove the claim is true.

**4. A strong Inference is still an Inference.** R2 felt strong: Apache said "DoS," SANS agreed, and the phrase "only" slid in. Strength of feeling is not evidence. The label stays Inference until a source states the claim and a second origin does too.

**5. Matching on a name instead of an identifier.** In registries, a name can be shared by different entities. A row that says "same entity" should cite an identifier, such as a registration number, from both records. Otherwise it is an Inference.

**6. People and the Data Privacy Act.** A capture is a stored copy, and storing personal data is processing under RA 10173. For ledger rows that touch a person:

- Record only what the question needs.
- Never record sensitive personal information (e.g., government-issued ID numbers) even if visible on the page.
- Treat "public" as "readable," not as "free to reuse."
- In this course, personas are fictional or consenting. Delete captures at the end of the lab.

**PH sources, paired with the question they answer:**

| Question | Source type | Note |
| --- | --- | --- |
| Is this business a registered corporation, and what is its status? | SEC company registry | Guides disagree on portal names: i-View and eFAST, CRS. Treat any list as `[Unverified]` and open sec.gov.ph that day. Your row records the URL you *actually opened*. |
| Has this supplier received government contracts? | PhilGEPS award notices | PhilGEPS provides an Award Notices list for awarded contracts. Those pages are paginated, which is slow to read. [Verifying Company Registration with the SEC in the Philippines +2](https://www.respicio.ph/commentaries/verify-company-registration-on-sec-philippines) |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Question: "Did CVE-2021-45046 allow remote code execution?" You have four findings:  
> (A) NVD's description says RCE in some environments, and the page says Apache modified it.  
> (B) Red Hat's page says RCE in a limited number of environments and says it matched Apache's score.  
> (C) A security vendor's vulnerability-database page describing RCE, worded much like NVD.  
> (D) A teammate says "everyone knows it's RCE."
>
> Write a ledger status and a reason for each. Then give a final answer with confidence and say what you would fetch next.

> [!check]- Answer & Why  
> **A: Unverified.** Its origin is Apache's CVE record. **B: Unverified.** It rates impact itself but leans on Apache's scoring, so it is not demonstrably independent `[Inference]`. Red Hat's text says RCE in a limited number of environments. **C: Unverified.** It describes info leak and RCE in some environments with local code execution in all, which tracks NVD's wording, so it is likely derived `[Inference]`. **D: Speculation.** No source, no premises.  
> [redhat](https://access.redhat.com/security/cve/CVE-2021-45046)[sentinelone](https://www.sentinelone.com/vulnerability-database/cve-2021-45046/)  
> Final: "Probably yes, in some environments. Confidence moderate-to-high: the authority says it directly and three pages agree. Status: Unverified, because it is one origin." Fetch next an independent technical write-up (e.g., the LunaSec post linked from SANS, not read here) and capture it. Three pages do not equal three sources.

> [!question] Transfer  
> Practice persona (**fictional**, no real registry entry exists): "Kuya Ben's Lugawan." You find a business-registry listing with the same trade name, in a different city from the one in your challenge prompt. A teammate writes: "Same business, Confirmed." What status is right, and what single change would let you upgrade it?

> [!check]- Answer & Why  
> **Inference.** The match rests on a name alone, and the city mismatch points the other way. The claim "same entity" is not stated by any source. It is derived from similar-looking names. To upgrade, find an identifier (e.g., a registration number) present in *two* independent records for the same entity, capture both, and match on it. Two records with the same name are weaker than one identifier match.

### Retention Anchors

**Decision triggers**

- About to rely on a finding → write the row and capture the page *now*.
- A source agrees with another → check whether it copies it (same origin).
- A claim feels obvious but no source states it → it is Inference or Speculation.

**Invariants**

- Every row has a claim, a source URL, a retrieval time, and a capture artifact.
- Confirmed needs two captured sources with different origins, each stating the claim directly.
- Inference always lists its premise rows. Never delete a struck row. Cite what killed it.

**Common error traps**

- Bookmarks are not records.
- Three pages are not three origins.
- A strong Inference never becomes Confirmed by feeling stronger.
- A hash proves your copy is unchanged, not that the page was true.
