## Philippine public registries mapped to the questions they answer

### Advance Organizer

Picture five filing cabinets in five different buildings. Each holds one kind of paper, and none of them holds the others'. Earlier units taught you to pivot from a handle or a name to new searches. This unit changes the starting point: instead of asking "where can I search?", you ask "what kind of paper would answer my question, and which cabinet keeps it?"

Three quick refreshers:

- **ch01.it01:** a question must be cut into sub-questions whose answers you could actually observe.
- **ch05.it01:** a name or handle shared by several people can send you down the wrong person's trail (identity collision).
- **ch00.it01:** information about an identifiable person is protected by the Data Privacy Act (RA 10173). Collect passively, for a stated and proportionate purpose.

> [!question] Entry Prediction  
> A challenge prompt says: "Find out who supplied the generator for a municipal hall." (1) What kind of record would hold the supplier's name? (2) If your first search finds nothing, what do you *not* yet know?

> [!check]- Answer & Why  
> (1) A government purchase record. In the Philippines that means the procurement portal, PhilGEPS, not a company registry and not a news site. (2) You don't know that no purchase happened. You only know that this search, in this system, with this wording, on this day found nothing. The rest of the unit explains why that gap is real.

### Chunked Structure & Dual Coding

**Group A: questions about organisations and purchases**

| Question in the prompt | Registry | A hit shows | A miss does *not* show | Wrong-answer case → what catches it |
| --- | --- | --- | --- | --- |
| Is "X Trading Inc." a registered company? What is its number and status? | **SEC** (Securities and Exchange Commission) | A record under that registered name, as of the SEC's last update | That the entity doesn't exist. It could be a sole proprietorship, a cooperative, or filed under a different name. | A name search finds a similar name that belongs to a different company → compare the SEC registration *number*, not the name. |
| Is "X Hardware" a sole proprietor's trade name? | **DTI** BNRS (Business Name Registration System) | A business-name registration with scope and validity | Non-existence. Registrations last five years, and old ones drop out of what DTI will release. | An expired name looks like "never existed" → check validity dates and whether another registrar applies. |
| Did agency Y award a contract, to whom, and how? | **PhilGEPS** (government procurement portal) | A posting exists | That no contract exists. Postings can be late, missing, or in the other system. | Empty search read as "no deal" → search both system generations and look for audit findings. |

**Group B: questions about rulings and rules**

| Question | Registry | A hit shows | A miss does *not* show |
| --- | --- | --- | --- |
| Has the Supreme Court ruled on this entity or issue? | **SC E-Library** | A decision exists with that caption | That no court has ever handled it. Trial-level case files aren't here. |
| What did this law or rule say, and when was it published? | **Official Gazette** (government's official journal) and E-Library laws | Text and publication | Whether anyone follows or enforces it. |

```mermaid
flowchart TD
  Q["Challenge prompt"] --> SUB["Cut into answerable sub-questions"]
  SUB --> T{"What is the subject?"}
  T -->|"Company or partnership"| SEC["SEC records"]
  T -->|"Sole proprietor trade name"| DTI["DTI BNRS"]
  T -->|"Government purchase or award"| PG["PhilGEPS: modernized system and legacy 1.5"]
  T -->|"Court ruling"| SC["SC E-Library"]
  T -->|"Law or rule text"| OG["Official Gazette"]
  T -->|"Named private individual"| STOP["Stop: out of CTF scope unless fictional or consenting persona"]
  SEC --> L["Ledger row: claim, URL, retrieval time, capture"]
  DTI --> L
  PG --> L
  SC --> L
  OG --> L
```

**Access conditions (seen 5 Dec 2026 through web search, not by logging in; re-verify at time of use)**

- **SEC:** The SEC Express service sells plain and certified copies of Articles, by-laws, General Information Sheets (the yearly form listing directors and officers), and similar filings. Copies can be requested online, by phone, or by appointment, and the delivery provider adds its own fees. Its own advisories show 2026 fee and watermark changes, so prices and formats move. The SEC has also publicly warned against a resale site, companieshouse.ph, and recommends official copies only through SEC Express. A law-firm guide says the eSPARC name search needs no login (secondary source, [Unverified] on the SEC's own page). The same guidance separates checking whether a proposed *name* is taken from approving a company's *registration*. [sec.gov.ph +3](https://sec.gov.ph/?p=106)
- **DTI BNRS:** It is a portal for registering business names of sole proprietors. A registration lasts five years. DTI told an FOI requester it can only provide data on names registered in the past five years. [BNRS NEXT GEN +2](https://www.bnrs.dti.gov.ph/about)
- **PhilGEPS:** Sources disagree on whether browsing needs registration. One aggregator says no (secondary), while a procurement-watchdog report describes account-based lists (older). Mark this [Unverified] and test it yourself. The system is also changing, which the failed-path section below uses. [openopps](https://openopps.com/sources/philippines-philgeps/)[pcij](https://pcij.org/?p=1467)
- **SC E-Library:** It opened free to the public in April 2019 and covers decisions from 1901 onward. [inquirer](https://newsinfo.inquirer.net/1105786/supreme-court-e-library-now-accessible-to-public)
- **Official Gazette:** The implementing rules of RA 12009 (the procurement law) were published there on 10 February 2025. [dbm](https://www.dbm.gov.ph/index.php/management-2/3212-irr-of-new-govt-procurement-act-now-published)

#### Worked example (complete): reading a real case file

**Artifact:** National Privacy Commission (NPC) Order, CID CDO 22-001, 22 September 2022, a public government case file. **Scope note:** I found no retired public CTF challenge that exercises these registries, so this unit uses archived government documents as its artifacts [Unverified: none located]. **Timebox:** 20 minutes for a novice. **Stop and re-triage if:** at minute 10 you cannot name the registry the order says the data came from. Re-read the first page for the answer form.

**Step 1: pick out the vocabulary.** The order lists what a copy-site displayed for each business: name, status, entity type, business scope, business territory, certificate number (BNN), registration date, and the owner's or director's name and designation. The words *scope*, *territory*, and *BNN* are the trigger. They are DTI's vocabulary for sole-proprietor names, and the order itself names DTI's BNRS as the source. [privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)

**Step 2: reject the alternatives, with reasons.**

- *SEC:* it registers corporations and partnerships. Sole proprietorships are checked at DTI instead (secondary source). [lawyer-philippines](https://www.lawyer-philippines.com/articles/checking-sec-registration-of-companies-in-the-philippines)
- *The copy-site:* DTI said it had no agreement with the site and had not authorised publishing those fields. The site also had blank contact fields anyone could fill in, so some of what it showed was unvouched. A copy is a lead, not a registry. [privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)
- *A "people search" site:* it targets individuals, which Step 4 rules out.

**Step 3: what hit and miss mean.** A hit at BNRS shows a name registration existed with that status. A miss may only reflect the five-year limit above.

**Step 4: the Data Privacy Act line.** The NPC treated the displayed names and details as personal information. Notice what the order did *not* say. It did not say reading DTI's page was unlawful. It acted because the copier collected and displayed the data with no stated purpose, no privacy notice, and no way for people to ask for removal. Purpose-bound, proportionate handling is the same standard you work under. In CTF scope, an owner's name is usable only if that owner is a fictional or consenting persona. Otherwise: stop, log "out of scope", and do not pivot. [privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)[privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)

**Step 5: log it.** Claim: "NPC issued a cease-and-desist against a site copying DTI BNRS data." Status: **Confirmed** (the order is the primary document). Here is the capture mechanics, run offline:

```bash
# Base image: Ubuntu 24.04.5 LTS container (the only one available while writing; your Debian/Kali image
# will print a different timestamp and hash). Package: coreutils 9.4 (sha256sum, date).
# This container could not resolve privacy.gov.ph (observed: "curl: (6) Could not resolve host"),
# so the file hashed here is a two-line stand-in. In your container, hash the saved PDF or screenshot.
UTC=$(date -u +''\%Y-\%m-\%d \%H:\%M:\%S UTC''); echo ''retrieved_utc: $UTC"
echo "retrieved_pht: $(TZ=Asia/Manila date -d ''$UTC" +"%Y-%m-%d %H:%M:%S %Z%z")"
sha256sum row.txt
```

Observed output:

```
retrieved_utc: 2026-12-05 03:07:39 UTC
retrieved_pht: 2026-12-05 11:07:39 PST+0800
67ceb72c642aa30c70a1d99479f45ffad3d8bc9471ef4e37c6b3f0b89d4880d1  row.txt
```

Look at `PST`. Here it means Philippine Standard Time, but the same letters mean Pacific time elsewhere. Always record the numeric offset (+0800). **Stop and re-triage if** this takes more than 5 minutes.

#### Faded example: a purchase that "isn't there"

**Prompt:** a municipal hall's generator purchase should be on PhilGEPS, but your title search returns no award notice. **Timebox:** 15 minutes. **Stop and re-triage if** two exact-title searches and one reworded search find nothing.

**Step 1 (given):** a government purchase points to PhilGEPS. RA 12009 makes it the single portal, and the procurement board approved decommissioning the old PhilGEPS 1.5 in favour of the modernized system on a staggered schedule, with 1 March 2026 as the date after which no new opportunities may be posted in 1.5. [gppb](https://www.gppb.gov.ph/wp-content/uploads/2025/11/GPPB_Resolution_No._09-2025.pdf)

> [!question] Step 2 (try it): Give two reasons for an empty result that don't mean "no purchase happened".

> [!check]- Answer & Why  
> (a) *System split:* depending on the posting date, the record may sit in the modernized system or the legacy one. The board's own dates are "indicative" and adjustable, so check the current state [Unverified for today]. (b) *Missing or late posting:* COA, the state auditor, reported a city government failing to show proof that notices of award and contracts for four emergency-repair contracts were posted on PhilGEPS or elsewhere. A third reason is a title search that is too narrow. Each reason makes an empty result silent about the purchase itself. [sunstar](https://www.sunstar.com.ph/cebu/carcar-city-fails-to-post-records-for-p36m-repair-deals-after-odette)

> [!question] Step 3 (try it): What status label does "no award notice found" get, and what would overturn it?

> [!check]- Answer & Why  
> **Unverified**, not "Confirmed absent". It would be overturned by finding an award under a different title or in the other system, or by a procuring entity's own transparency page listing it. The label has to match what you did, which was one search of one place.

### Discriminative Contrast

| Confusable twins | The test that separates them |
| --- | --- |
| SEC *name search* vs SEC *company record* | A name search says whether a name is taken. A record (number, status, filings) says an entity exists. Pivot on the number. |
| SEC vs DTI | Corporation or partnership → SEC. Sole proprietor's trade name → DTI. A DTI hit can't appear in SEC, and the reverse also holds. |
| A PhilGEPS posting vs a real procurement | A posting is the agency's report of a purchase. The purchase can exist without a findable posting. |
| A same-name hit vs the same entity | SEC, DTI and court records are keyed on numbers and captions, not on a name string. In *Philips Export B.V. v. Court of Appeals* (G.R. No. 96161, 21 Feb 1992), a company registered at the SEC in 1982 as "Standard Philips Corporation" was challenged by the Philips group. The Supreme Court ordered the word "Philips" removed from its articles. That case was about whether two separate entities' names were confusingly alike, which is the opposite of proving they were one entity. [jur](https://jur.ph/jurisprudence/digest/philips-export-b-v-v-court-of-appeals)[batas](https://batas.org/2024/01/27/g-r-no-96161-february-21-1992-case-brief-digest/?pdf=69494) |

**The failed path, with evidence:**

| Wrong hypothesis | Evidence that kills it | Misconception corrected |
| --- | --- | --- |
| "No SEC or PhilGEPS hit means it doesn't exist" | DTI, not SEC, holds sole-proprietor names. DTI releases only recent registrations. PhilGEPS postings can be missing or in the other system. | No registry hit means the entity does not exist. |
| "An officer's name matches my persona's name, so it's the same person" | The record fields in the NPC order carry a name and designation, with nothing that tells two same-named people apart. Same-name pairs in registries exist (Philips). | An officer's name matching the persona's name means it is the same person. |

Both rows are formalised in ch06 as a method-by-method failure matrix. For now, treat every hit as "a record exists under this string" and every miss as "this search found nothing."

### Exit Check (Retrieval & Discrimination)

> [!question] 1. A record shows "Business Scope: Municipal", "Business Territory", and a "Certificate No./BNN". Which registry produced it, and could an SEC search find the same business?

> [!check]- Answer & Why  
> DTI BNRS. Those fields are DTI's vocabulary for sole-proprietor names. An SEC search would likely miss it, because SEC covers corporations and partnerships. A miss there is expected and says nothing about the business.

> [!question] 2. Your persona is fictional: "Mara Santos". A registry search for that name returns a sole proprietor with the same name and her address. What do you do?

> [!check]- Answer & Why  
> Stop. You've found a real person who isn't your persona, and a CTF is limited to fictional or consenting personas. Log "identity collision, out of scope" in the ledger, do not pivot on her details, and re-triage using sources about the persona's own made-up footprint.

> [!question] 3. Write one sentence saying what "no PhilGEPS award notice found" proves and one saying what it does not.

> [!check]- Answer & Why  
> It shows that this search, in this system, on this date, found no notice. It does not show that no contract exists, since the record may sit in the other system, be posted late, or be missing. Writing the limit on the claim is what keeps it honest.

> [!question] 4. A Supreme Court E-Library search returns a case captioned with a company name identical to your target's. What have you learned about your target?

> [!check]- Answer & Why  
> Only that a case exists with that caption. Identical names can belong to different entities, as the Philips litigation shows. Confirm by comparing numbers or other identifiers before treating the case as about your target.

### Retention Anchors

- Question first, registry second.
- Entity type picks the cabinet. Company → SEC. Sole proprietor trade name → DTI. Purchase → PhilGEPS. Ruling → SC E-Library. Law text → Official Gazette.
- A hit means "a record exists under this string at this time." A miss means "this search found nothing."
- Pivot on a number, not a name.
- A copy of a government record is a lead, not a registry.
- A record naming a real individual is out of scope unless the individual is a fictional or consenting persona.
- Access terms, fees, and systems change. Write down what you saw and when.
- Next unit (ch06.it01): once you hold two records, how do you tell whether they are really two?
