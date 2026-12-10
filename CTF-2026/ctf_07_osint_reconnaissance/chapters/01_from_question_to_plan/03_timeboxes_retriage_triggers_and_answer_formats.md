## Timeboxes, re-triage triggers, and answer formats

### Advance Organizer

**Goal.** Split a stated timebox across sub-questions, name the observable event that forces a change of plan, and turn a finding into the exact answer string without losing the record of where it came from.

**Prerequisites**

- **ch01.it01:** break a question into sub-questions that each have an observable answer and a stop condition.
- **ch01.it02:** hold competing hypotheses, look for evidence that separates them, and state what would overturn your choice.

**When this applies:** any task with a time limit and a required answer form.

**Terms used here**

| Term | Plain meaning |
| --- | --- |
| Flag | The string a challenge scorer accepts, often shaped like `DUCTF{...}` |
| Repository, commit | A versioned folder of files, and the ID of one exact version |
| `sha256sum` | Prints a fingerprint of a file; a changed file gives a different fingerprint |
| `curl`, `jq` | Download a URL; pick fields out of structured JSON text |
| Shape check | A text pattern that tests whether a string has the allowed form |
| Cut (truncate) | Drop extra digits without rounding |

**Environment actually used.** All command output below was observed on **Ubuntu 24.04.5 LTS** (Debian-derived), **not** on a Debian or Kali image, because the authoring sandbox could not reach Debian mirrors or Docker Hub.

Packages: `bash 5.2.21-2ubuntu4`, `coreutils 9.4-3ubuntu6.3`, `curl 8.5.0-2ubuntu10.16`, `grep 3.11-4build1`, `jq 1.7.1-3ubuntu0.24.04.2`, `sed 4.9-2ubuntu0.24.04.1`.

A suggested learner setup is `docker run --rm -it debian:bookworm bash`, then `apt-get update && apt-get install -y curl jq ca-certificates`. `[Unverified]`: neither this setup nor the commands below were run on Debian.

> [!question] Entry Prediction  
> A challenge asks for a bridge's main span "to the nearest metre". You have 20 minutes. At minute 7, a tidy engineering database shows "main span 184.4 m". Predict what string you would submit, and name two ways this could still be wrong.

> [!check]- Answer & Why  
> The naive string ends in `184m`. It can be wrong because (1) the source's number may be wrong or measured differently, and (2) a correctly shaped string says nothing about truth. In the worked example, `184m` is rejected. A decimal point makes a figure look precise; it does not show the figure is accurate.

### Conceptual Why + Worked Example

#### Three new ideas

**1. Per-sub-question time budget.** A single 20-minute timebox lets the first hard sub-question eat all 20. Give each sub-question its own minutes, and hold some back for formatting and checking. A reserve of about 15–30% is a starting rule of thumb `[Inference]`, not a standard; adjust it from your own records.

**2. Stop-and-re-triage trigger.** An observable event, written **before** you start, that forces you to change the plan.

| Control | Question it answers | Example |
| --- | --- | --- |
| Stop condition | Am I done? | Two independent origins state the same labelled figure |
| Re-triage trigger | Is my plan failing? | 5 minutes and no page labels a figure "main span" |
| Overturn condition | What would show my answer is wrong? | The owner's engineering drawing shows another span |

"I feel close" is not a trigger or a reason to continue. It is not observable, and it feels the same whether you are one step away or in a rabbit hole.

**3. Finding-to-format mapping.** The **finding** is what the source says. The **answer string** is what the prompt wants. Record both, plus each change between them: wrapper, field order, units, decimals, separators, capital letters.

```mermaid
flowchart TD
    A["Write format spec, budget, triggers"] --> B["Work one sub-question"]
    B --> C{"Next step collects data on a non-consenting real person?"}
    C -- "yes" --> X["Stop now, whatever the clock says"]
    C -- "no" --> D{"Stop condition met?"}
    D -- "yes" --> E["Add ledger row, go to next sub-question"]
    D -- "no" --> F{"Budget spent or trigger observed?"}
    F -- "no" --> B
    F -- "yes" --> G["Re-triage: change source type, reorder, or abandon"]
    G --> B
    E --> H["Map finding to answer string"]
    H --> I["Check form, then check evidence, then report"]
```

#### Worked example: DownUnderCTF 2021, "Get over it!" (retired)

**Step 0. Read the prompt for the answer it wants** (1 file, about 3 minutes).

Base: Ubuntu 24.04.5 (not Debian/Kali) · curl 8.5.0, coreutils 9.4, sed 4.9

```bash
BASE=https://raw.githubusercontent.com/DownUnderCTF/Challenges_2021_Public/e29fbc5bed67550d6f85bc74c63a4712f764b34a/osint
curl -fsSL "$BASE/get-over-it/challenge.yml" -o bridge.yml
sha256sum bridge.yml
sed -n '/^description:/,/Author:/p' bridge.yml
```

Observed:

```text
4dbdb16780b2125ab003b1f7fd74b715ea54f0e5b67624cef81e4ac253ac6911  bridge.yml
description: >
  "Bridget loves bridges, this one is her favourite."

  What is the name of it and the length of its main span to the nearest metre?

  Flag format; `DUCTF{bridge_name-#m}`

  Author: QUTWH
```

The command stops before the accepted answers, which sit lower in the same file. Do not read them until you have committed.

**Format spec:** `DUCTF{` + name + `-` + whole number + `m}`. The underscore in `bridge_name` suggests underscores replace spaces `[Inference]`.

#### Step 1. Sub-questions, budget, triggers

The **main span** is the longest stretch of deck between main supports.

| Sub-question | Minutes | Re-triage if |
| --- | --- | --- |
| Q0: What string is wanted? | 3 | Any field of the format is still unexplained |
| Q1: Which bridge? | 0 (given) | Later evidence contradicts the identity |
| Q2a: First figure labelled "main span" | 5 | No labelled figure by minute 5: change source type |
| Q2b: Second independent origin | 6 | Figures disagree: stop collecting similar pages |
| Q3: Format and check | 3 | The string fails the shape check |
| Reserve | 3 | Reserve is used up: report with lower confidence |
| **Total** | **20** |  |

Q1 is handed to you: the repository's solver write-up names the **Eleanor Schonell Bridge** (Brisbane). Identifying a bridge from a photo is taught later. These minutes are a plan for a novice, not a measured solve time.

#### Step 2. Collect, and watch for the wrong hypothesis

| Origin | What it states | Use |
| --- | --- | --- |
| [SYSTRA](https://www.systra.com/australia/project/eleanor-schonell-bridge/) | Main span 183 m; side spans 30 m and 73 m | Supports H183 |
| [Denton Corker Marshall](https://dentoncorkermarshall.com/projects/eleanor-schonell-bridge/) | Main span 185 m | Supports H185 |
| [Structurae](https://structurae.net/en/structures/eleanor-schonell-bridge) | Main span 184.4 m; its notes also mention a 114 m span | The wrong path |
| [Wikipedia](https://en.wikipedia.org/wiki/Eleanor_Schonell_Bridge) | **Deck** 185 m, no source cited for that sentence | Rejected: different label |

SYSTRA states that it (then IBT) was the "Bridge Design Consultant." A second SYSTRA page repeating 183 m would add **no** independent support. [systra](https://www.systra.com/australia/project/eleanor-schonell-bridge/)

**Failed path.** Hypothesis: "the database with the most decimal places is the most accurate, so the answer is 184." The evidence against it comes in Step 4. Two warnings are already visible: no other origin in the table states 184.4, and the same Structurae page carries an unexplained 114 m figure.

**Rabbit hole to refuse:** working out where 114 m came from. No sub-question needs it.

**Re-triage fires:** the figures disagree.

- **Rejected move:** collect ten more pages and take the majority. Pages copy one another, so count origins, not pages.
- **Chosen move:** ask who produced each figure, what their role was, and whether the label matches the question.

**Decision:** prefer **183**, because that origin states a design role and gives the neighbouring spans. Keep **185** as the live alternative. Why the two differ (for example, different measuring points) is `[Speculation]`.

#### Step 3. Map the finding to the string

Base: Ubuntu 24.04.5 (not Debian/Kali) · bash 5.2.21, grep 3.11

```bash
printf '%.0f\n' 184.4
for s in 'DUCTF{Eleanor_Schonell-184m}' 'DUCTF{Eleanor_Schonell-185m}' \
         'DUCTF{Eleanor_Schonell-184.4m}' 'DUCTF{Eleanor Schonell-185m}'; do
  if printf '%s\n' "$s'' | grep -Eq '^DUCTF\{[A-Za-z_]+-[0-9]+m\}$'
  then echo "shape-ok   $s''; else echo ''shape-BAD  $s"; fi
done
```

Observed:

```text
184
shape-ok   DUCTF{Eleanor_Schonell-184m}
shape-ok   DUCTF{Eleanor_Schonell-185m}
shape-BAD  DUCTF{Eleanor_Schonell-184.4m}
shape-BAD  DUCTF{Eleanor Schonell-185m}
```

The pattern reads: `DUCTF{`, then letters or underscores, a hyphen, digits, `m}`. It catches a stray space or decimal. It **passes the wrong number**.

#### Step 4. Check against the retired scorer list

Only a retired challenge lets you do this. In a live event you have your evidence and perhaps limited submissions.

Base: Ubuntu 24.04.5 (not Debian/Kali) · bash 5.2.21, grep 3.11

```bash
for s in 'DUCTF{Eleanor_Schonell-183m}' 'DUCTF{Eleanor_Schonell-184m}' \
         'DUCTF{Eleanor_Schonell-185m}'; do
  if grep -qiF "\"$s\"" bridge.yml
  then echo "accepted  $s''; else echo ''REJECTED  $s"; fi
done
```

Observed:

```text
accepted  DUCTF{Eleanor_Schonell-183m}
REJECTED  DUCTF{Eleanor_Schonell-184m}
accepted  DUCTF{Eleanor_Schonell-185m}
```

`184m` was flag-shaped and rejected. The organisers accept two lengths, so "accepted" does not settle which one is physically right.

#### Step 5. Report with the trail intact

- **Answer:** `DUCTF{Eleanor_Schonell-183m}`
- **Confidence:** moderate that the span is in the 183–185 m range (two different organisations); low to moderate for exactly 183, which rests on one origin here `[Inference]`.
- **Overturn:** an as-built drawing or bridge-owner engineering record giving another pylon-to-pylon (support tower) distance.
- **Not met:** the integer 183 does **not** have two independent sources. Say so; do not borrow 185's page to prop it up.

All rows retrieved 2026-12-05, 04:51–04:55 (+08:00).

| Claim | Source | Capture artifact | Status |
| --- | --- | --- | --- |
| Format is `DUCTF{bridge_name-#m}` | Pinned `challenge.yml` above | Saved file, sha256 `4dbdb167…` | Confirmed |
| SYSTRA publishes 183 m | SYSTRA link above | None taken; capture it yourself | Confirmed (page says it) |
| DCM publishes 185 m | DCM link above | None taken; capture it yourself | Confirmed (page says it) |
| Main span is 183 m | Derived from the rows above | Not applicable | Inference |
| Photo shows this bridge | Repository write-up | Not saved | Unverified by us |

### Faded Example

**DownUnderCTF 2021, "Heart of the nation" (retired).** The location is already found. The repository's write-up reports map coordinates `-35.306943, 149.120724`. The first is **latitude** (north–south position), the second **longitude** (east–west).

**Timebox:** 12 minutes: read both specs (4), format (4), reserve (4).

Base: Ubuntu 24.04.5 (not Debian/Kali) · curl 8.5.0, coreutils 9.4, grep 3.11

```bash
BASE=https://raw.githubusercontent.com/DownUnderCTF/Challenges_2021_Public/e29fbc5bed67550d6f85bc74c63a4712f764b34a/osint/Heart-of-the-nation
curl -fsSL "$BASE/challenge.yml" -o heart.yml
curl -fsSL "$BASE/README.md" -o heart-readme.md
sha256sum heart.yml heart-readme.md
grep -n 'Flag format' heart-readme.md heart.yml
grep -n 'three decimal places' heart.yml
```

Observed:

```text
c6afb007e98f47e7bbe606588c6c7beaea2a00cdab4c49b0397f431c3c52393a  heart.yml
862224db2274c838e40b8890c1999f2be4f5444f837975484f95e07c6bb8f9bc  heart-readme.md
heart-readme.md:13:Flag format is DUCTF{lon,lat}
heart.yml:10:  Flag format is DUCTF{lat,lon}
8:  We believe this is one of their meeting places, can you help us find the location of the photo to three decimal places?
```

Base: Ubuntu 24.04.5 (not Debian/Kali) · bash 5.2.21, sed 4.9

```bash
for v in -35.306943 149.120724; do
  rounded=$(printf '\%.3f' ''$v")
  cut=$(printf '\%s' ''$v" | sed -E 's/(\.[0-9]{3})[0-9]*$/\1/')
  echo "$v  rounded=$rounded  cut=$cut"
done
```

Observed:

```text
-35.306943  rounded=-35.307  cut=-35.306
149.120724  rounded=149.121  cut=149.120
```

> [!question] Fill the missing steps
>
> 1. The two files conflict. Which order do you submit first, and why? `____`
> 2. Write your first answer string. `DUCTF{____,____}`
> 3. Write the re-triage trigger for a rejected submission. `____`
> 4. Write the ledger claim that keeps the raw finding separate from the string. `____`

> [!check]- Answer & Why
>
> 1. **Latitude, longitude first.** `challenge.yml` holds the description the challenge was configured with; that this is what players saw is `[Inference]`. Note the conflict in your record.
> 2. A reasonable first try is `DUCTF{-35.307,149.121}`, because "to three decimal places" normally means rounding. **It is not in the accepted list.**
> 3. "After one rejection, do not alter digits at random. Recheck order, rounding versus cutting, sign and spacing, changing one named assumption per attempt." Also check the event's submission limit.
> 4. "Write-up reports -35.306943, 149.120724; submitted form cuts to three places."
>
> Base: Ubuntu 24.04.5 (not Debian/Kali) · sed 4.9
>
> 
>
```bash
sed -n '/^flags:/,$p' heart.yml
```
>
> Observed:
>
> 
>
```text
flags:
  - DUCTF{-35.306,149.120}
  - DUCTF{-35.306, 149.120}
  - DUCTF{149.120,-35.306}
  - DUCTF{149.120, -35.306}
```
>
> **Why:** both orders and both spacings are accepted, but only the **cut** digits. Correct research plus the usual rounding rule still fails here. That the organisers cut deliberately is `[Inference]`. The trailing zero in `149.120` is part of the string.

### Boundary Conditions & Failure Modes

| Breaks when | What you see | Response |
| --- | --- | --- |
| Budgets are written after starting | Minutes stretch to fit what you already did | Write them first; record overruns |
| A trigger is a feeling | "Almost there" repeats | Restate it as minutes or an observation |
| Sources agree on the wrong event | Same date, different meaning | Check the label, not only the value |
| One origin is all that exists | Other pages repeat one record | Report one source; lower or narrow the claim |
| The prompt contradicts itself | Two format specs | Record both, state your choice, test one change at a time |

#### The Data Privacy Act boundary (RA 10173)

This trigger overrides the clock. Collecting is itself processing under the Act, so "I only looked it up and saved it" is not outside it. [privacy](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf)

- Processing must satisfy transparency, legitimate purpose and proportionality (Sec. 11) and have a lawful basis (Sec. 12). Sensitive personal information is prohibited unless a listed case applies (Sec. 13). See the [statute](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf).
- Section 4 exceptions cover specified information, such as government officers' position-related details. Do not read one as clearance to profile that person generally. [privacy](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf)
- [NPC Advisory 2026-01](https://privacy.gov.ph/wp-content/uploads/2026/04/SGD_A_1.pdf), dated 13 April 2026, covers scraping. A news report says it defines scraping as automated or manual extraction and that public availability is not blanket consent. The full advisory could not be opened for this unit; read it before relying on details. [newsbytes](https://newsbytes.ph/2026/04/28/npc-issues-guidelines-on-scraping-of-publicly-available-personal-data/)

**Course rule, stricter than a legal minimum:** retired challenges and fictional or consenting personas only. This is study guidance, not legal advice.

#### Philippine sources, chosen by question

| Question | Start here | Corroborate with | What the first source may not settle |
| --- | --- | --- | --- |
| What does an Act say, and when was it approved? | [Official Gazette](https://www.officialgazette.gov.ph/2012/08/15/republic-act-no-10173/) (link is RA 10173) | [Senate legislative library](https://ldr.senate.gov.ph/subject/data-privacy-act-of-2012) | The date it took effect |
| What has the privacy regulator issued? | [NPC advisories and circulars](https://privacy.gov.ph/pips-and-pics/advisories-circulars/) | The issuance itself, not only a summary | How it applies to your facts |
| Was a government procurement posted or awarded? | PhilGEPS (the government procurement system) | The procuring agency's own notice or award record | Whether goods were delivered or paid |

PhilGEPS has been moving off version 1.5 in batches during 2026, so a "no result" on one version is a re-triage trigger, not proof that no notice exists. [ps-philgeps](https://ps-philgeps.gov.ph/home/index.php/about-ps/news/8704-psadvisory-2026-19-reminder-on-the-decommissioning-of-philgeps-1-5-for-batch-3-item-no-1-call-for-participation-in-the-ebidding-online-seminar)

### Exit Check (Unassisted Problem & Transfer)

For each problem, write the format spec, per-sub-question budget, one trigger, answer, confidence and overturn condition **before** opening the key.

> [!question] A. Unassisted: CVE-2021-44228 (12 minutes)  
> A **CVE** is a public ID for a software flaw; this one is the 2021 Log4j flaw ("Log4Shell"). **On what date was its CVE record first published? Answer as `DD-MM-YY`.**
>
> Artifacts: the [CVE record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json), and CISA's [Known Exploited Vulnerabilities (KEV) list](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json), a US government list of flaws seen in real attacks. Decide whether the second corroborates your claim.

> [!check]- Answer & Why  
> Base: Ubuntu 24.04.5 (not Debian/Kali) · curl 8.5.0, jq 1.7.1, coreutils 9.4, grep 3.11
>
> 
>
```bash
curl -fsSL https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json -o cve.json
curl -fsSL https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o kev.json
sha256sum cve.json kev.json
grep -m3 -n '"date' cve.json
jq -c '.cveMetadata | {dateReserved, datePublished, dateUpdated}' cve.json
jq -c '.vulnerabilities[] | select(.cveID=="CVE-2021-44228") | {dateAdded, dueDate}' kev.json
jq -r '.catalogVersion' kev.json
date -u -d "$(jq -r .cveMetadata.datePublished cve.json)" +%d-%m-%y
```
>
> Observed 2026-12-05 (these two files can change, so your fingerprints may differ):
>
> 
>
```text
3339a1f92543f173c820b6037b6cbc4e008723d5ef545be9f073029e871e8d28  cve.json
7c7386ea07bfd9704f802f930eec81bf14f70f3f103cd441f1c9e14e60b2a27e  kev.json
9:        "dateUpdated": "2025-10-21T23:25:23.121Z",
10:        "dateReserved": "2021-11-26T00:00:00.000Z",
11:        "datePublished": "2021-12-10T00:00:00.000Z"
{"dateReserved":"2021-11-26T00:00:00.000Z","datePublished":"2021-12-10T00:00:00.000Z","dateUpdated":"2025-10-21T23:25:23.121Z"}
{"dateAdded":"2021-12-10","dueDate":"2021-12-24"}
2026.12.03
10-12-21
```
>
> **Answer:** `10-12-21`.
>
> **Why:** the field must be `datePublished`. The first date-like line is the 2025 update, and the next is the reservation of the ID. Both are date-shaped and wrong. KEV's `dateAdded` has the same value but records a **different event**, so it does not independently confirm publication.
>
> **Confidence:** high that the record's field says 10 December 2021. This answer has one origin, so the two-source bar is not met; state that. **Overturn:** the CVE Program correcting `datePublished`.
>
> **Sample budget:** format 2, find field 4, test second source 4, reserve 2. **Trigger:** more than one date field fits your wording, so reread the question and field names.

> [!question] B. Transfer: when did RA 10173 take effect? (20 minutes)  
> Answer as `YYYY-MM-DD`. Two government pages show **15 August 2012**. Is that your answer? Find the rule that sets effectivity, then the event that starts its count.

> [!check]- Answer & Why  
> **Answer:** `2012-09-08`.
>
> 15 August is the **approval** date. Section 45 of the [statute](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf) says it takes effect fifteen days after publication in at least two national newspapers. [LexRex](https://lexrex.ph/data-privacy-act/), a private legal site, lists Manila Bulletin; Philippine Star, August 24, 2012.  
> [privacy](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf)[lexrex](https://lexrex.ph/data-privacy-act/)  
> Base: Ubuntu 24.04.5 (not Debian/Kali) · coreutils 9.4
>
> 
>
```bash
date -u -d '2012-08-24 +15 days' +%F
date -u -d '2012-08-15 +15 days' +%F
```
>
> Observed:
>
> 
>
```text
2012-09-08
2012-08-30
```
>
> The second line is the failed path: right arithmetic, wrong starting event. A separate [policy tracker](https://digitalpolicyalert.org/change/10728) reports in force on 8 September 2012.  
> [digitalpolicyalert](https://digitalpolicyalert.org/change/10728)  
> **Confidence:** high, not certain. The computed date and the tracker agree, but the tracker's own upstream source was not checked, and the newspaper issues were not inspected. **Overturn:** the newspaper issues showing that the second required publication happened on another date.
>
> **Sample budget:** format 2, effectivity rule 5, publication event 7, second origin 3, reserve 3. **Trigger:** every source you hold gives only an approval date, so stop collecting those and search for the effectivity clause and publication record.

### Retention Anchors

**Decision triggers**

- Budget spent with no diagnostic evidence → change source type, reorder or abandon.
- Sources disagree → compare origin, role and label; do not vote by page count.
- Sources agree → check they describe the **same event** and do not share one origin.
- One rejection → change one named assumption.
- Next step touches a real, non-consenting person's data → stop.

**Invariants**

- Budget and triggers are written before the work.
- Raw finding, transformation and answer string stay as separate records.
- A shape check tests form; evidence tests truth; a scorer tests acceptance.

**Where each method gave, or allowed, a wrong answer**

| Method or shortcut | Wrong result | What caught it |
| --- | --- | --- |
| Take the first figure found within budget | A path to `184m` | Other origins, then the retired scorer list |
| Rely on agreeing dates | Approval date given as effectivity | Section 45 and the publication date |
| Rely on the shape check | `184m` passes | The retired scorer list |
| Apply the usual rounding rule | `-35.307,149.121` | The retired scorer list |

**Error traps**

- "I'm close, so I should continue." Ask which observable says so.
- "It looks like a flag, so I'm done." Check the field, event, format, ledger and confidence.

**Next:** ch02.it01, writing searches from the artifact in front of you.
