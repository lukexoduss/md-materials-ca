## Writing the finding: answer, two sources, confidence, overturn

### Advance Organizer

**Goal.** Turn a finished evidence ledger into a one-page finding that a stranger can audit without asking you anything. The same page gives you the exact string the challenge wants.

**You already have two things this unit builds on.**

- The ledger row (claim, source URL, retrieval time, capture artifact, status label) from ch00.it02.
- Stating confidence and an overturn condition from ch06.it02: confidence is a written level, and the overturn is an observation someone could go and make.

**Three new things (the whole budget):**

1. The **finding report skeleton**: answer, two independent sources, confidence, overturn condition.
2. The **portable Markdown ledger export**: the ledger as plain text, so it survives copy/paste into any note app.
3. **Mapping the report to the requested answer format**: the last step, where a correct finding can still produce a wrong string.

**When to use it.** Use it once collection and corroboration are done and you are about to submit. Timebox for a novice: **15 minutes** to write from a complete ledger. If a section cannot be filled honestly, the problem is upstream (see Boundary Conditions).

> [!question] Entry Prediction  
> You have solved a challenge and typed the answer into the box. A teammate says: "Write it up so I can check it." You write, in order: what you searched first, what you searched second, and so on, ending with the answer. Name two things a checker could **not** do with this write-up.

> [!check]- Answer & Why  
> The checker cannot (1) tell which sources *support* the answer, because they are buried in the story. The checker also cannot (2) tell what would change your mind, because a story of what you did never states it. A chronological narrative records your path, not the claim's support. A reader has to reconstruct the support from the path, and that is the "questions" you were trying to avoid. The skeleton below is organised by what the **reader needs to audit**, not by what you did.

---

### Conceptual Why + Worked Example

**Why the skeleton has exactly these parts.** A finding is a claim someone else must be able to attack. Each part answers one attack:

| Reader's attack | Skeleton part that answers it |
| --- | --- |
| "What exactly are you claiming?" | **Answer** (one line, in the requested format) |
| "Says who?" | **Two independent sources** (distinct collection paths, each traced to its origin) |
| "How sure, and why?" | **Confidence** (low / moderate / high, with the criterion written next to it) |
| "What would prove you wrong?" | **Overturn** (a testable observation, not "new information") |
| "Can I check the rows myself?" | **Ledger export** (every row, portable) |

**The case.** picoCTF 2023, General Skills, *money-ware* (100 points). The challenge tells you a friend has been asked to pay bitcoin to 1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX and asks which malware is responsible. The description gives the answer form as picoCTF{Malwarename}, with the first letter capitalised and the rest lowercase. The competition is over and the challenge is widely written up, so it qualifies as retired and archived. [hackmd](https://hackmd.io/@nabilmuafa/ryanc7Vg3)[dev](https://dev.to/brunoblaise/money-ware-picoctf-2023-2haj)

**Step 1: Read the question for the answer it wants (ch01.it03).** The wanted answer is a malware name. It must fit a case rule. Write that rule into your report *first*, because every later step is judged against it.

**Step 2: Check the ledger for a sourcing problem before writing anything.** The lookup route most player writeups follow is: put the address into a crypto-abuse database, then follow a link in one report. One writeup found the last report row linking to an Avira blog about Petya. That route is **one chain**: a user report pointing at a vendor article. It is a pointer, not corroboration, so the ledger needs paths that reach the address by different means. Rejected alternative: citing the abuse database as "source one" and Avira as "source two". They share an origin, so counting them as two inflates confidence. [hackmd](https://hackmd.io/@nabilmuafa/ryanc7Vg3)

**Step 3: Pick two sources by collection path, not by count.** Three real candidates exist, and each reached the address differently:

- A SANS ISC diarist infected lab hosts with the new sample and published the ransom note, which carries the address. That is *dynamic*: the note on screen. [sans](https://isc.sans.edu/forums/diary/Checking%20out%20the%20new%20Petya%20variant/22562)
- Other analysts quote the same address from the note. Skip these; they add count, not a new path. [cryptoid](https://cryptoid.com.br/?p=26471)[anomali](https://www.anomali.com/blog/petya-notpetya-petrwrap)
- Dr.Web's entry shows the address as a string inside the sample's own code structure, with a comment contrasting it with the old Petya. That is *static*: the binary, not the screen. [drweb](https://vms.drweb.com/virus/?i=15449021)

Source one = the SANS lab run (L2). Source two = the Dr.Web static entry (L4). L3 is a spare. A note on a screen and a string in a binary are different collection paths to the same fact, so one cannot be a copy of the other.

**Step 4: Run the export.** Environment: **Ubuntu 24.04.5 LTS container** (Debian-family; I could not test on Debian 12 or Kali here, so treat those as expected but `[Unverified]`). Packages: `mawk 1.3.4.20240123-1build1`, `coreutils 9.4-3ubuntu6.3`. The ledger is a tab-separated file, then one `awk` pass turns it into a Markdown table. Free equivalent note: nothing licensed is needed.

```bash
sha256sum ledger.tsv
awk -F'\t' 'BEGIN{print "| id | claim | source | retrieved (UTC date) | capture | status | path to the fact |"; print "|---|---|---|---|---|---|---|"} {gsub(/\|/,"\\|",$2); printf ''| \%s | \%s | <\%s> | \%s | \%s | \%s | \%s |\n'',$1,$2,$3,$4,$5,$6,$7}' ledger.tsv > ledger.md
wc -l ledger.tsv ledger.md
```

Observed output (header and two rows shown; the file has 6 data rows plus 2 header lines):

```text
928b7b3f2779094c2f030412c25ddad5e979ab3b062d3f409b4afee125c7691d  ledger.tsv
| id | claim | source | retrieved (UTC date) | capture | status | path to the fact |
|---|---|---|---|---|---|---|
| L1 | Challenge asks which malware a victim is paying; answer form is picoCTF{Malwarename}, first letter capital, rest lowercase | <https://dev.to/brunoblaise/money-ware-picoctf-2023-2haj> | 2026-12-04 | SNIPPET | Confirmed | challenge text, quoted by writeup |
| L2 | Address 1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX appears in the ransom note of a lab-run sample of the 27 June 2017 Petya variant | <https://isc.sans.edu/forums/diary/Checking%20out%20the%20new%20Petya%20variant/22562> | 2026-12-04 | SNIPPET | Confirmed | first-hand: sample run in lab, note on screen |
   6 ledger.tsv
   8 ledger.md
```

**Read this ledger critically.** The `capture` column says `SNIPPET`, not a saved file and hash. I built these rows from search-result snippets, so they are weaker than your rows should be. In your own ledger that column names a saved copy and its `sha256sum`. Here it is why every status is only as strong as a snippet, and why L6 stays `Unverified`. The retrieval date is the container's UTC date; in Manila that moment was already 2026-12-05 (UTC+8).

---

**Step 5: Write the one-page finding.** This is the deliverable. Everything above compresses into it.

```markdown
# Finding: money-ware (picoCTF 2023, General Skills)

**Question.** Which malware is tied to bitcoin address 1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX?
**Timebox.** 15 min writing from a complete ledger.

## Answer
Petya (the 27 June 2017 "Petya-like" outbreak, also called NotPetya)
Submit as: `picoCTF{Petya}`   <- mapping below

## Two independent sources
1. L2, SANS ISC diary: sample run in a lab; address shown in the ransom note. (dynamic)
2. L4, Dr.Web entry: address is a string in the sample's own code. (static)
Spare: L3, vendor analysis of the same outbreak.
Not counted: abuse-database report -> Avira article (one chain, a pointer).

## Confidence
- Family claim: **high.** Criterion: two first-hand sources by different
  paths (note on screen, string in binary) plus one spare, no shared origin.
- Answer-string claim: **moderate.** Criterion: the case rule is in the
  challenge text (L1), but writeups split on `Petya`/`petya` (L6) and I did
  not test the checker.

## Overturn
- Family: a dated capture of this address in the note or code of a sample
  from a different family, from before 27 June 2017.
- String: the checker rejecting `picoCTF{Petya}` but accepting another case.

## Answer-format mapping
Challenge rule (L1): first letter capital, rest lowercase.
  Petya      -> fits
  petya      -> fails "first letter capital"
  NotPetya   -> fails "rest lowercase"   (second capital P)

## Handling
No personal data used. The ransom note's contact email is deliberately
omitted: not needed for the question (RA 10173: legitimate purpose, proportionality).

## Ledger
(paste ledger.md here; ledger digest sha256: 928b7b3f…691d)
```

**Why each choice.**

- *The answer comes first*, with the submit string on its own line, because the reader's first question is "what are you claiming?".
- *"Not counted" is written down.* It shows the independence test was run, not assumed.
- *Two confidence lines.* Source reliability and information credibility are different judgements. The family claim is strong; the exact-string claim is weaker.
- *The wrong hypothesis is on the page.* Someone who sees "NotPetya" in recent writing will guess it. One 2017 vendor post says it is "not, as originally reported, Petya", and another vendor calls it Petna, a Petya-based malware, so the naming really is split. The format rule kills that guess: `NotPetya` has a second capital. Every one of the five player writeups I read uses Petya or petya, none uses NotPetya. [gigamon](https://blog.gigamon.com/2017/06/28/notpetya-what-we-know-so-far)[avast](https://blog.avast.com/things-we-have-learned-about-petna-the-petya-based-malware)
- *The mapping is its own section*, because this is where finding and answer come apart.

---

### Faded Example

**Case.** picoCTF 2023 *who is it*. The flag form is picoCTF{FirstnameLastname}. The hint points you at the IP address in the sender's file, and only one IP appears in the file. One writeup then ran a whois lookup on ARIN, which showed a "person:" contact at a hosting company. I am deliberately **not** printing the name: it is a real individual's name in a registry record, and your report should treat it that way. [picoctf writeup introductory osint and web hacking e1b90cf4b64 +2](https://infosecwriteups.com/picoctf-writeup-introductory-osint-and-web-hacking-e1b90cf4b64)

Your ledger has two rows. Fill in the report.

| id | claim | capture | status |
| --- | --- | --- | --- |
| R1 | The only IP in the provided email file is `<ip>` | saved file + sha256 | Confirmed |
| R2 | Registry record for `<ip>` lists hosting company `<H>` with contact `<Given> <Family>` | saved whois text + sha256 | Confirmed |

> [!question] Faded steps  
> **(a)** Are R1 and R2 "two independent sources" for the claim that the contact is the answer? **(b)** Write the confidence line. **(c)** Write one overturn condition as a testable observation. **(d)** Map the name to the answer format. **(e)** Write the Handling line.

> [!check]- Answer & Why  
> **(a) No.** R1 says where the mail's IP is. R2 says who the registry lists for that IP. They are two links in one chain, not two paths to the same fact, so the second-source slot reads: *"none independent found; a second registry view of the same record shares its origin."* Do not pad it.  
> **(b)** Moderate. Criterion: one origin (the regional registry record), no independent confirmation, but the answer form is defined by the challenge so the string itself is not in doubt.  
> **(c)** "The registry record for `<ip>` shows a different contact when re-queried." That is something someone can go and see. "Better information appears" is not.  
> **(d)** Remove the space, keep both capitals: `picoCTF{GivenFamily}`. The format rule is the source of truth, not the record's own layout.  
> **(e)** "Personal information (a named individual) appears because the answer format requires it. The company address in the same record is omitted: not needed for the question."  
> **Real-work note:** in a real case, a registry contact for an address block is infrastructure, not the person who sent the mail (infrastructure pivot vs attribution). The challenge makes the contact name *the* answer; real work does not.

---

### Boundary Conditions & Failure Modes

**1. Fewer than two independent sources.** Write the empty slot. Capping confidence at moderate or low is a correct report. A padded report is a wrong one.

**2. A method that returns nothing.** One writeup reports that searching the address on VirusTotal returned no results. `[Unverified]` today, I did not re-run it. The failure it models: "no hit" is not "no link". The corroborating check that catches it is the second path (a different tool class entirely, like a blockchain explorer or a search for the exact string). [infosecwriteups](https://infosecwriteups.com/picoctf-writeup-introductory-osint-and-web-hacking-e1b90cf4b64)

**3. A source that alters the selector.** Bitcoin addresses are case-sensitive. One vendor page prints this address with different capitalisation, and another lists it fully lowercased. Copying from either would search for a different string. Copy the identifier from the most primary source, then compare it character by character against a second. [cyren](https://www.cyren.com/?p=3845)[netskope](https://www.netskope.com/blog/petya-wormed-ransomware-causes-havoc)

**4. The right finding, the wrong string.** One writeup reports the flag as `picoCTF{petya}` while another reports `picoCTF{Petya}`, and the challenge text asks for a capital first letter. Writeups are secondary sources, and the checker may be case-insensitive (`[Unverified]`). Trust the spec in the challenge text, and say in the report that you did. [dev](https://dev.to/brunoblaise/money-ware-picoctf-2023-2haj)[hackmd](https://hackmd.io/@nabilmuafa/ryanc7Vg3)

**5. A report that carries data it does not need.** RA 10173 (the Data Privacy Act of 2012) asks that processing be for a legitimate purpose and proportionate to it. If the question is answered by a company name, the registrant's home address in the same record stays out of the report.

**When a question touches Philippine records**, the report's Handling line should also state which registry answered what, and what it cannot prove:

| Question | Record class | What it cannot prove |
| --- | --- | --- |
| Is this a registered corporation? | SEC corporate records | Same name is not same entity; update lag |
| Is this a registered business name? | DTI business-name records | Same name is not same entity; update lag |
| Who was awarded a government contract? | PhilGEPS procurement records | That the awardee is the entity you think it is |
| What did a court decide? | Supreme Court decisions | Anything after the decision date |
| What was published as law or order? | Official Gazette | Whether it was later amended |

**Stop and re-triage if:** at minute 10 the Sources section has fewer than two rows that pass the independence test. That is a collection gap, not a writing problem. Either run one targeted query for a different path, or accept "moderate/low" and write it down. Do not spend the other five minutes polishing.

```mermaid
flowchart LR
  L[Ledger rows] --> I{Independence test: trace each source to its origin}
  I -- 2 distinct paths --> S[Two sources section]
  I -- 1 path or a chain --> E[Empty slot, confidence capped]
  S --> C[Confidence with written criterion]
  E --> C
  C --> O[Overturn condition]
  O --> A[Answer line]
  R[Challenge format rule] --> M{Mapping check}
  A --> M
  M -- fits --> F[Submit string]
  M -- fails --> X[Fix the string, not the finding]
```

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A teammate's *money-ware* write-up reads: "Googled the address, clicked the bitcoin abuse page, saw a link to Avira, answer is `picoCTF{petya}`." In three lines, say what is missing from the skeleton, then rewrite the **Answer** and **Two independent sources** sections using only ledger rows L1 to L6.

> [!check]- Answer & Why  
> Missing: no second source (the route is one chain), no confidence, no overturn, no mapping to the case rule, and an answer string that fails the rule in L1. **Rewrite:** *Answer:* Petya, submit `picoCTF{Petya}`. *Sources:* (1) L2, SANS lab run showing the note; (2) L4, Dr.Web static string; spare L3; not counted: abuse report to Avira. The fix is structural: each defect maps to one missing section, which is why the skeleton audits faster than prose.

> [!question] Transfer (schematic, placeholders only, no real entity)  
> A question asks whether a government contract awardee, "Company A", is the same entity as a corporation "Company A" found in SEC corporate records. Your ledger has two rows: a PhilGEPS notice naming Company A, and an SEC record with the same name. Write the **Confidence** line and one **Overturn** line, and say what the Handling line must state about the data.

> [!check]- Answer & Why  
> **Confidence: low to moderate.** Criterion: two records, but the only link between them is the name, and same name is not same entity. Both records are also registry data, so they are two *record classes*, not two independent confirmations of identity. **Overturn:** "the SEC record shows a different registered address or officers than the PhilGEPS notice lists for the awardee." That is checkable by reading both records. **Handling:** name the record classes used, state that individuals' names (officers) are personal information under RA 10173 and appear only if the question needs them. Real practice uses retired, fictional or consenting data only.

---

### Retention Anchors

**Decision triggers**

- About to submit → write the **Answer** line first, then check it against the format rule.
- A second source "agrees" → trace both to their origin before counting them.
- Slot two is empty → write "none independent found" and cap confidence.

**Invariants**

- A report is organised by what the reader must audit, not by what you did.
- The answer string alone is never enough: it hides the sources, the confidence and the overturn.
- Finding and answer string get separate confidence lines.
- The ledger travels with the report as plain Markdown, with a digest of the file.

**Error traps**

- Narrating your search order instead of stating the claim.
- Counting a pointer (abuse report to vendor blog) as a source.
- Trusting a writeup's flag over the challenge text.
- Using the newest name (`NotPetya`) when the format rule excludes it.
- Carrying personal data the question did not need.

**Spiral links.** The ledger row and status labels (ch00.it02) feed the sources section. Timeboxes, re-triage triggers and answer formats (ch01.it03) set the 15 minutes and the mapping step. Confidence and the overturn condition (ch06.it02) are two of the four skeleton parts. Next unit, ch07.it02: a guided timed run on a retired challenge.
