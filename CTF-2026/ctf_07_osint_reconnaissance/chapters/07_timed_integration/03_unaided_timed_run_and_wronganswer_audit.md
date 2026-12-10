## Unaided timed run and wrong-answer audit

### Advance Organizer

**Where you are.** This is the last timed unit of CTF 07 (OSINT and reconnaissance). In ch07.it02 you ran a retired challenge with a coach's hints. In ch06.it03 you built the failure-mode matrix, a table of where each method gives a wrong answer and which second check catches it. In ch07.it01 you learned the report skeleton: answer, two independent sources, confidence, overturn condition.

**The problem this unit solves.** A guided run proves you can follow instructions. It does not prove you can start from a blank page. So you will do the following:

1. Run a different retired challenge with no hints and a 25-minute timebox.
2. Audit that run against the matrix.
3. Name which of your own methods would most likely have misled you.

You will also practise **re-deriving a method from an artifact**. That means reading the challenge text and deciding "this clue means method X" from the clue itself, not by flipping through notes.

> [!question] Entry Prediction  
> You will run a challenge whose text mentions a certificate and "an Internet time machine." Before reading further, predict which step of your plan is most likely to give you a *plausible but wrong* answer, and why. Commit to one step.

> [!check]- Answer & Why  
> The most likely culprit is reading a hostname list as if it were a content list. A certificate log shows that a name was *issued* a certificate. It does not show that anything was ever *served* at that name, or what it said. If you pick the most prominent or most recent name and go straight to its archive page, you can get a confident-looking dead end. Corroboration here means testing each candidate name against a second, differently collected source (an archive capture) before you commit.

---

### Concrete-to-Abstract Model

**The grounded case.** The challenge is `cant_even_unplug_it` from DEF CON CTF Qualifier 2019, now retired and publicly archived by its organisers at the OOO archive. The prompt describes a team that deployed a site on a subdomain of military-grade-secrets.dev, obtained a certificate, then switched to new names and unplugged the server. The archive lists it as solved offline, with no server component, and 390 teams solved it. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)[oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

**Scope rule for this unit.** Query only public logs and archives (passive collection). Never connect to anything under that domain. Retired challenge infrastructure may now belong to someone else, so treat who owns it today as [Unverified]. Fetching an archived copy touches the archive, not the target.

**Structural picture.**

```mermaid
graph TD
  A[Read prompt: what answer form is wanted?] --> B[Plan: sub-questions, stop condition, time budgets]
  B --> C[Collect passively: certificate log, then archive]
  C --> D{Minute 15: any candidate answer?}
  D -- no --> E[Re-triage: log the dead hypothesis, change method]
  E --> C
  D -- yes --> F[Corroborate: second independent collection path]
  F --> G[Report: answer, 2 sources, confidence, overturn condition]
  G --> H[Audit: one matrix row per method used]
  H --> I[Name the method that would most likely have misled me]
```

**The invariant.** Every claim in your report carries four things: a collection path, a capture you can re-open, the matrix row for the method that produced it, and the failure case you checked it against. If any of the four is missing, the claim is a Speculation or Unverified label, not a finding.

**Timebox for a novice (25 minutes total).**

| Minutes | Phase | Stop and re-triage if |
| --- | --- | --- |
| 0–3 | Plan: what answer form, which sub-questions | You cannot state the answer's *shape* (flag format, a hostname, a date) |
| 3–15 | Collect | Two attempts at the same source fail or time out. Switch source; do not retry a third time |
| 15–21 | Corroborate | No candidate by minute 15. Log the dead hypothesis and re-plan |
| 21–25 | Report and ledger | You are still collecting. Stop and report with a lowered confidence |

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: a pre-run audit of the plan

You run this audit *before* collecting, by reading the artifact (the prompt) for clues. Each row shows the clue, the method it triggers, the alternative rejected, the failure case, and the catching check.

| Clue in the prompt | Method it triggers | Alternative rejected, and why | Where it can mislead | Check that catches it |
| --- | --- | --- | --- | --- |
| A *certificate* was obtained for a *subdomain* | Certificate transparency (CT) log search. CT is a public, append-only list of certificates that certificate authorities issue | WHOIS/RDAP: shows the registrant of the domain, not its subdomains. Subdomain brute-forcing: it touches the target and is unnecessary | A log entry proves issuance, not that content was served; a name may never have hosted anything | Test every candidate name against an archive index; keep only names with a capture |
| The server is "unplugged" but "can't keep it secret" | Web archive lookup | Live fetch: the server is gone and the domain may be someone else's now | An archive shows existence at a time, not authorship. Captures can be missing or evicted. | A second, separately run archive, or a second capture time |
| Several *names* were set up ("first" vs "new") | Compare names by issuance time | Picking the newest name: the loudest name is not necessarily the one that carried the content | Newest ≠ right | Order by issuance time; the archive hint stresses the *first* names ([Inference] the content lives under an earlier name) |

The prompt's own hint adds the key warning: some caches may have been evicted, but a very reliable "Internet time machine" exists. That is why the archive step comes with a specific failure to expect. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

**The wrong hypothesis for this unit:** "The newest hostname in the log is the one that held the page." The prompt's wording kills it: the only way someone could learn the *first* domain names is certificate transparency. That sentence points at earlier names. The archive check settles it: a name with no capture before the unplug cannot carry the answer. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

**Commands (all passive).** Base image: `debian:12`. Packages: `curl`, `jq`, `ca-certificates` from the Debian repositories. I have not executed these for this unit, so I am not printing any output. The observed output is your own run, and you paste it into your ledger.

```bash
# Host: docker run --rm -it debian:12 bash
apt-get update && apt-get install -y --no-install-recommends curl jq ca-certificates
curl --version | head -n1; jq --version
dpkg -s curl jq | grep -E '^(Package|Version)'      # pin: copy these lines into your ledger
```

```bash
# 1. Certificate log: all names under the domain (URL-encoded %. wildcard)
curl -sS --max-time 30 'https://crt.sh/?q=%25.military-grade-secrets.dev&output=json' -o ct.json
sha256sum ct.json                                    # capture: hash at collection time
jq -r '.[] | [.id, .not_before, .entry_timestamp, .name_value] | @tsv' ct.json | sort -u
# Observed output: yours. Record UTC, then PHT (UTC+8), in the ledger row.
```

```bash
# 2. Archive index for ONE hostname you read from ct.json (replace HOST)
curl -sS --max-time 30 'https://web.archive.org/cdx/search/cdx?url=HOST&matchType=host&output=json&collapse=urlkey&limit=20' -o cdx.json
jq . cdx.json
# Observed output: yours. First row is the header; timestamps are YYYYMMDDhhmmss in UTC.
```

If crt.sh times out twice, stop retrying. The archive notes that Google's and Facebook's CT interfaces also exist. Their current availability is [Unverified], so check before relying on them. The re-triage rule is to switch source, not to repeat the call. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

#### Faded step

> [!question] Faded Step  
> You find a capture whose page contains the answer string. One archive holds it. Complete the audit row: (a) which matrix row did you use, (b) what is its failure case, (c) what check do you still owe before writing "high" confidence?

> [!check]- Answer & Why  
> (a) The web-archive row. (b) An archived page shows existence at a time, not authorship, and a single archive is a single collection path, so one crawler's error or an edited capture goes undetected. (c) Find the same string through a *different* path: another archive's capture of the same URL, or the same capture re-fetched in raw form and hashed. Until then the honest label is **moderate**. The CT log corroborates that the *name existed*; it does not corroborate the *content*. The archive itself says the site can be found in many archives, which is your cue to look at a second one. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

#### Misconception repair

| Misconception | Why it fails | Replacement rule |
| --- | --- | --- |
| "Re-reading my notes counts as review" | Notes are recognition. They feel familiar, but you never test whether you can *produce* the method from a clue | Close the notes, read the artifact, write the method choice first, *then* check against notes |
| "A correct answer means the process was sound" | You can reach a right answer through a single source, a lucky guess at the newest name, or a capture you could not reproduce | Audit the process rows. A correct answer with a missing check is still a risky process |

---

### Exit Check (Production & Transfer)

**Post-run audit procedure (10 minutes, after the report).** For each method you used, write four cells: matrix row, failure case, check you *actually performed*, check you *skipped*. Then pick the single method most likely to have misled you, and say what observation would have exposed it.

> [!question] Exit Check 1: Causal explanation  
> Your report says: "Answer found in an archive capture; the CT log confirms the hostname; confidence high." Explain why "high" is not yet earned, and name the exact observation that would earn it.

> [!check]- Answer & Why  
> The two sources do not corroborate the *same fact*. The CT log supports "this name existed and had a certificate," while the archive supports "this content appeared at this URL." Neither independently supports the answer string. To earn "high," a second path must carry the answer string itself, for example a second archive's capture. Without that, the report should read "moderate," and the overturn condition should be written as a testable observation, such as "a second archive capture at the same URL contains a different string."

> [!question] Exit Check 2: Novel application  
> A different retired challenge, NahamCon CTF 2020 "New Years Resolution," points players to the DNS information of jh2i.com. Without opening any notes, (a) name the matrix row, (b) state one way DNS answers can be wrong, and (c) give the corroborating check. Whether that domain still resolves as it did in 2020 is [Unverified]. [ctftime](https://ctftime.org/writeup/21448)

> [!check]- Answer & Why  
> (a) DNS resolution (records, resolvers, authoritative servers). (b) The answer can be stale or resolver-dependent: a caching resolver may return old records, and the domain's current owner may have changed the records since the challenge ended. (c) Query two different resolvers, and the authoritative server for the zone, record the retrieval time in UTC and PHT, and treat disagreement as a signal to log, not to average away. The challenge's own frame (a retired CTF) means the date of retrieval matters more than the answer's persistence.

**Philippine-specific rows for your matrix.** The unit's challenge uses no Philippine entity, but your matrix must include these rows, each tied to the question it answers:

| Question | Source | Wrong case | Check |
| --- | --- | --- | --- |
| Is this corporation registered, and what do its filings say? | SEC corporate records | Same name is not the same entity; filings lag events | Match a second identifier (registration number, address), then a second source |
| Is this business name registered, and to whom? | DTI business name records | Same name, different owner | Match registration number and date |
| Did an agency award this contract to this supplier? | PhilGEPS procurement records | Update lag; a notice is not a delivery | Cross-check the awarding agency's own publication |
| Did the Court rule on this matter? | Supreme Court decisions | Similar case names, different cases | Match docket number and date |
| Was this law or issuance published? | Official Gazette | Publication date ≠ effectivity | Read the effectivity clause |

I deliberately name no real person or business in these rows. That is the Data Privacy Act boundary: under RA 10173, personal information (identifies a person) and sensitive personal information (such as health, government-issued identifiers, and similar categories) get legal protection. Your processing must be lawful, proportionate, and tied to a stated purpose. In this course, that means you practise only on retired challenges and on fictional or consenting personas. Whether a record is public does not make collecting it about a real individual proportionate.

---

### Retention Anchors

**Core primitives**

- Unassisted production beats recognition: derive the method from the artifact first, check notes second.
- Report skeleton: answer, two independent sources, confidence, overturn condition.
- Audit row: matrix row, failure case, check performed, check skipped.

**Causal edges**

- A CT entry proves issuance, so it can name hosts but not content.
- An archive capture proves existence at a time, so a single capture is a single path.
- A single path caps confidence at moderate, whatever the answer looks like.
- A correct answer plus a skipped check marks a risky process, not a sound one.

**Boundary conditions**

- Passive collection only. Never touch retired challenge infrastructure, since its owner may have changed.
- If you are stuck, the timebox forces a re-triage: log the dead hypothesis and change method; do not repeat a failing call.
- Tool outputs in your ledger must be *yours*. Unobserved output is Unverified.
- Swap-in alternatives if ch07.it02 already used this challenge: NahamCon 2020 "New Years Resolution," or the 2022 NahamCon OSINT challenge solved with `whois` on keebersecuritygroup.com (current WHOIS may differ from 2022). [infosecwriteups](https://infosecwriteups.com/approaching-ctf-osint-challenges-learn-by-example-b92be1dddc8d)
