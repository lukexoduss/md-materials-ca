## Decomposing a question into answerable sub-questions

### Advance Organizer

**Goal.** Turn a challenge prompt into a written plan before you open any site or tool. The plan has three parts: one sentence describing what a finished answer looks like, a small tree of sub-questions, and for each leaf the *observable* (something you can see on screen or in a file) that settles it.

**Refresher (ch00.it02).** Every claim you collect goes in a ledger row with the claim, source URL, retrieval time and capture artifact. Each claim carries one status label: Confirmed, Inference, Speculation or Unverified.

**Use this** right after reading a prompt and before opening a browser. **Skip it** when the prompt hands you a file whose type you already know; go to CTF 00 triage instead.

**Timebox (novice):** 15 minutes to write the plan, planning time only. Stop and re-triage (CTF 00) if 15 minutes pass and any leaf still has no observable.

| New term | Plain meaning |
| --- | --- |
| **Answerable question** | A question whose finished answer has a written shape (what kind of thing, where it lives, how you would know it is right). |
| **Sub-question tree** | The root question split until every leaf can be settled by one observation. |
| **Stop condition** | A sentence written *before* collecting anything that says which filled-in ledger state ends work on a leaf, and on the whole question. |

> [!question] Entry Prediction  
> A prompt says, in the past tense, that its author thought there was something interesting on a website. It gives one URL and nothing else. A beginner opens the URL. Predict (a) what they do for the next 20 minutes and (b) which part of the prompt they skipped.

> [!check]- Answer & Why  
> **(a)** They read the page source, click around, try `robots.txt` and follow any username or link they find. Habit pushes them this way. In the same event, a different task (Mr. Robot) was solved by reading a file on the live site. The same writeup reports that task's answer sat in the live site's robots.txt file. One author of this very task reports that a username in the page source led to a Twitter account, and it turned out to be a rabbit hole. (A rabbit hole is a lead that looks promising and consumes time without answering the question.)  
> [ctftime](https://ctftime.org/writeup/21437)[ctftime](https://ctftime.org/writeup/21577)  
> **(b)** The tense. The prompt asks about a past state of the site, and the live site only shows the present. Choosing where to look before writing what you are looking for is the failure this unit corrects.

### Conceptual Why + Worked Example

**Concrete.** At a lost-property desk, "find my bag" cannot be finished. "A black bag, red tag number 41, on shelf C" can: you walk to shelf C and either see it or do not. The second sentence has an answer form and an observable.

**Representational.** The task below is NahamCon CTF 2020 "Time Keeper", a retired OSINT challenge. Here is its plan as a tree.

```mermaid
graph TD
  Q0["q0 ROOT: which string does the prompt want?<br/>ANSWER FORM: one text string, copied verbatim, from a page or file the domain served at some time"]
  Q1["q1 live site holds it?<br/>OBS: a match, or a logged list of live URLs read with no match"]
  Q2["q2 did the site serve different content earlier?<br/>OBS: a dated archived copy whose text differs from the live page"]
  Q3["q3 which paths in that copy are gone from the live site?<br/>OBS: HTTP 404 on the live URL of a path the copy names"]
  Q4["q4 does an archived copy of that path hold the string?<br/>OBS: a dated copy containing the string"]
  Q0 --> Q1
  Q0 --> Q2
  Q2 -->|"names paths"| Q3
  Q3 -->|"path returns 404"| Q4
  Q1 -.->|"bounded: one logged negative, then stop"| N["negative recorded"]
```

**Abstract.** Three rules. First, write the answer form: kind of thing, where it lives, how you would know it is right. Second, split until each leaf needs *one* observation. Third, write each stop condition now, while you are not yet emotionally invested in a lead.

**Why this refutes two beginner beliefs:**

- *"Pick tools first and see what turns up."* A tool returns whatever it returns, and you have no way to tell whether it answered anything. An observable written beforehand tells you.
- *"A broader question gives a better investigation."* "Find everything about the site" has no filled-in state, so finishing becomes a feeling. The checker run below shows this mechanically.

#### Worked example: Time Keeper

**Step 1. Copy the prompt exactly into the ledger header.** Do not paraphrase it while you work. Paraphrase is where cues get lost.

**Step 2. Underline the cues** (CTF 00 reading discipline).

| Cue in prompt | What it tells you |
| --- | --- |
| The prompt's own words, "I thought there was", are in the past tense | The target is a *past* state of the site, so something has changed since. |
| One URL, "this website" | Scope is one domain. |
| "Find the interesting stuff" | The answer is a thing found, which becomes the answer form below. [ctftime](https://ctftime.org/writeup/21437) |

**Step 3. Write the answer form.** "One text string, copied character for character, from a page or file the domain served at some point." A good test is whether two people looking at the same artifact would agree the answer is filled in.

**Step 4. Split into leaves** (diagram above). Each leaf is one observation, ordered cheapest-first. Dependencies are explicit: q3 needs q2's copy, q4 needs q3's path.

**Step 5. Write stop conditions** as evidence states, not clock times. For example, q1 stops when "a match is recorded, or the live URLs read are exhausted and logged as a negative".

**Step 6. Validate the plan mechanically.** The two files are `plan.json` and `check_plan.py`.

```json
{
  "root": "q0",
  "nodes": [
    {"id": "q0", "parent": null,
     "question": "Which string does the Time Keeper prompt for https://apporima.com/ want?",
     "answer_form": "one text string copied character for character from a page or file apporima.com served at some point",
     "stop": "answer_form filled + 2 ledger rows from independent sources + confidence label written"},
    {"id": "q1", "parent": "q0",
     "question": "Does the live site hold a string of that form?",
     "observable": "a matching string on a live page, OR a ledger row listing every live URL read and 'no match'",
     "stop": "match recorded, or the listed live URLs are exhausted and logged as a negative"},
    {"id": "q2", "parent": "q0",
     "question": "Did the site serve different content earlier?",
     "observable": "an archived copy of the front page, with a capture date before today, whose text differs from the live front page",
     "stop": "one dated archived copy saved, or the archive lists no earlier copy"},
    {"id": "q3", "parent": "q0",
     "question": "Which paths does the earlier copy name that the live site no longer serves?",
     "observable": "a path named in the earlier copy whose live URL returns HTTP 404",
     "stop": "one path with a recorded 404, or every named path returns 200"},
    {"id": "q4", "parent": "q0",
     "question": "Does an archived copy of that path hold a string of the answer form?",
     "observable": "a dated archived copy of the path containing the string",
     "stop": "string saved in a ledger row, or no archived copy of the path exists"}
  ]
}
```

```python
import json, sys
VAGUE = ("look into", "research", "investigate", "explore", "check out", "see what")
plan = json.load(open(sys.argv[1]))
nodes = {n["id"]: n for n in plan["nodes"]}
parents = {n["parent"] for n in plan["nodes"]}
bad = 0
for n in plan["nodes"]:
    if n["id"] in parents:
        continue                      # only leaves need an observable
    problems = []
    obs = n.get("observable", "").strip()
    if not obs: problems.append("missing observable")
    if any(v in obs.lower() for v in VAGUE): problems.append("vague verb in observable")
    if not n.get("stop", "").strip(): problems.append("missing stop")
    bad += bool(problems)
    print(json.dumps({"id": n["id"], "ok": not problems, "problems": problems}))
print(json.dumps({"leaves_failing": bad}))
sys.exit(1 if bad else 0)
```

```bash
# Base image: Debian 12 or Kali rolling container (CTF 00 baseline). Package: python3, stdlib only, no install.
# OBSERVED on Ubuntu 24.04.5 with Python 3.12.3, not on Debian/Kali. [Inference] Same stdlib behaviour there.
python3 check_plan.py plan.json; echo "exit=$?"
# --- broken variant: q2 observable replaced with "look into the site's history", q3 stop deleted ---
python3 check_plan.py plan_bad.json; echo "exit=$?"
```

Observed output:

```
{"id": "q1", "ok": true, "problems": []}
{"id": "q2", "ok": true, "problems": []}
{"id": "q3", "ok": true, "problems": []}
{"id": "q4", "ok": true, "problems": []}
{"leaves_failing": 0}
exit=0
{"id": "q1", "ok": true, "problems": []}
{"id": "q2", "ok": false, "problems": ["vague verb in observable"]}
{"id": "q3", "ok": false, "problems": ["missing stop"]}
{"id": "q4", "ok": true, "problems": []}
{"leaves_failing": 2}
exit=1
```

The broken variant is the "broader question" misconception in miniature. "Look into the site's history" cannot be seen finishing.

**Step 7. Only now choose tools, one per leaf.** q2 and q4 use an archive of dated page copies, and the writeups used the Internet Archive's Wayback Machine. q3 uses the HTTP status of a live URL (CTF 00). Each tool is named *by the question it answers*, never as a site to "check".

> **Replay mode.** This host is a 2020 challenge domain that may have changed hands since [Inference]. This manual does not ask you to contact it. q1 and q3 are answered from the writeups' recorded observations and labeled Unverified.

**Step 8. What the writeups report** (three independent authors, none primary):

- The intended route goes through the archive: a blog post in an April 2020 capture is missing from the newest version and points to a `/flag.txt` file. That file gives a 404 on the live site, but an archived capture holds the answer. [gitbook](https://the-winrars.gitbook.io/writeups/2020-writeups/nahamconctf/web/time-keeper)
- A second writeup agrees that the live version lacks that first blog post and that `/flag.txt` returns a 404 there. [ctftime](https://ctftime.org/writeup/21437)
- A third reaches the same file by changing the URL inside the older snapshot. [ctftime](https://ctftime.org/writeup/21577)

| Claim | Source | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- |
| Earlier copy is dated 18 Apr 2020 | one writeup, which lists a single older version dated 18 April; another, which lists two captures (9 May and 18 April) | 2026-12-04 | none saved | Unverified |
| Earlier copy is dated 13 Apr 2020 | a third writeup says 13 April | 2026-12-04 | none saved | Unverified (conflicts) |
| Live `/flag.txt` returns 404 | the second writeup | 2026-12-04 | none saved | Unverified [ctftime.org +3](https://ctftime.org/writeup/21437) |

The date row is the corroboration lesson in small. A reader who trusted only the third writeup would record the wrong capture date. The snapshot link printed in the first writeup carries 20200418 in its path, which supports 18 April, and the method and result agree across all three. Confidence: high that the method is right [Inference]; the exact date stays Unverified until you open the archive yourself. [ctftime](https://ctftime.org/writeup/21627)

#### The failed path

**Wrong first guess:** "The answer is on the live site."

**Evidence that kills it:** the past-tense cue, the live `/flag.txt` 404, and one author's report of losing time on a username that led nowhere.

**Why the plan survives it:** the live site is still allowed, as q1, a *bounded* leaf with a stop condition. The error was never "looking at the live site". It was looking with no stop condition.

#### Decision table (recognition before recall)

| Artifact that triggers it | Action | Alternative rejected | Why rejected |
| --- | --- | --- | --- |
| Past tense about a website | Add a leaf about *earlier* states | Deep-crawl the live site | The live site only shows what the author left in place. |
| One URL given | Scope = that domain | Probe neighbouring hosts | Active collection, outside the prompt's scope. |
| A handle given, no real name | One leaf per platform | Search for a real-world person | A CTF persona has no one to find, and a real person's data raises the privacy boundary below. |

### Faded Example

Prompt (retired, same event, paraphrased): you are given a username, `NahamConTron`, a CTF persona, and asked to track down that account. The writeup used a username-search tool that found six matching accounts, and the answer was in the description of one of them. [ctftime](https://ctftime.org/writeup/21437)

Given: **answer form** = one text string copied verbatim from a public profile page the handle controls. **q1** = which sites hold a profile under this exact handle? **q1 observable** = the profile URL returns a page (HTTP 200) while a made-up *control* handle on the same site returns 404. (A control is a handle you know does not exist; it shows what "absent" looks like on that site.)

```bash
# Base image: Debian 12 or Kali rolling container. Package: curl (apt install curl).
# OBSERVED on Ubuntu 24.04.5, curl 8.5.0, at 2026-12-04T20:50Z; not on Debian/Kali. [Inference] Same output there.
# The API line depends on your IP's rate limit; you may see 200.
curl -s -o /dev/null -w "api_user  %{http_code}\n" https://api.github.com/users/NahamConTron
curl -s -o /dev/null -w "profile   %{http_code}\n" https://github.com/NahamConTron
curl -s -o /dev/null -w "control   %{http_code}\n" https://github.com/nahamcontron-zz-no-such-handle-9f3a1c
curl -s https://api.github.com/users/NahamConTron | python3 -c "import sys,json; print(json.load(sys.stdin)['message'][:23])"
```

Observed output:

```
api_user  403
profile   200
control   404
API rate limit exceeded
```

> [!question]  
> (1) Does the first line mean the handle does not exist? What goes in the ledger for the GitHub row? (2) Write the q2 observable and its stop condition. (3) Write the root stop condition.

> [!check]- Answer & Why  
> **(1)** No. The 403 body says the request was rate-limited, so it says nothing about the handle. This is the "single source gives a wrong answer" case: a status code alone misleads, and a second route (the profile page) with a control (404) catches it. The profile page's 200 plus the control's 404 supports "a page exists under this handle". Ledger status: Confirmed for that narrow claim, with the capture saved. The API and the profile page are two routes into one provider, so they check each other's *availability*, not each other's truth. Also note that I did not check that today's account is the one the 2020 writeup describes.
>
> **(2)** q2 asks which of those profiles carries a string of the answer form. Observable: profile text, saved as a copy, containing the string. Stop: one profile with the string saved, or every profile from q1 read and logged as no match.
>
> **(3)** Answer form filled, plus two ledger rows from sources that do not share an origin (here the profile copy plus an independent writeup), plus a stated confidence.

### Boundary Conditions & Failure Modes

| Failure | Symptom | Fix |
| --- | --- | --- |
| Leaf with no observable | The checker flags it; or "I'll know it when I see it" | Rewrite until two people would agree the leaf is settled. |
| Prompt and reward disagree | The prompt says "find the server" but the answer lives *on* it | Re-read for the answer it wants and put that in the answer form. See Exit Check 1. |
| Answer sits behind an active step | Reaching it means authenticating to or touching a host | Mark the leaf ACTIVE; stop unless the event rules put the host in scope. |
| Tree keeps growing | A fifth, sixth leaf appears mid-work | Stop and re-triage; you are widening the question. |
| Absence read as non-existence | One source lacks a record | The negative must be logged, and a second source consulted. |

#### Philippine sources, each tied to the question it answers

| Question | Source | What it can and cannot settle |
| --- | --- | --- |
| Was a project tendered or awarded? | PhilGEPS. Government procuring entities are required to post opportunities, notices, awards and contracts there. Agencies submit the bid and award notices, and the system keeps the records. | Settles that a notice was posted. It does not settle that the agency's other records agree with it. |
| Did the agency itself disclose awards? | The agency's own transparency page | Can be incomplete. In one investigation, an agency's site had notices of bid but no notices of award, and PhilGEPS showed documents for seven contracts. One source alone would have given the wrong answer. |
| Was posting actually done? | State audit findings (COA). One audit flagged a city that could not show its award notices and contracts were posted on PhilGEPS, on its site or in a conspicuous place. | Independent of the agency, which makes it a stronger second source than the agency's own website. [CONTACT: | +3](https://elibrary.judiciary.gov.ph/thebookshelf/showdocs/6/36523) |

The agency site and PhilGEPS share an origin, since the agency supplies both. That makes them *weakly* independent. An auditor's finding does not share that origin.

#### Data Privacy Act boundary

RA 10173 is the Philippine Data Privacy Act. Section 11 allows processing of personal information when it complies with the Act and with other laws permitting public disclosure, and when it follows the principles of transparency, legitimate purpose and proportionality. The National Privacy Commission describes the Act as promoting responsible, lawful use of personal information, not as a bar on all access. The rules for this manual are: [privacy](https://www.privacy.gov.ph/wp-content/uploads/2022/01/DPO19-DPA_inREALESTATESECTOR.pdf)[privacy](https://privacy.gov.ph/?p=3485)

- In CTF 07, targets are retired challenges and fictional or consenting personas only.
- Procurement records name firms. A sole proprietorship is a natural person, so its owner's details are personal information and stay purpose-bound.
- Collect nothing in a sensitive category.
- A record being public is not a purpose. Write the purpose in the ledger header before collecting.

This is course policy, not legal advice, and I am not a lawyer.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (retired challenge).** The Tron task, paraphrased: the same persona is "up to more shenanigans", and you are asked to find his server. (a) Write the answer form. (b) Write at least three leaves with observables. (c) Mark each leaf passive or ACTIVE. (d) Name the wrong first guess one author reports.

> [!check]- Answer & Why  
> **(a)** One text string (the flag), not an address. The writeup reports the repository for this persona held a shell-history file naming a host and port, and the flag sat on that server. Reading "find his server" as the answer form would stop you one step early.  
> [ctftime](https://ctftime.org/writeup/21437)  
> **(b)/(c)** q1: which public accounts share the handle (observable: profile pages returning 200 with a control returning 404). **Passive.** q2: which of them hold files naming a host (observable: a file in a public repository containing a host and port). **Passive.** q3: what the host holds (observable: a flag string on that host). **ACTIVE**, because it means connecting to and authenticating on a host. Stop after q2. The host is retired infrastructure, so this manual does not ask you to touch it.
>
> **(d)** One author spent a long time believing the task was about an internet-device search engine (Shodan). That is tool-first thinking: the handle was already in hand, and the answer was in an account that handle controlled. [ctftime](https://ctftime.org/writeup/21575)

> [!question]  
> **Transfer (real PH records question).** An agency's website lists notices of bid for a set of projects but no notices of award. A reader concludes "no contracts were awarded". Write the answer form, two or three leaves with observables, and a root stop condition. Say which two sources you would want and why they are not fully independent. State the Data Privacy Act check.

> [!check]- Answer & Why  
> **Answer form:** for each project, an award notice with reference number, date, awardee as registered, and amount, *or* a logged "no award notice found in sources X and Y".
>
> **Leaves:** q1: does the agency's page list award notices (observable: the list, saved). q2: does PhilGEPS's award-notice list show entries for the same project references (observable: saved list pages). q3: does any audit finding mention posting for these projects (observable: a dated report passage, saved).
>
> **Root stop:** every project reference has either a saved award notice or a logged negative from at least two sources, with a stated confidence.
>
> **Independence:** the agency site and PhilGEPS both originate with the agency, so they are weakly independent. The audit source is independent of the agency. The real case above shows why: the agency site alone gave the wrong answer.
>
> **DPA check:** the purpose is verifying public-procurement posting. The records concern agencies and firms, but where an awardee is a sole proprietor, treat the name as personal information, collect only what the answer form needs, and do not build a profile of the owner.

### Retention Anchors

**Decision triggers**

- Prompt read, no browser open yet → write the answer form first.
- A leaf you cannot describe seeing → rewrite it, or drop it.
- A single status code or single page is "the answer" → find a control or a second route before writing Confirmed.

**Invariants**

- Every leaf has an observable and a stop condition, written before collection.
- Stop conditions are evidence states. The clock comes from the CTF 00 timebox.
- Live requests go only to in-scope, non-retired targets.

**Common error traps**

- Tool-first start: Shodan for a persona whose handle was already in hand.
- Mistaking the live site for the whole history of the site.
- Reading a 403 as "no such user".
- Taking an agency website's silence as proof that nothing happened.
