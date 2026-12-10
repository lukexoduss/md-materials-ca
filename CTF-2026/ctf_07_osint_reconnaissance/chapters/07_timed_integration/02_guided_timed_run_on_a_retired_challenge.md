I'm picking a real retired challenge for the worked example from DownUnderCTF 2021's public OSINT set, then I'll run every command I quote against its files.

Read 2 files, searched the web, ran 4 commands

+1

![](/api/44dfa0f3-9fb0-4df3-8623-e9c8479419f8/files/83a3c646-a231-5549-b22c-f278582c0fd8/thumbnail)

![](/api/44dfa0f3-9fb0-4df3-8623-e9c8479419f8/files/d402358d-4d42-5d36-bc1e-4ad4b86fab45/thumbnail)

The challenge image is in hand and checked. I'm now reading independent sources for the bridge's span length, which appear to disagree.

Read 14 pages, searched the web, 2 failed

Eleanor Schonell Bridge Brisbane pylons

[Results from the web](https://support.claude.com/en/articles/13641943-visual-and-interactive-content)

![Image of Aerial view between structural pylons of the Eleanor Schonell ...](https://www.austockphoto.com.au/imgcache/uploads/photos/compressed/aerial-view-between-structural-pylons-of-the-eleanor-schonell-bridge-looking-at-the-brisba-austockphoto-000257062.jpg)

austockphoto.com.au

![Image of Aerial view between structural pylons of the Eleanor Schonell ...](https://www.austockphoto.com.au/imgcache/uploads/photos/compressed/aerial-view-between-structural-pylons-of-the-eleanor-schonell-bridge-looking-at-the-brisba-austockphoto-000257063.jpg)

austockphoto.com.au

![Eleanor Schonell Bridge | Brisbane Wiki | Fandom](https://static.wikia.nocookie.net/brisbaneqld/images/b/b3/Eleanor_Schonell_Bridge%2C_Brisbane2.jpg/revision/latest?cb=20210404091057)

+1brisbaneqld.fandom.com

ANZAC Bridge Sydney cable-stayed

[Results from the web](https://support.claude.com/en/articles/13641943-visual-and-interactive-content)

![Cable Stayed Bridge Australia at Frank Mauricio blog](https://4.bp.blogspot.com/_YGN3l86nWKw/TI2lZ7vJmRI/AAAAAAAAFqY/jyvZMNhn-ZE/s1600/Anzac+Bridge.JPG)

storage.googleapis.com

![Anzac Bridge Sydney – Australia's Longest Cable Stayed Bridge](https://www.freyssinet.com.au/wp-content/uploads/sites/30/2025/06/Main-cover-38.png)

freyssinet.com.au

![ANZAC Bridge: stay cable monitoring](https://www.sixense-group.com/wp-content/uploads/2020/12/anzac-bridge-australia.jpg)

sixense-group.com

Sources for the bridge and a second challenge (a railway station) are gathered. A last round of checks, then I'll write the unit.

Read 4 pages, searched the web, ran 2 commands

One more source check: the two obvious references for the railway station cite each other, so I'm looking for a separate one.

Read 2 pages, searched the web, 1 failed

## Guided timed run on a retired challenge

### Advance Organizer

**Goal.** Take one artifact and one question to a reported answer inside a timebox. Show two independent sources, a confidence level, and what would overturn the answer.

**What you already have**

- **ch07.it01:** a finding states the answer, two sources, confidence and an overturn condition.
- **ch01.it03:** every sub-question gets a time budget, a re-triage trigger and a required answer format.
- **ch02.it01:** search queries come from what you see in the artifact.
- **ch03.it03:** geolocation lists features, then eliminates candidates.
- **ch04.it03:** a shared attribute does not prove two things are the same.

**New here:** the full loop under one timebox, the mid-run re-triage decision, and logging a wrong hypothesis with the evidence that killed it.

**Use this when** a prompt asks for a specific fact and you have limited time.

**Terms**

| Term | Meaning |
| --- | --- |
| Flag | The exact string the challenge accepts |
| Scorer | Whatever checks your flag |
| Hypothesis | A guess that evidence could prove wrong |
| EXIF | Information stored inside an image file, such as camera time or GPS |
| Cable-stayed bridge | A deck held up by straight cables running directly to towers |
| Pylon | One of those towers |
| Main span | The longest stretch of deck between main supports (not the whole bridge length) |

**Scope and privacy.** Both challenges are retired (DownUnderCTF 2021, public archive). They ask about structures, and the names in the story are fiction. Do not look up challenge authors, photographers or bystanders. Under the Data Privacy Act (RA 10173), processing needs a lawful, proportionate purpose, and neither question needs personal information.

```mermaid
flowchart TD
    P["Plan: sub-questions, stop conditions, budgets"] --> C["Collect: one check for one sub-question"]
    C --> T{"Re-triage trigger fired?"}
    T -- "yes" --> R["Log what you drop and why, change method"]
    R --> C
    T -- "no" --> S{"Stop condition met?"}
    S -- "no" --> C
    S -- "yes" --> V{"Second source traced to a separate origin?"}
    V -- "no, or conflict" --> R
    V -- "yes" --> F["Report"]
    R -- "time is up" --> L["Report at lower confidence, name the gap"]
```

> [!question] Entry Prediction  
> The prompt gives a photo of a bridge and asks for its name and main span to the nearest metre. A teammate says: "Run the usual order: metadata, reverse image search, web search. Take the first span figure you see." Predict two places this fails.

> [!check]- Answer & Why
>
> 1. **The order ignores the question.** Metadata can answer "when" or "where" if it survives. It is unlikely to hold an engineering dimension. Run it as a short check, not a stage you must finish.
> 2. **The first figure may be contested.** Published dimensions can differ by source and by what was measured. One source gives you a number but no way to see the disagreement.

### Conceptual Why + Worked Example

**Why the loop works.** Planning turns a prompt into questions with visible end points. A budget stops one dead end from eating the run. A second source tests the answer along a different path. The report keeps what you know separate from what you submit.

**Challenge: "Get over it!"** (tagged easy). The prompt:

> "Bridget loves bridges, this one is her favourite." What is the name of it and the length of its main span to the nearest metre?

Flag format: `DUCTF{bridge_name-#m}`

**How to read this example.** It is a reconstruction. I saw the answer file and writeups while preparing it, so it is not a blind run. The budgets are planning estimates for a novice **[Inference]**, not measured times.

#### Plan (minutes 0–3)

| Stage | Window | Stop when | Stop and re-triage if |
| --- | --- | --- | --- |
| Plan | 0–3 | Two sub-questions written | You cannot say what an answer looks like |
| File check | 3–8 | You know whether the file gives a location or name | No usable field by minute 8 |
| SQ1: which bridge? | 8–18 | One candidate survives feature comparison | 5 minutes with no new elimination |
| SQ2: main span? | 18–30 | Two separate origins read | Sources conflict, or repeat each other |
| Report | 30–35 | Four report parts written | Minute 30 arrives: stop collecting |

#### Setup

**Bench note.** All output below is from **Ubuntu 24.04.5 LTS**, which is Debian-derived but is not Debian or Kali. This account's network settings refused the Debian image download. Versions used:

- git 2.43.0 (`1:2.43.0-1ubuntu7.4`)
- coreutils 9.4 (`9.4-3ubuntu6.3`)
- Python 3.13.18 and Pillow 13.0.0 (installed under `/usr/local`, not distro packages)

`exiftool` was not installed, so I did not use it. The Debian packages `git coreutils python3 python3-pil` should cover these steps, but that is untested. To allow installs, update your network settings; a new chat picks up the change.

Fetch only the two images. The same archive folders hold answer files and writeups, so do not browse them yet.

```bash
git clone -q --filter=blob:none --no-checkout https://github.com/DownUnderCTF/Challenges_2021_Public.git ductf && cd ductf
git sparse-checkout set --no-cone '/osint/get-over-it/challenge/get-over-it.jpg' '/osint/(back)-On-the-rails/challenge/image.png'
git checkout -q e29fbc5bed67550d6f85bc74c63a4712f764b34a
git rev-parse --short HEAD
find osint -type f | sort
```

Observed:

```text
e29fbc5
osint/(back)-On-the-rails/challenge/image.png
osint/get-over-it/challenge/get-over-it.jpg
```

#### Step 1: Cheap file check (minutes 3–8)

**Trigger:** you were handed an original-looking file. **Rejected for now:** hidden-data (steganography) tools, because nothing yet points to hidden content.

Same environment as above (coreutils 9.4, Python 3.13.18, Pillow 13.0.0):

```bash
sha256sum osint/get-over-it/challenge/get-over-it.jpg
cat > ../exif.py <<'EOF'
import sys
from PIL import Image
im = Image.open(sys.argv[1])
ex = im.getexif()
print("size:", im.size)
print("GPS entries:", len(ex.get_ifd(0x8825)))
print("DateTime tags:", [t for t in (306, 36867) if t in ex or t in ex.get_ifd(0x8769)])
c = ex.get(0x9C9C)  # XPComment, stored as UTF-16LE bytes
print("XPComment:", c.decode("utf-16-le").rstrip("\0") if c else None)
EOF
python3 -I ../exif.py osint/get-over-it/challenge/get-over-it.jpg
```

Observed:

```text
dd73ba4e269295be9f5aadeda4ff835ed49b03616b5e8c103bd9a88b4cc42b9f  osint/get-over-it/challenge/get-over-it.jpg
size: (2268, 4032)
GPS entries: 0
DateTime tags: []
XPComment: TRY HARDER!
```

The script is saved outside the downloaded folder, and `-I` stops Python loading code planted beside your files.

The archive's README lists a different hash (beginning `5F3936B6`) for this file. The cause is unknown. Log the mismatch and record the hash of what you actually analysed.

#### Mid-run re-triage: leave the file

`XPComment` is a free-text comment that anyone can edit. "TRY HARDER!" invites the hypothesis **"the answer is hidden inside the file."**

**Decision at minute 8:** park it. There is no GPS, no timestamp and no pointer to a payload, while the picture itself shows a distinctive structure. This does **not** prove the file hides nothing. It means that path has not earned more time.

#### Step 2: Identify the bridge (minutes 8–18)

**Features visible in the photo:**

- Two pylon positions, each a pair of tall, slender columns
- Straight cables running from the columns to the deck
- What looks like a curved canopy structure on the deck **[Inference]**
- A wide river with treed banks

**Queries:** `cable-stayed bridge Australia`, then a list of Australian cable-stayed bridges. The organiser's country only sets where to look first. It is not evidence.

| Candidate | Check | Result |
| --- | --- | --- |
| ANZAC Bridge, Sydney | 345 m main span, eight traffic lanes; compare pylon shape with the photo | The archived writeup's first candidate, which its author rejected |
| Kangaroo Point Bridge, Brisbane | Single mast; the photo has two pylon positions | Reject. It also opened in December 2024, after the challenge |
| Eleanor Schonell Bridge, Brisbane | Two towers, cable-stayed, over the Brisbane River; buses, walkers and cyclists only | Keep |

The writeup also records that its author's reverse image search failed.

**Your check:** open a reference photo of the surviving candidate, compare all four features, and capture it. I did not do that side-by-side comparison, so my identification stays **Inference** until the scorer step.

#### Step 3: Get the span, then try to break it (minutes 18–30)

| Source | Main span | Origin note |
| --- | --- | --- |
| [SYSTRA](https://www.systra.com/australia/project/eleanor-schonell-bridge/) (design consultant; [second page](https://www.systra.com/ibt/project/eleanor-schonell-bridge-brisbane-australia/)) | 183 m | Two pages, **one** origin |
| [Denton Corker Marshall](https://dentoncorkermarshall.com/projects/eleanor-schonell-bridge/) (architecture firm) | 185 m | Separate publisher, same project |
| [2006 Austroads conference paper, abstract](https://trid.trb.org/View/810548) | 184 m | Donnelly, Selby-Smith and O'Brien |
| [Structurae](https://structurae.net/en/structures/eleanor-schonell-bridge) (structures database) | 184.4 m | Cites a 2006 trade journal; its notes also mention a 114 m span |
| [Wikipedia](https://en.wikipedia.org/wiki/Eleanor_Schonell_Bridge) | Not stated | Gives a **deck** length of 185 m, a differently named quantity |

Two traps appear here:

- **A matching number for a different quantity is not corroboration.** Wikipedia's 185 m does not confirm a 185 m main span.
- **A shared number is the co-tenancy trap again.** A [list of Brisbane River bridges](https://en.wikipedia.org/wiki/Bridges_over_the_Brisbane_River) gives Kangaroo Point a 183 m main span too. Searching by the number can land on the wrong bridge.

#### The wrong hypothesis

> **H1:** "The paper says 184 and Structurae says 184.4. Two publishers agree, so the flag is 184."

Test it only after your answer is written. This checker stands in for the competition scoreboard. It reads the archived answer file without placing it in your folder (it needs network access).

Same environment (git 2.43.0, Python 3.13.18):

```bash
cat > ../submit.py <<'EOF'
import re, subprocess, sys
REV = "e29fbc5bed67550d6f85bc74c63a4712f764b34a"
folder, *guesses = sys.argv[1:]
ref = f"{REV}:osint/{folder}/challenge.yml"
yml = subprocess.run(["git", "show", ref], capture_output=True, text=True, check=True).stdout
accepted = {f.lower() for f in re.findall(r'content:\s*"([^"]+)"', yml)}
for guess in guesses:
    print(guess, "->", "ACCEPTED" if guess.lower() in accepted else "REJECTED")
EOF
python3 -I ../submit.py get-over-it 'DUCTF{Eleanor_Schonell_Bridge-184m}' 'DUCTF{Eleanor_Schonell_Bridge-183m}' 'DUCTF{Eleanor_Schonell_Bridge-185m}'
```

Observed:

```text
DUCTF{Eleanor_Schonell_Bridge-184m} -> REJECTED
DUCTF{Eleanor_Schonell_Bridge-183m} -> ACCEPTED
DUCTF{Eleanor_Schonell_Bridge-185m} -> ACCEPTED
```

**What this kills:** "184 is an accepted flag." **What it does not show:** that 184 m is physically wrong. The scorer reflects what the challenge accepts, not a survey of the bridge. Corroborating a fact and matching an answer format are separate steps.

#### Report (minutes 30–35)

Confidence criteria:

- **High:** two independent origins support exactly the claim, with no open conflict.
- **Moderate:** two or more origins support it, but independence or one check is unsettled.
- **Low:** the exact value rests on one origin, or origins disagree on it.

| Report part | Entry |
| --- | --- |
| Answer | Eleanor Schonell Bridge; submit `DUCTF{Eleanor_Schonell_Bridge-183m}` |
| Two sources | SYSTRA (183 m) and Denton Corker Marshall (185 m). Both support the bridge and a span near 184 m; they **disagree** on the integer |
| Confidence: name | Moderate until the photo comparison is captured |
| Confidence: span of 183–185 m | Moderate: sources may share one project document **[Inference]** |
| Confidence: exactly 183 m | Low: one origin. Chosen because the design consultant is closest to the dimension |
| Overturn | A design or as-built drawing dimensioning the main span outside 183–185 m, or settling a different integer; a reference photo whose pylons or deck do not match |

Portable ledger. Retrieval was about 05:00 PHT on 2026-12-05. I read the pages through a summarising fetch tool and saved **no captures**, so open and capture them yourself.

```markdown
| Claim | Source | Retrieved (PHT) | Capture | Status |
|---|---|---|---|---|
| Image analysed has SHA-256 dd73ba4e…2b9f | local file | 2026-12-05 | hash | Confirmed |
| README hash differs from file | archive README | 2026-12-05 | none | Confirmed |
| Main span 183 m | systra.com | 2026-12-05 05:00 | none | Unverified until captured |
| Main span 185 m | dentoncorkermarshall.com | 2026-12-05 05:00 | none | Unverified until captured |
| Photo shows Eleanor Schonell Bridge | feature match | 2026-12-05 | challenge image | Inference |
```

Run log:

| Decision point | Dropped | Evidence | Switched to |
| --- | --- | --- | --- |
| File check | "Answer is in the file" (parked, not disproved) | No GPS, time or pointer | Visible features |
| Candidate list | Kangaroo Point | Single mast | Two-tower candidate |
| Scorer | "184 is the flag" | `REJECTED` | Source closest to the design |

### Faded Example

**Challenge: "(back) On the rails"** (tagged easy). Same archive; you already fetched the image. Total budget: **25 minutes**.

> This text was sent shortly before we lost track of one of the suspects, with an image attached… "I might have ended up catching the wrong train again. Though I think I'm still in Australia this time… I managed to snap a picture before we went past this station… you have any ideas where I might be?"

The task is to name the station, with spaces replaced by underscores. An earlier challenge in this series establishes that the suspect is in **Victoria**; you may use that.

> [!question] Fill the blanks
>
| Stage | Help given | You supply |
| --- | --- | --- |
| Plan (0–3) | SQ1: which station? | Stop condition, plus a second sub-question that tests the match |
| File check (3–5) | Run `python3 -I ../exif.py 'osint/(back)-On-the-rails/challenge/image.png'` | Predicted output, and your decision after seeing it |
| Features (5–10) | Look at both platforms and above the track | Three discriminating features and two queries |
| Identify (10–18) | None | One wrong candidate and the evidence against it |
| Corroborate (18–22) | None | Two sources, each traced to its origin |
| Report (22–25) | None | Answer, confidence, overturn condition, re-triage trigger you used |

> [!check]- Answer & Why  
> **Plan.** Stop when one station matches the structures in the photo. SQ2: does a separately produced source show or describe the same features and condition?
>
> **File check** (observed; Python 3.13.18, Pillow 13.0.0, Ubuntu 24.04.5):
>
> 
>
```text
size: (1701, 843)
GPS entries: 0
DateTime tags: []
XPComment: None
```
>
> Leave metadata at once. The question must be answered from the scene.
>
> **Features.** A footbridge with stairs over the tracks; a graffitied building on an overgrown platform; overhead electric wiring. Example queries: `abandoned railway station Victoria footbridge` and `disused station graffiti signal box Melbourne`.
>
> **Wrong candidate.** "Dandenong", a nearby major station. A busy in-service station fits poorly with an overgrown platform **[Inference]**. After writing the report:
>
> 
>
```bash
python3 -I ../submit.py '(back)-On-the-rails' 'DUCTF{general_motors_station}' 'DUCTF{dandenong_station}'
```
>
> 
>
```text
DUCTF{general_motors_station} -> ACCEPTED
DUCTF{dandenong_station} -> REJECTED
```
>
> **Sources.**
>
> - [Victorian Railway Stations: General Motors](https://www.vicrailstations.com/Orbost/General_Motors/General_Motors.html) describes a disused footbridge and a former signal box.
> - [Wikipedia](https://en.wikipedia.org/wiki/General_Motors_railway_station) agrees, but **cites that same site**. Do not count the pair as two independent sources.
> - [Dandenong Star Journal, 2015](https://dandenong.starcommunity.com.au/news/2015-10-16/push-to-re-open-gm-station) calls the station disused and closed in July 2002. It supports the condition, not the visual match.
> - [VICSIG](https://vicsig.net/infrastructure/location/General-Motors) is a lead to open yourself. The site's rules blocked my fetch, so I have not read it.
>
> **Report.** General Motors station, Dandenong South. Confidence **moderate**: features agree with a text description, but I did not compare reference photos or establish a second independent visual source. **Overturn:** dated photos showing a different footbridge or building layout, or another closed station matching all three features better.

### Boundary Conditions & Failure Modes

| What breaks | What you see | What to do |
| --- | --- | --- |
| Tool order treated as fixed | Time spent on checks that cannot answer the question | Choose each check by sub-question. A "where was this taken" prompt with surviving GPS makes metadata a strong first move, still to be checked against the scene |
| Deadline arrives with one source | Pressure to call it confirmed | Submit if you wish, but report **low** confidence and name the missing source. Finishing on time does not create corroboration |
| Sources disagree | Several plausible integers | Report the range, then separately explain which value you submit |
| Planted or editable text | A comment that steers you | Treat it as a lead with a time cap |
| Writeups appear in search results | The answer arrives before your evidence | Note the exposure; do not count a writeup or answer key as a source; do not call the run blind |
| World changed since the challenge | New bridge, renovated or demolished station | Check dates and archived copies |
| Search drifts toward a person | Profiles, home addresses, private accounts | Stop. The question does not authorise it |

### Exit Check (Unassisted Problem & Transfer)

Allow 15 minutes. Both scenarios below are invented for practice; they are not real findings.

> [!question] Problem 1: minute 28 of 35  
> You need the opening year of a structure. Site A says one year and gives no source. Site B says the same year and links to A. An official-looking project page says a year later. What do you do now, and what do you report?

> [!check]- Answer & Why
>
> - **A and B are one origin**, because B depends on A. This is circular reporting.
> - **Re-triage immediately:** two minutes remain before collection stops. Check what each date means. "Construction completed", "ceremony" and "opened to traffic" can be different events.
> - **Report** both years, say which one you submit and why, and mark the exact year **low** confidence.
> - **Overturn:** a dated contemporaneous record of the event the question asks about.
>
> Majority voting would count a copy as a witness.

> [!question] Problem 2 (transfer): a Philippine project billboard  
> A fictional CTF gives a photo of a flood-control project billboard naming the fictional contractor "Halimbawa Builders", a project title, a peso figure and an engineer's name. It asks: **"What was the awarded contract amount?"**
>
> Write your sub-questions, a 25-minute budget, two sources, one re-triage trigger, one likely wrong hypothesis with the evidence that would kill it, an overturn condition and the privacy boundary.

> [!check]- Answer & Why  
> **Sub-questions and budget.** Plan (3 min); identify the exact project and procuring agency (7 min); find the awarded amount (7 min); corroborate (5 min); report (3 min).
>
> **Sources.**
>
> - The PhilGEPS (government procurement system) award record for that project.
> - A separately produced record, such as a Commission on Audit report that states the contract amount, if one covers it.
> - An agency post or news story copying the award notice is the same origin. SEC or DTI records can show that a business is registered, not what this contract was worth.
>
> **Re-triage trigger.** No matching record after 7 minutes: change from contractor name to project title, location, agency or year. Check name variants without assuming similar names mean the same entity.
>
> **Wrong hypothesis.** "The billboard figure is the awarded amount." It may be the **Approved Budget for the Contract** (the ceiling set before bidding) or another figure. An award record showing a different awarded amount for the same project kills it. This is the deck-length versus main-span trap.
>
> **Overturn.** A later official record correcting the award for the same project. A variation order (an approved change after award) may change the current contract value without changing the original award.
>
> **If no second source exists:** report one source, low or moderate confidence by your written criteria, and say what is missing.
>
> **Privacy.** The amount does not require the engineer's contact details, address, social accounts or family. Do not collect them, and mask unneeded personal details in shared captures. A public billboard does not remove RA 10173 limits.

### Retention Anchors

**Decision triggers**

- Budget spent with no new elimination → change method.
- File check yields nothing that bears on the question → go to visible features.
- Second source cites the first → find another origin.
- Sources disagree → check what each measured.
- Collection deadline reached → report the gap.

**Invariants**

- The question chooses the tools.
- Two links are not necessarily two sources.
- Confidence attaches to each claim, not to the whole run.
- The accepted flag and the best-supported fact are recorded separately.
- Every dropped hypothesis is logged with its evidence, and "parked" is not written as "disproved".

**Error traps**

- "I always start with these three tools."
- "Time is nearly up, so one source is enough."
- "The number matches, so it must be the same thing."
- "The scorer accepted it, so my reasoning was sound."

**Sources:** [DownUnderCTF 2021 public archive](https://github.com/DownUnderCTF/Challenges_2021_Public) · [ANZAC Bridge, NSW heritage record](https://apps.environment.nsw.gov.au/dpcheritageapp/ViewHeritageItemDetails.aspx?ID=4305018) · [ANZAC Bridge, Wikipedia](https://en.wikipedia.org/wiki/Anzac_Bridge) · [Kangaroo Point Green Bridge, Wikipedia](https://en.wikipedia.org/wiki/Kangaroo_Point_Green_Bridge). Bridge-span sources are linked in the Step 3 table, and station sources are inside the faded-example answer to avoid spoilers.
