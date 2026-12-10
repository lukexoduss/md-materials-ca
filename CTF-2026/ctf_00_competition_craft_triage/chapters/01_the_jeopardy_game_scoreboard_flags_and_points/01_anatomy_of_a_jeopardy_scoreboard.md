## Anatomy of a Jeopardy Scoreboard

**Novice timebox:** 3 minutes to read a full board, 5 minutes to find the rules that matter.  
**Stop and re-triage if:** the rules page is missing or unclear on flag format, attempt limits, or wrong-attempt penalties. Ask the organisers. Do not guess.

### Advance Organizer

In ch00.it04 you ran `file`, `strings` and `xxd | head` on a downloaded artifact. That only works if there is an artifact. A scoreboard row tells you before you download anything whether there is a file, a live service, both, or neither. It also tells you how many teams have already cleared it.

A board row has four fields: **category, points, solve count, first-solve time**. The challenge page adds a **delivery mode**. The rules page adds the **submission mechanics**. Later units use them like this:

- Points are the multiplier in EV = p × points.
- Solve count ÷ teams gives the base rate you start p from.
- Category and delivery feed the time estimate T_est.

Everything below comes from retired or open-source material I read in this session.

| Item | Version I used |
| --- | --- |
| Sandbox OS | Ubuntu 24.04.5 (not Debian/Kali). I used only `git`, `python3` and `grep`, so I expect the same on Kali. [Inference] |
| git / Python | 2.43.0 / 3.12.3 |
| PyYAML | version not recorded [Unverified] (`pip install pyyaml`) |
| Archived board | `dicegang/dicectf-2023-challenges` @ `938afcc` |
| CTFd source | 3.8.9 @ `2a917e9` |
| rCTF source | @ `debc13d` |

> [!question] Entry Prediction  
> DiceCTF 2023 (an online Jeopardy event run 3–5 February 2023) has 38 challenges. Before reading on, guess how many are delivered as **both** a downloadable file **and** a remote service: (a) fewer than 5, (b) about half, (c) most of them. [ctftime](https://ctftime.org/event/1838)

> [!check]- Answer & Why  
> (c). 25 of 38. Another 9 are attachment-only, 2 are remote-only, and 2 are neither. Authors ship the file so you can study it locally and the service so you can attack the live copy. I classified by whether each challenge's metadata has a `provide:` key (files) or an `expose:` key (service). That equals what players saw only if the keys match the published challenge page. [Inference]

### Chunked Structure & Dual Coding

**Group 1: the four board fields**

| Field | What it is | What it tells you | Where I verified it |
| --- | --- | --- | --- |
| Category | The organiser's label (here: web, crypto, pwn, misc, rev) | Which toolbox the author expects | Archive README, 38 rows, 5 labels |
| Points | An integer per challenge | The multiplier in EV. Why DiceCTF's values are uneven (1, 111, 117, 500) is ch01.it02 | Archive README |
| Solve count | Teams with a correct submission | A floor on how doable it is. Divide by teams for a base rate | Archive README; CTFd's challenge listing also returns `solves` |
| First-solve time | Timestamp of the earliest correct submission | An early first solve suggests a low barrier, a late one the opposite. [Inference] | **Absent from this archive.** CTFd stores a `date` on every submission. Whether its solves list exposes it: [Unverified] |

**Group 2: delivery modes**

| Mode | Recognise it by | DiceCTF 2023 example | First move |
| --- | --- | --- | --- |
| Attachment | A file, no host:port or link | `parallelism` (rev, 144 pts, 68 solves): `provide:` only | Run the ch00.it04 probes |
| Remote service | `nc host port` or a link, no file | `recursive-csp` (web, 115 pts, 178 solves): link plus admin bot | Nothing to fingerprint. Check the service is reachable |
| Both | File and service | `bop` (pwn, 117 pts, 159 solves): binary, Dockerfile and `nc` | Probe the file, then the service |
| Neither (edge case) | Text pointing off-platform | `welcome` (misc, 1 pt, 969 solves): the description says to read `#rules` on Discord | Read the rules. It *is* the challenge |

**Group 3: what happens to a submission.** Order matters because a refused submission is never compared.

```mermaid
flowchart LR
  A["Submit a string"] --> B{"Over the rate limit or attempt cap?"}
  B -- yes --> C["Refused, never compared (CTFd: HTTP 429; rCTF: badRateLimit)"]
  B -- no --> D{"Exact match with stored flag?"}
  D -- yes --> E["Correct"]
  D -- no --> F["Wrong, and it counts toward the limit"]
```

**Worked example: read the retired DiceCTF 2023 board (3 minutes)**

*Step 1. Fetch and read the board (about 1 minute).*

```bash
# Ubuntu 24.04.5 sandbox · git 2.43.0
git clone --depth 1 https://github.com/dicegang/dicectf-2023-challenges.git
cd dicectf-2023-challenges && git log -1 --format='%h %ad'
# observed: 938afcc Sun Feb 5 21:00:00 2023 +0000
```

Rows from the README (`sed -n 1,80p README.md`; the table is also published with category, points and solves columns): [github](https://www.github.com/dicegang/dicectf-2023-challenges)

```
| rev      | [parallelism](rev/parallelism)                   | 144    | 68     |
| pwn      | [bop](pwn/bop)                                   | 117    | 159    |
| web      | [recursive-csp](web/recursive-csp)               | 115    | 178    |
| misc     | [welcome](misc/welcome)                          | 1      | 969    |
```

The board has no first-solve column, so I note that field as missing rather than inventing it.

*Step 2. Classify delivery for all 38 rows (about 1 minute).* I rejected opening 38 folders by hand because the metadata keys are consistent.

```python
# Ubuntu 24.04.5 · Python 3.12.3 (stdlib only), run inside the repo
import re, glob
from collections import Counter
rows=[]
for l in open('README.md'):
    m=re.match(r'\|\s*(\w+)\s*\|\s*\[(.+?)\]\((.+?)\)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|',l)
    if m: rows.append(m.groups())
c=Counter()
for cat,name,path,pts,sol in rows:
    f=glob.glob(path+'/challenge.y*ml'); t=open(f[0]).read() if f else ''
    prov=bool(re.search(r'^provide:',t,re.M)); exp=bool(re.search(r'^expose:',t,re.M))
    c['both' if prov and exp else 'attachment' if prov else 'remote' if exp else 'neither']+=1
print(len(rows),"rows"); print(c)
# observed: 38 rows
# observed: Counter({'both': 25, 'attachment': 9, 'remote': 2, 'neither': 2})
```

*Step 3. Turn solve count into a starting probability (about 1 minute).* CTFtime lists **1041 teams** for this event. Its table ends at teams with 1 point, so that is probably "teams with at least one point", which makes base rates slightly high. [Inference] I snap the base rate to your coarse grid.

```python
# Ubuntu 24.04.5 · Python 3.12.3 (stdlib only); `rows` as built in Step 2
TEAMS=1041; GRID=[0.05,0.1,0.25,0.5,0.75]
def p0(s): b=s/TEAMS; return b, min(GRID,key=lambda g:abs(g-b))
# columns: name, category, points, solves, base rate, p0, EV0 = p0 × points
# observed (sorted by EV0):
# Provably Secure crypto 111 237 0.228 0.25 27.8
# disc-pwn        pwn    500   1 0.001 0.05 25.0
# bop             pwn    117 159 0.153  0.1 11.7
# recursive-csp   web    115 178 0.171  0.1 11.5
# codebox         web    202  30 0.029 0.05 10.1
# parallelism     rev    144  68 0.065 0.05  7.2
# time-travel     rev    139  76 0.073 0.05  7.0
# welcome         misc     1 969 0.931 0.75  0.8
# survey          misc     1 191 0.183 0.25  0.2
```

*Step 4. Scored decision.* Open **Provably Secure** first (EV0 27.8; file plus service). Then **bop** and **recursive-csp**, which are close at 11.7 and 11.5.

- **Skip disc-pwn.** Its base rate is 0.001 and the grid floor is 0.05, so EV0 = 25.0 overstates it about 50×. Treat any base rate far below the floor as "skip" for now. [Inference; refined in later units]
- **Read `welcome` for the rules, not for points.**
- **Caveat:** these are final snapshots. Live counts are partial and still moving.

**Faded example (you finish it)**

> [!question] Row `| web | recursive-csp | 115 | 178 |`, delivery = remote only. Give the base rate (÷ 1041), the nearest grid p0, EV0, and what you can do in the first 90 seconds.

> [!check]- Answer & Why  
> 178 ÷ 1041 ≈ 0.171, which is nearer 0.1 than 0.25, so p0 = 0.1 and EV0 = 0.1 × 115 = 11.5. The metadata has no `provide:`, so there is no file to fingerprint. Your first 90 seconds go to opening the link and confirming the service responds. It is an HTTP target, which is why you were taught requests, cookies and headers.

### Discriminative Contrast

| Twin A | Twin B | Telling them apart |
| --- | --- | --- |
| Wrong **format** | Wrong **flag** | On both platforms I read, these are the same outcome: a wrong answer that counts toward your limit. Neither has a separate format validator |
| **Rate limit** | **Attempt cap** | A rate limit is a window ("try again in N seconds"). An attempt cap is a per-challenge total that can lock you out |
| Flag the program **prints** | Flag the program **accepts** | `parallelism` is described as flag *checking*, so the flag is probably the input, not the output. [Inference from the challenge text] |
| Solve count | First-solve time | How many versus how early. Only the first was on this archived board |

**Verified submission rules (source read, not recalled):**

- **CTFd 3.8.9:** the default `incorrect_submissions_per_min` is 10. A submission is refused with HTTP 429 and "You're submitting flags too fast…" when you already have 10 recent wrong answers. The helper counts across all your challenges. A per-challenge `max_attempts` can lock you out, or use a 300 s timeout if the admin picked that mode.
- **rCTF:** `submit.js` allows 3 submissions per 10 seconds per user per challenge. It counts every submission, then checks length, then compares bytes. I could not confirm which platform DiceCTF 2023 ran. [Unverified]
- **Whitespace:** CTFd's challenge plugin strips the submission before comparing. I did not read every challenge type. rCTF's handler compared raw bytes.

**The failed path.** The hypothesis is "Submissions are unlimited, so I'll try variants (case, trailing space) until one sticks." The evidence below kills it. I read a retired flag from the archive and tested my own re-implementation of each platform's comparison. Only booleans are printed; the flag is not.

```python
# Ubuntu 24.04.5 · Python 3.12.3 · PyYAML (version not recorded), run inside the repo
import yaml
flag = yaml.safe_load(open('misc/welcome/challenge.yaml'))['flag']
ctfd_like = lambda s,p: len(s)==len(p.strip()) and s==p.strip()
rctf_like = lambda s,p: s.encode()==p.encode()
# observed:
# submitted variant  CTFd-like rCTF-like
# exact                   True      True
# trailing newline        True     False
# trailing space          True     False
# UPPERCASE              False     False
```

Exactly one string shape is accepted, and each wrong variant burns budget. A correct flag sent while you are rate-limited is never compared at all.

Archive evidence for the format: all 30 `flag*.txt` files I checked start with `dice{`, as do the 8 inline `flag:` values.

**Pre-flight check before every submit:**

- the prefix is right
- the closing `}` is there
- no trailing whitespace from copy-paste
- the case is as given

**When the rules page is vague.** Wording varies across events:

- One events page gives one capitalised prefix but says some flags use lowercase. [ctfd](https://bluehens.ctfd.io/rules)
- Another says prompts will state the expected format when it differs. [ctfd](https://cybher.ctfd.io/rules)
- A third rate-limits attempts per 5-minute window. [carolinacon](https://trivia.carolinacon.org/how-to-use-ctfd)

I read these as search snippets only, and I did not check whether those events are still running. I could not retrieve DiceCTF 2023's own rules page, which is exactly the "page missing" stop condition. Stop and ask organisers.

### Exit Check (Retrieval & Discrimination)

> [!question] Production: for `| rev | time-travel | 139 | 76 |` (attachment only), name the delivery mode and the first probe. Name one board field you cannot fill from this archive.

> [!check]- Answer & Why  
> Attachment: `provide:` lists `handout/time_travel` and `handout/input.bin`, with no `expose:`. Run `file`, `strings` and `xxd | head` from ch00.it04. First-solve time cannot be filled because the archive has no such column.

> [!question] Discrimination: you paste a correct flag with a trailing newline. What happens on a CTFd-like platform versus an rCTF-like platform?

> [!check]- Answer & Why  
> CTFd-like: accepted, because the submission is stripped. rCTF-like: rejected as a wrong answer, because the length differs and it still counts toward your limit. Strip whitespace yourself every time.

> [!question] On default CTFd you have 10 wrong answers in the last minute. Your 11th submission is the true flag. What happens?

> [!check]- Answer & Why  
> It is refused with HTTP 429 and "Try again in N seconds", and it is never compared. The cost is waiting out the window, not a lost flag. Guess-spamming is what put you there.

> [!question] The rules page shows a capitalised prefix but says some flags are lowercase. Your candidate is lowercase. What do you do, and what is the timebox?

> [!check]- Answer & Why  
> Ask the organisers. Do not guess, because each guess counts toward the limit and the penalty policy is unknown. Spend no more than 5 minutes on the rules page. If it is still ambiguous, ask and move to a different challenge.

### Retention Anchors

- Row = **category · points · solve count · first-solve time**. Delivery and rules come from other pages.
- Delivery = **file / service / both / neither**. Read it before you open any tool.
- A submission is **gated, then compared**. Refused means never checked.
- Wrong format = wrong flag = **a burned attempt**.
- Contrast pairs: rate limit versus attempt cap; flag printed versus flag accepted; solve count versus first-solve time.
- Board read: **3 minutes**. Rules page: **5 minutes**. Ambiguous means ask.
- Decision from this unit: points × (solves ÷ teams, snapped to grid) gives EV0. A base rate far below the grid floor means skip.