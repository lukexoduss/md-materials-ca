## Bucketing 25 Statements in Ten Minutes

### Advance Organizer

**Goal.** Take 25 unseen statements, produce a labelled bucket table in 10 minutes, then score it against the published solve counts and name what misled you. Starting order comes in the next unit.

**Use it when** an event has just opened, solve counts are still near zero, and you have only statements and files.

**Refreshers**

- **Triage calculator (ch00.it03):** a Python script turns estimates into comparable numbers.
- **Classifying under ambiguity (ch02.it04):** give a primary and secondary category, plus a confidence tag (sure, likely, guess).
- **Fit and buckets (ch03.it03):** team fit scales the rate; A is quick win, B core, C long shot, D skip.

**New ideas**

- **Two-pass bucketing:** label everything fast, then revisit only the doubtful items.
- **First-impression anchoring:** your first judgement pulls later ones toward it, so corrections tend to be too small.
- **Retired-event check:** compare your buckets with how many teams actually solved each challenge.

**Time for a novice:** about 45 minutes (15 reading, 8 faded example, 10 exit table, 12 scoring and review).

> [!question] Entry Prediction  
> A fixed cue rule buckets 25 retired challenges using only what is visible in each statement and file list. How many land in the exactly right bucket? How many would a random shuffle of the same labels get?

> [!check]- Answer & Why  
> **8 of 25, against 7.6 for a random shuffle.** Within one bucket it did better: 22 against 19.2. A first pass carries some information, but far less than it feels like while you are doing it.

### Conceptual Why + Worked Example

**Why two passes.** Spending equal time on all 25 wastes time on obvious items. A fast pass covers the whole board; the second pass spends the remaining time where a cheap look could change a label.

```mermaid
flowchart TD
    S[25 statements] --> F["Pass 1: category, p, bucket, tag<br/>about 14 s each"]
    F --> Q{Over 6 minutes?}
    Q -- yes --> Z[Freeze the rest as C]
    Q -- no --> P["Pass 2: guesses only<br/>one cheap probe, move at most one step"]
    Z --> V[Save table]
    P --> V
    V --> R[Reveal solve counts]
    R --> M[Score and name 3 largest misses]
```

**Working values.** At hour 0, I assume every challenge is worth the same nominal 100 points.

$$
\text{rate} = \frac{p \times 100}{T_{est}}\ \text{points per minute}
$$

| p | T_est (min) | rate | bucket (threshold) |
| --- | --- | --- | --- |
| 0.75 | 30 | 2.50 | A (≥ 1.5) |
| 0.5 | 60 | 0.83 | B (≥ 0.5) |
| 0.25 | 120 | 0.21 | C (≥ 0.15) |
| 0.1 or 0.05 | 240 | 0.04 or 0.02 | D (< 0.15) |

If your ch03 time steps or thresholds differ, use yours. Because T_est is tied to p here, choosing p fixes the bucket, which is what makes 14 seconds per item possible.

#### The artifact

[DownUnderCTF 2024's public archive](https://github.com/DownUnderCTF/Challenges_2024_Public) has statements, files and solve counts. The event started Fri, 05 July 2024, 09:30 UTC and ended Sun, 07 July. I removed the two free-flag items (`discord`, `survey`) and shuffled the other 64 in a fixed way into sets **W** (worked, 25), **X** (exit, 25) and **F** (faded, 5). [ctftime](https://ctftime.org/event/2284/)

⚠️ **Spoilers:** until your table is saved, do not open the repo's `README.md`, any `solve/` or `src/` folder, or any `ctfcli.yaml` (it contains the flag).

**Environment for every command below:** Ubuntu 24.04.5 LTS, git 2.43.0, Python 3.13.18, PyYAML 6.0.3, file 5.45. This is **not** Debian or Kali, because I could not pull a Debian image. On those, `sudo apt install git python3-yaml file` should provide the tools [Unverified].

Save this as `tri.py`, **outside** the cloned folder. You only need to run it, not write it.

```python
#!/usr/bin/env python3
"""tri.py {show|fast|second|score} REPO SET [TABLE.csv]   SET is W, X or F."""
import csv, hashlib, pathlib, re, sys, yaml

GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
MINUTES = {0.75: 30, 0.5: 60, 0.25: 120, 0.1: 240, 0.05: 240}
FIELDS = ["id", "bucket", "p", "minutes", "cues"]

def bucket(p):
    rate = p * 100 / MINUTES[p]          # 100 = assumed equal points at hour 0
    return "A" if rate >= 1.5 else "B" if rate >= 0.5 else "C" if rate >= 0.15 else "D"

cmd, repo, which = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
ids = [str(p.parent.relative_to(repo)) for p in repo.glob("*/*/ctfcli.yaml")]
ids = sorted((i for i in ids if i not in {"misc/discord", "misc/survey"}),  # free flags
             key=lambda i: hashlib.sha256(i.encode()).hexdigest())          # fixed shuffle
ids = ids[{"W": slice(0, 25), "X": slice(25, 50), "F": slice(50, 55)}[which]]
ids = {f"{which}{n:02d}": c for n, c in enumerate(ids, 1)}

def meta(cid):                           # never returns flags or tags
    y = yaml.safe_load((repo / cid / "ctfcli.yaml").read_text())
    files = [repo / cid / f for f in (y.get("files") or [])]
    kb = sum(f.stat().st_size for f in files if f.is_file()) / 1024
    text = " ".join(l.strip() for l in str(y.get("description", "")).splitlines()
                    if l.strip() and not l.strip().startswith("Author"))
    return [f.name for f in files], kb, bool(y.get("connection_info")), text

def emit(rows):
    w = csv.DictWriter(sys.stdout, FIELDS, lineterminator="\n")
    w.writeheader(); w.writerows(rows)

if cmd == "show":
    for i, cid in ids.items():
        names, kb, remote, text = meta(cid)
        print(f"{i} | {cid} | {'remote' if remote else 'no-remote'} | {int(kb)} KB | "
              f"{','.join(names) or '-'}\n    {text[:160]}")

elif cmd == "fast":                      # statement-visible cues only
    rows = []
    for i, cid in ids.items():
        names, kb, remote, _ = meta(cid)
        folder, step, cues = cid.split("/")[0], 2, []        # start at p = 0.25
        if folder == "beginner":          step += 2; cues.append("beginner+2")
        if 0 < kb < 100:                  step += 1; cues.append("small+1")
        if remote and not names:          step -= 1; cues.append("blackbox-1")
        if folder in ("pwn", "hardware"): step -= 1; cues.append("specialist-1")
        if kb > 10240:                    step -= 1; cues.append("huge-1")
        p = GRID[max(0, min(4, step))]
        rows.append(dict(id=i, bucket=bucket(p), p=p, minutes=MINUTES[p],
                         cues=" ".join(cues) or "none"))
    emit(rows)

elif cmd == "second":                    # revisit only the no-cue guesses
    rows = list(csv.DictReader(open(sys.argv[4])))
    for r in rows:
        if r["cues"] != "none":
            continue
        cid = ids[r["id"]]
        names, _, remote, text = meta(cid)
        one_evidence = (len(names) == 1 and not remote and
                        names[0].lower().endswith((".pcap", ".jpg", ".jpeg", ".png")))
        osint_text = cid.startswith("osint/") and not names and not remote
        seen = " ".join(names) + " " + text
        p = 0.5 if one_evidence or osint_text else \
            0.1 if ".so" in seen or ".dylib" in seen else None
        if p:
            r.update(bucket=bucket(p), p=p, minutes=MINUTES[p], cues="second-pass")
    emit(rows)

elif cmd == "score":                     # run only after your table is saved
    solves = {}
    for line in (repo / "README.md").read_text().splitlines():
        m = re.match(r"\|\s*\[.+?\]\(\./(.+?)\)\s*\|.*\|\s*(\d+)\s*\|\s*$", line)
        if m:
            solves[m[1].rstrip("/")] = int(m[2])
    mine = {r["id"]: r["bucket"].strip().upper() for r in csv.DictReader(open(sys.argv[4]))}
    assert sorted(mine) == sorted(ids), "table must list every id exactly once"
    # Actual tiers reuse YOUR bucket sizes: 6 A of yours -> 6 most-solved are actual A.
    tiers = sorted(mine.values())
    ranked = sorted(ids, key=lambda i: -solves[ids[i]])
    actual = dict(zip(ranked, tiers))
    gap = {i: abs("ABCD".index(mine[i]) - "ABCD".index(actual[i])) for i in ids}
    n, size = len(ids), [tiers.count(b) for b in "ABCD"]
    chance0 = sum(s * s for s in size) / n
    chance1 = sum(size[a] * size[b] for a in range(4) for b in range(4) if abs(a-b) <= 1) / n
    print(f"bucket sizes A/B/C/D: {size}")
    print(f"exact:      {sum(g == 0 for g in gap.values())}/{n}  (random shuffle: {chance0:.1f})")
    print(f"within one: {sum(g <= 1 for g in gap.values())}/{n}  (random shuffle: {chance1:.1f})")
    # Largest miss = most tiers apart; ties broken by distance in rank order.
    order = {i: k for k, i in enumerate(sorted(ids, key=lambda i: mine[i]))}
    rank = {i: k for k, i in enumerate(ranked)}
    worst = sorted(ids, key=lambda i: (-gap[i], -abs(order[i] - rank[i])))
    print("id  mine actual solves  frac  challenge")
    for i in worst[:3]:
        s = solves[ids[i]]
        print(f"{i}    {mine[i]}     {actual[i]}   {s:5d} {s/1515:.3f}  {ids[i]}")
```

#### Run it

```bash
git clone -q https://github.com/DownUnderCTF/Challenges_2024_Public duc
git -C duc checkout -q f2797a33d8f5851508f37e854afceedf85eee8a3
python3 -I tri.py show duc W                 # the 25 statements
python3 -I tri.py fast duc W > mine_W.csv    # pass 1
python3 -I tri.py second duc W mine_W.csv > final_W.csv
```

First three entries observed from `show`:

```text
W01 | beginner/zoo-feedback-form | remote | 3 KB | zoo-feedback-form.zip
    The zoo wants your feedback! Simply fill in the form, and send away, we'll handle it from there!
W02 | misc/wackyrecipe | no-remote | 4 KB | recipe.txt
    Our Cyber Chef has been creating some wacky recipes recently, though he has been rather protective of his secret ingredients. Use this Chicken Parmi recipe and 
W03 | hardware/crash-landing | no-remote | 6 KB | crash_landing.bin
    Our little kiwi is trying to fly!
```

**Disclosure.** This is a scripted stand-in for a person's judgement. I had seen the repo's solve tables before writing the first-pass rule. I wrote the second-pass rule after seeing W's first score. Treat W's numbers as a demonstration of mechanics, not proof the rules are good.

#### The annotated table

"beg/web" means primary beginner, secondary web. A dash means the label did not change.

| id | challenge | category | pass 1 | why | pass 2 | solves |
| --- | --- | --- | --- | --- | --- | --- |
| W01 | zoo-feedback-form | beg/web | A | beginner, small | - | 693 |
| W02 | wackyrecipe | misc | B | small | - | 152 |
| W03 | crash-landing | hardware | C | small, specialist | - | 12 |
| W04 | vector-overflow | beg/pwn | A | beginner, small | - | 239 |
| W05 | average-assembly-assignment | rev | B | small | - | 13 |
| W06 | three-line-crypto | crypto | B | small | - | 44 |
| W07 | kyber-decryption-oracle | crypto | C | no cue | D: ships `.so` | 1 |
| W08 | lostinmemory | forensics | C | no cue | - | 42 |
| W09 | jmp-flag | rev | B | small | - | 71 |
| W10 | waifu | web | D | huge | - | 20 |
| W11 | i-see | hardware | D | specialist | - | 61 |
| W12 | yawa | beg/pwn | A | beginner | - | 184 |
| W13 | adorable-encrypted-animal | rev | C | no cue | D: `.dylib` | 3 |
| W14 | sunzi-perfect-math-class | beg/crypto | B | beginner, black box | - | 801 |
| W15 | number-mashing | beg/rev | A | beginner, small | - | 299 |
| W16 | hah-got-em | web | B | small | - | 173 |
| W17 | sniffy | web | C | no cue | - | 58 |
| W18 | wsvpn | misc | B | small | - | 23 |
| W19 | marketing | osint | C | no cue | B: text-only OSINT | 187 |
| W20 | badpolicies | forensics | B | small | - | 386 |
| W21 | cityviews | osint | C | no cue | B: one image | 631 |
| W22 | babys-first-forensics | forensics | C | no cue | B: one pcap | 920 |
| W23 | sssshhhh | beg/rev | A | beginner | - | 81 |
| W24 | decrypt-then-eval | crypto | B | small | - | 197 |
| W25 | back-to-the-jungle | osint | C | no cue | B: text-only OSINT | 460 |

**Rejected alternatives**

- **Sort by points:** under the equal-value assumption, points cannot separate anything at hour 0.
- **Read every file before labelling:** it breaks the 10-minute limit.
- **Revisit all 25:** that is a second full pass, not outlier adjustment.

#### Score it

```bash
python3 -I tri.py score duc W mine_W.csv
```

Observed:

```text
bucket sizes A/B/C/D: [5, 9, 9, 2]
exact:      8/25  (random shuffle: 7.6)
within one: 22/25  (random shuffle: 19.2)
id  mine actual solves  frac  challenge
W22    C     A     920 0.607  forensics/babys-first-forensics
W25    C     A     460 0.304  osint/back-to-the-jungle
W21    C     A     631 0.417  osint/cityviews
```

After pass 2 (`score duc W final_W.csv`): **11/25 exact** (shuffle 8.8) and **23/25 within one** (shuffle 18.0).

**Which signal misled?** All three pass-1 misses had *no cue*, so they sat at the default 0.25. "I noticed nothing" was treated as "medium-hard". [Inference] A title like "Baby's First Forensics" was a visible cue that the rule ignored.

**The denominator.** The `frac` column divides by 1515, the teams "that solved at least one challenge". Another team's recap reports 2132 teams, so state which count you use. [github](https://github.com/rstacks/DownUnderCTF2024-writeup)[ardemium](https://ardemium.nl/posts/ctf/2024/downunderctf/postevent/)

**Team fit comes after scoring.** Solve counts describe the whole field, so compare them with your buckets *without* fit. Then multiply rate by fit for your team's table. With an assumed hardware fit of 0.5, W03 goes from 0.21 (C) to 0.10 (D).

#### The failed path

**Wrong hypothesis:** "W23 `sssshhhh` sits in beginner and reads like a friendly story, so it is a quick win."

```bash
file -bL duc/beginner/sssshhhh/publish/server
stat -Lc %s duc/beginner/sssshhhh/publish/server
```

```text
ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, Go BuildID=5DHiw-uVqt9-bLaMwzf9/GvveOb53z0hFnP1V7yBN/rPDclINOAfnhZ6BNmxUs/7v92hxyWD-SzIPOrtMWE, with debug_info, not stripped
6899934
```

- **Evidence during triage:** a 6.9 MB statically linked Go program (its libraries are packed inside) is a lot to search. By comparison, `yawa` is 17,656 bytes and ships its C source.
- **Evidence afterwards:** 81 solves, against 184 for `yawa` and 197 for `decrypt-then-eval`, which is outside the beginner folder.
- **Misconception corrected:** a first impression is not a reliable estimate. A folder name and a story anchor you before you have looked at the artifact.

### Faded Example

Set F, already bucketed by the pass-1 rule. Bucket sizes are A 0, B 1, C 3, D 1.

| id | challenge | mine | cue | solves | actual tier | gap |
| --- | --- | --- | --- | --- | --- | --- |
| F01 | hardware/sounds-nice | C | small, specialist | 125 | ___ | ___ |
| F02 | pwn/pac-shell | D | specialist | 55 | ___ | ___ |
| F03 | rev/ternary-brained | C | no cue | 15 | ___ | ___ |
| F04 | forensics/samiam | C | no cue | 545 | ___ | ___ |
| F05 | web/co2 | B | small | 289 | ___ | ___ |

> [!question] Fill the gaps (8 minutes)
>
> 1. Rank by solves and assign actual tiers using the same bucket sizes.
> 2. Count exact and within-one.
> 3. Name the three largest misses and the signal behind each.
> 4. Is this table useless?

> [!check]- Answer & Why  
> **Ranking:** F04, F05, F01, F02, F03. Actual tiers in that order: B, C, C, C, D.
>
| id | actual | gap |
| --- | --- | --- |
| F01 | C | 0 |
| F02 | C | 1 |
| F03 | D | 1 |
| F04 | B | 1 |
| F05 | C | 1 |
>
> **Score:** 1/5 exact (shuffle 2.2); 5/5 within one (shuffle 4.6).
>
> **Misses:** all gaps tie at 1. The script's tie-break lists F04 (no cue, rated too hard), F03 (no cue, rated too easy) and F02 (specialist penalty, rated too hard). F05 ties with F02 on the tie-break.
>
> **Useless?** No, but it is weak evidence. Exact agreement is below chance and five items are too few to judge a rule. What you can use is a hypothesis to test: "no cue" errs in both directions, so those items deserve the second pass.

### Boundary Conditions & Failure Modes

| Situation | What goes wrong | What to do |
| --- | --- | --- |
| Pass 1 exceeds 6 minutes | The tail gets no attention | **Stop and re-triage:** freeze the rest as C and move on |
| Fewer than about 12 items done at 3 minutes | You are reading too deeply | Read statement, file names and delivery mode only |
| One set scored | The result is noisy: the same pass-1 rule got 8/25 on W and 12/25 on X | Track several events before changing a rule |
| Bucket sizes change between passes | Actual tiers shift. W05 stayed B, but its gap grew from 1 to 2 | Report sizes and the shuffle baseline with each score |
| Rule tuned after seeing solves | The gain is fitted to those answers | Freeze the rule, then test on fresh items |
| Solve counts read as difficulty for you | They measure the whole field | Apply team fit separately |
| Remote service is offline | You cannot probe it | Triage from the statement and files, and tag it guess |

**If your buckets differ from the solve counts, they were still useful.** Each large miss points to a specific cue you can test. A table that beats the shuffle baseline also contains information, even with many wrong labels.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted: set X  
> Run `python3 -I tri.py show duc X`. Do not run `fast` or `second`. If you have studied this event before, use 25 statements from another retired event with published solve counts.
>
> 1. Start a 10-minute clock: pass 1 in 6 minutes, pass 2 in 4.
> 2. Save `mine_X.csv` with columns `id,bucket,category,tag,cue`.
> 3. Run `python3 -I tri.py score duc X mine_X.csv`.
> 4. Write one line per miss: **id, my bucket, actual tier, signal that misled me, what I will check next time**.
>
> **Scored decision (this unit's pass mark):** finished within 10 minutes, within-one above your own shuffle baseline, and all three misses have a named signal. Record **PASS** or **REPEAT**, plus minutes taken.

> [!check]- Answer & Why  
> There is no single correct table. This is the frozen script's result for comparison.
>
| Run | exact (shuffle) | within one (shuffle) |
| --- | --- | --- |
| Pass 1 | 12/25 (6.6) | 22/25 (16.4) |
| Pass 2 | 13/25 (6.8) | 23/25 (16.1) |
>
> **Script's pass-2 buckets, with solves:**
>
> - **A:** X01 582, X03 1081, X16 993, X17 275
> - **B:** X02 113, X04 59, X08 1, X09 34, X11 7, X13 17, X18 148, X20 60, X21 851
> - **C:** X06 81, X07 95, X10 6, X14 117, X15 19
> - **D:** X05 0, X12 3, X19 4, X22 2, X23 15, X24 1, X25 505
>
> **Largest misses and why**
>
> - **X25 `bridget-lives`, D but actual B:** the "huge" penalty fired on a 10 MB image. [Inference] For a find-the-location photo, file size says little about difficulty.
> - **X08 `pkijs-eq`, B but actual D (1 solve):** the "small file" bonus. A small download can still hide a very hard bug.
> - **X21 `offtheramp`, B but actual A:** pass 2 may move only one step, so the first label still held it back. This is anchoring built into the rule.
>
> Pass 2 changed only one item on X. Its larger gain on W should not be expected elsewhere.

> [!question] Transfer: a different table  
> The Akasec CTF 2024 archive lists author difficulty and solves. Examples: `sperm_rev` (Easy) 460, `Flag Checker` (Easy) 42, `Bytecode` (Hard) 12, `Alien Ciruit` (Medium) 2. A teammate says: "Easy means A, Medium means B, Hard means C." No team total is given in the rows you have.  
> [github](https://github.com/Akasec-1337/Akasec-CTF-2024)  
> Which parts of your check still work, and what do you tell the teammate?

> [!check]- Answer & Why
>
> - **Rank comparison still works,** because it needs only solve counts within one event.
> - **Solve fraction does not,** until you find a team total. Do not borrow DownUnderCTF's 1515.
> - **Author difficulty is a cue, not a bucket.** Two "Easy" items differ by more than tenfold (460 and 42), and a "Medium" (2) has fewer solves than a "Hard" (12).
> - **Keep the limit in view:** four hand-picked rows show that the shortcut can fail, not how often it fails.

### Retention Anchors

**Decision triggers**

- Board just opened → pass 1 on every item before probing any.
- No cue behind a label → tag it **guess** and revisit it.
- Story or folder name made it feel easy → check size, file type and whether source is present.
- Six minutes gone → freeze the rest as C.

**Invariants**

- Save the table before revealing solves.
- Compare with a shuffle baseline of the same bucket sizes.
- Score the field estimate first; apply team fit afterwards.

**Error traps**

- "It felt easy" is an anchor, not evidence.
- "No cue" does not mean "medium".
- A miss is a lead to a bad signal, not proof the table was worthless.
- A rule that improves on the data used to write it has not been tested.

Sources:

- [DownUnderCTF 2024 public archive](https://github.com/DownUnderCTF/Challenges_2024_Public), commit `f2797a3`: statements, files and solve counts, read from a local clone.