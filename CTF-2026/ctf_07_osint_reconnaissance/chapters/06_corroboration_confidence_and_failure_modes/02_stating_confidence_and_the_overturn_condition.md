## Stating confidence and the overturn condition

### Advance Organizer

**Goal.** For one claim, write down (1) a confidence label of low, moderate or high, with the criteria it met, and (2) one observation that would lower it. You do this inside a timebox.

**Where this fits.** You run this after you have a candidate answer and at least one source, and before you commit the answer. It applies to coordinates, registry facts, and "who or what is behind this" claims alike.

**Quick refreshers.**

- *Independent source (ch06.it01):* a source with its own collection path to the fact. If you trace two sources back and they share an origin, they count as one.
- *Competing hypotheses and the overturn condition (ch01.it02):* the answers you must rule out, and the observation that would change your mind.

**Three new terms, defined now.**

- **Ordinal confidence.** Ordered labels (low < moderate < high) with *no numbers between them*. You do not write "80%". Each label has written criteria, so two people applying the same criteria to the same ledger get the same label.
- **Source reliability vs. information credibility.** *Reliability* rates the source's kind and track record. *Credibility* rates this specific piece of information. A reliable source can carry a wrong item, and a shaky source can carry a right one, so you rate them separately.
- **Overturn condition as a testable observation.** A sentence that names where you would look, what you would see, and the label you would drop to.

**Timebox for a novice:** about 15 minutes per claim (breakdown in the Worked Example).

> [!question] Entry Prediction  
> Two solvers both answer "the photo was taken in Budapest."
>
> - **Solver A** has one reverse-image result. It feels certain.
> - **Solver B** has an image-search lead and a map-imagery match, and feels unsure about both.
>
> Who should write the higher confidence label, and what would you check to decide?
>
> > [!check]- Answer & Why  
> > **Solver B**, provided the two sources have different origins. The label is computed from the structure of the evidence: how many distinct collection paths there are, whether they separate the competing answers, and whether any is contradicted. It is not computed from how sure the solver feels. Solver A's single path is the naive step that fails: a strong feeling replaces a check. The check is to trace each source to its origin and count the distinct origins.

### Conceptual Why + Worked Example

#### Why the label cannot be a feeling

Feeling is private and cannot be audited. Evidence structure can. Your reader (a teammate, a judge, you in an hour) needs the *reasons* for the label. High does not mean certain. It means that being wrong would require several independent things to have failed at once, and the overturn condition says what that failure would look like.

#### The written rubric

| Label | All of these must hold |
| --- | --- |
| **low** | Anything weaker: one origin that is not diagnostic, origins that are not independent, a source contradicted and unresolved, or reliability untested. |
| **moderate** | Either two or more independent origins that agree but are *not shown* to be diagnostic, or one origin that *is* diagnostic with reliability at least mixed. Nothing contradicted. |
| **high** | Two or more independent origins, and a recorded feature that separates the competing hypotheses (diagnostic evidence). Credibility is corroborated, the weakest source is at least mixed, and the status is Confirmed. |

**Reliability scale:** *proven* (a known production path and a track record for this kind of question), *mixed* (made by interested or anonymous parties, or editable), *untested*.  
**Credibility scale:** *corroborated*, *uncorroborated*, *contradicted*.

Confidence attaches to **a claim at a stated precision**. "Budapest" and "within 111 m of these coordinates" are different claims and can carry different labels.

```mermaid
flowchart TD
  A["Claim plus stated precision"] --> B["List each source used"]
  B --> C["Trace each source to its origin"]
  C --> D{"Distinct origins?"}
  D -->|"0 or 1"| E["low; moderate only if that one source is diagnostic and not untested"]
  D -->|"2 or more"| F{"Do the sources separate the competing hypothesis?"}
  F -->|"No, only consistent"| G["moderate"]
  F -->|"Yes, feature recorded"| H["high, if none contradicted"]
  E --> I["Write overturn: If observation, then lower label"]
  G --> I
  H --> I
```

#### Worked example: HSCTF 8 `geographic-mapping-2`, picture 3

**Artifact.** This is a retired challenge, archived with a public writeup at `https://ctftime.org/writeup/29025`. The challenge files are `picture2_1.png`, `picture2_2.png` and `picture2_3.png`. I am working from the writeup's description. I have not reproduced the image, and the writeup says picture 3 carries a lot of visible text. The writeup reports that searching the two text strings "Ruta 40" and "Cervesa Alpha" surfaced a TripAdvisor listing for the restaurant, and that Street View was then used to validate the location, giving 42.569,1.489. [ctftime](https://ctftime.org/writeup/29025)

**Step 1: Read the prompt for the answer it wants (2 min).** The challenge asks for coordinates to three decimals and notes that this is a range of roughly 111 meters. So the claim is: *"Picture 3 was taken at 42.569,1.489, ±~111 m."* The label will attach to that precision. [ctftime](https://ctftime.org/writeup/29025)

**Step 2: Choose the first method from the artifact (decision).** The artifact has readable text. Text gives you an exact string to search. The alternative, reverse-image search (what picture 1 needed), returns *look-alikes*, which are weaker because similarity is not identity. I reject it here as the first move because a quoted-phrase query is a sharper hypothesis test: a hit that matches both strings is far more specific than a hit that merely looks alike.

**Step 3: List sources and rate them (3 min).**

| Id | Source | Origin (who produced the fact) | Reliability | Credibility of this item |
| --- | --- | --- | --- | --- |
| S1 | The challenge photo | The challenge author | n/a | It supplied the selectors and cannot corroborate its own location. |
| S2 | TripAdvisor listing | Business- and user-submitted listing data | mixed | uncorroborated until S3 |
| S3 | Street View frame at the coordinate | A camera capture, an unrelated collection path | mixed (for the pair, weakest is S2) | corroborates S2 if it matches |

**Step 4: Apply the independence test (2 min).** Trace S2 and S3 to their origins. S2 comes from listing submissions and S3 from a camera capture, so they have **two distinct origins**. S1 is the subject being located, not a source about itself.

**Step 5: Check whether the pair is diagnostic (3 min).** The competing hypothesis is a *different venue with a similar name*. Street View separates the two hypotheses **only if** you match something other than the name: shopfront shape, neighbouring signs, street layout. The writeup says Street View was used to validate but does not say what matched. So from the writeup alone, `diag = no`.

**Step 6: Rate and write the overturn condition (3 min).** Two independent origins, not shown diagnostic, nothing contradicted: **moderate**. The overturn condition is *"If the Street View frame at that coordinate shows a different shopfront from the photo, then low."* In a live run you would record the matched non-name feature, flip `diag` to `yes`, and the rubric would then permit **high**.

#### Runnable check: a ledger linter

The ledger keeps its first four columns from ch00.it02 (claim, source URL, retrieval time, capture artifact). The linter covers only the judgment columns, keyed by the same row id. It refuses to let a label outrun its criteria. It checks the *shape* of the overturn condition, not whether it is true.

**Base image:** `debian:12` or `kali-rolling`. **Package:** `mawk` (the default `awk`) or any POSIX awk; the script uses no extensions. **Observed on:** Ubuntu 24.04.5 LTS with `mawk 1.3.4 20240123`. I did not run it on a Debian or Kali image here, so treat the output on those images as [Unverified]. No licensed tools are needed.

```bash
awk --version | head -1        # record the version in your transcript
printf 'id\tclaim\tstatus\tindep\tdiag\tweakest_rel\tcred\tconf\toverturn\n' > conf.tsv
printf 'P3-venue\tPicture 3 shows the Ruta 40 venue at 42.569,1.489 (+-111 m)\tInference\t2\tno\tmixed\tcorroborated\tmoderate\tIf the Street View frame at that coordinate shows a different shopfront from the photo, then low\n' >> conf.tsv
printf 'P1-lead\tPicture 1 was taken in Hungary\tUnverified\t1\tno\tmixed\tuncorroborated\thigh\tIf something new comes up\n' >> conf.tsv
printf 'P1-lead2\tPicture 1 was taken in Hungary\tUnverified\t1\tno\tmixed\tuncorroborated\tlow\tIf the Maps view of the river and buildings in Budapest does not match the photo layout, then low; if it matches, then moderate\n' >> conf.tsv

cat > lint.awk <<'EOF'
BEGIN{FS="\t"}
NR==1{next}
{
  bad=""
  if ($8!=''low'' && $8!="moderate" && $8!="high") bad=bad " conf-not-on-scale"
  if ($8==''high'' && !($4>=2 && $5==''yes'' && $7=="corroborated" && $3==''Confirmed'' && $6!="untested")) bad=bad " high-criteria-unmet"
  if ($8==''moderate'' && !(($4>=2 || ($4==1 && $5=="yes")) && $7!="contradicted")) bad=bad " moderate-criteria-unmet"
  if ($9 !~ /^If .+, then (low|moderate|high)/) bad=bad " overturn-not-testable-shape"
  print $1 "\t" (bad=="" ? "OK" : "FAIL:" bad)
}
EOF
awk -f lint.awk conf.tsv
```

Observed output (first line is the version string from `awk --version`; the table is tab-separated):

```text
mawk 1.3.4 20240123
P3-venue	OK
P1-lead	FAIL: high-criteria-unmet overturn-not-testable-shape
P1-lead2	OK
```

The awk script exits 0 even on `FAIL`, so read the lines. It only blocks *over*-claiming, so you must still judge under-claiming yourself.

#### The failed path (and the misconception it corrects)

`P1-lead` is the row you write when you copy your feeling into the label. Picture 1 in the same challenge is the case. The writeup's first lead was a look-alike image tied to a video whose title was in Hungarian. [ctftime](https://ctftime.org/writeup/29025)

**The wrong hypothesis:** *"The Hungarian-titled video shows the same place, so the photo was taken in Hungary."* The writeup does not record anyone adopting it. It is the shortcut the evidence has to rule out.

**The evidence that kills it as a sufficient basis:** the title's language tells you what language the uploader writes in, not where a picture was taken. One engine result is one origin, and it is a look-alike, not a match. The lint run shows the row failing at `high`. The honest row is `P1-lead2`: low, with a testable overturn condition.

> [!warning] Two sentences you will be tempted to write  
> *"I'm confident it's right."* That is a feeling, not a label. *"High, so it's certain."* High means being wrong would take several independent failures, and it never means zero. That is why every row, including a high one, carries an overturn condition.

#### Timebox and re-triage

| Step | Novice time |
| --- | --- |
| State claim + precision | 2 min |
| List sources, trace origins | 5 min |
| Rate, check diagnostic | 3 min |
| Write overturn, run lint | 3–5 min |
| **Total** | **≈15 min per claim** |

**Stop and re-triage if:** at 10 minutes you still hold only one origin. Write `low` with its overturn condition and hand the sub-question back to triage. Do not spend the remaining time making a weak label sound strong.

### Faded Example

Same challenge, picture 1. The writeup reports that Google Images turned up a look-alike tied to a Hungarian-titled video, that adding "Hungary" to the query surfaced another similar image taken at Budapest, and that the exact spot was then found on Google Maps using the river and the buildings, giving 47.504,19.045. [ctftime](https://ctftime.org/writeup/29025)

Partial ledger. Fill the blanks.

| Lead | Origin | Who asserted the location | Reliability | Credibility |
| --- | --- | --- | --- | --- |
| L1 Hungarian-titled look-alike | Engine's index of crawled pages | Uploader's title (a language, not a place) | ___ | ___ |
| L2 look-alike "taken at Budapest" | Engine's index of crawled pages | Uploader's caption | mixed | ___ |
| L3 Maps match: river and buildings | Map data, compared by you | You | ___ | ___ |

> [!question] Fading step A: count the origins  
> How many **distinct origins** do L1, L2 and L3 give, and which pairs fail the independence test?
>
> > [!check]- Answer & Why  
> > **Two distinct origins.** L1 and L2 both come out of the engine's index of crawled web images, so they are one collection path: similarity matching over other people's uploads. L3 is map data compared by you, which is separate. The L1/L2 pair fails the independence test because finding two look-alikes does not give a second path; it gives the same path twice. L1 is also only a language hint, so its reliability for a *location* claim is `untested`.

> [!question] Fading step B: label and overturn  
> Give a label for **(i)** "the photo is in Budapest" and **(ii)** "the photo is at 47.504,19.045 within ~111 m". Then write an overturn condition for (ii) that passes the lint's shape check.
>
> > [!check]- Answer & Why  
> > **(i) High, conditional on one thing you must record.** There are two origins (engine look-alike with an uploader's "Budapest" label, and your map match), and nothing is contradicted. The map match is diagnostic only if you write down a matched *feature*, such as a specific building outline together with the river bend, because "a river" alone fits many cities. **(ii) Moderate.** The map match supports the area, but the writeup shows no independent check of the *exact vantage point* to ~111 m, such as a street-level frame, so the precision claim is not shown diagnostic. **Overturn for (ii):** *"If the building outlines along the river in Maps at 47.504,19.045 do not match the photo's skyline when viewed from the same bank, then low."* It names where to look, what you would see, and the label you would drop to.

### Boundary Conditions & Failure Modes

**1. Two sources, one origin.** If tracing both leads to the same producer, count one. This is the circular-reporting case (ch06.it01). Fix: write the origin in its own column before you count.

**2. A label with no testable overturn condition.** "If I find something new" cannot be observed. Fix: name the place, the observation and the drop.

**3. Same name, different entity.** A text match proves the strings match, not that the entities do. This is why Street View was only diagnostic if something *other than the name* matched.

**4. Precision mismatch.** A source good enough for "Budapest" may not be good enough for "within 111 m." Rate each claim at its own precision.

#### Philippine sources and the Data Privacy Act ceiling

Each registry answers one question and cannot prove another. Never use one without the question it answers.

| Question | Registry | What it cannot prove |
| --- | --- | --- |
| Is this corporation registered, under what name? | **SEC** corporate records | That a same-named entity elsewhere is this one; records can lag changes. |
| Is this business name registered for a sole proprietor? | **DTI** business name records | Who actually operates it today. |
| Did this entity bid or win a government contract? | **PhilGEPS** procurement | That the supplier profile is independent of the SEC record. Check whether it was built from the same certificate; if so, it is one origin [Inference]. |
| What did a court decide? | **Supreme Court** decisions | Anything about people outside the case; names can collide. |
| What was officially published? | **Official Gazette** | That a notice is the current state of affairs. |

**Data Privacy Act (RA 10173).** *Personal information* identifies a person. *Sensitive personal information* (for example health, government-issued ID numbers, or proceedings for offenses) carries stricter rules. Processing must be lawful, proportionate and tied to a stated purpose. In this course that means **fictional or consenting personas only**.

**The confidence ceiling rule:** if the only way to move from moderate to high is to collect more personal information about an individual than the stated purpose needs, **stop and report the current label.** Effort does not override the ceiling, and a record being public does not make the purpose irrelevant. This is a course boundary, not legal advice; ask your organiser or a lawyer about real engagements.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> **Claim:** "Picture 2 of HSCTF 8 `geographic-mapping-2` is at 53.62, 11.41." The writeup says to crop to the right part of the image, where the modern-art-like object is most identifiable (an uncropped query was read as a generic fence). It then searched the crop with the keyword "castle" because a castle is visible in the background, found similar images with locations, and confirmed the spot in Maps satellite view. The challenge asks for **two decimals** for this picture. Fill in a ledger row: `indep`, `diag`, `weakest_rel`, `cred`, `conf`, and an overturn condition that passes the lint. Then say what changes if the challenge had demanded three decimals.  
> [ctftime](https://ctftime.org/writeup/29025)
>
> > [!check]- Answer & Why  
> > **Origins:** the engine's similar-image locations (third-party uploader labels, reliability mixed) and the satellite imagery you compared yourself, so `indep = 2` and `cred = corroborated`. **Diagnostic:** at two decimals (~1.1 km) a large, unique landmark is *enough*. If you record that the castle's position relative to the art piece matches the photo, then `diag = yes` and **high** is allowed. If you only note "looked similar," then `diag = no` and the label is **moderate**. **Overturn:** *"If the castle in satellite view lies on the opposite side of the art piece from where it appears in the photo, then low."* **At three decimals (~111 m)**, a landmark seen from afar no longer pins the vantage point, so you would need a street-level frame to keep `diag = yes`, or you drop to moderate. Diagnostic-ness depends on the precision of the claim, so the same evidence supports different labels at different precisions.

> [!question] Transfer: a Philippine registry case (template, not a real entity)  
> A fictional "Company X" appears in an SEC corporate record. A PhilGEPS supplier profile has the **same name** and lists an award. Your question: *"Did the SEC-registered Company X win this award?"* How many independent origins do you have, what label is defensible, and what is your overturn condition? Which Data Privacy Act issue, if any, stops you from raising it?
>
> > [!check]- Answer & Why  
> > **Origins:** possibly one. If the PhilGEPS profile was built from the same registration documents, it is the SEC record echoed back, and the independence test fails [Inference; verify by checking which registration identifier or document the profile displays]. A shared name proves strings match, not that the entities match, so the pair is **not diagnostic** and the defensible label is **low to moderate**. **To reach high** you need a *distinguishing identifier* (a registration number or registered address, if displayed) that matches across both records, plus an independent third source. **Overturn:** *"If the identifier shown on the PhilGEPS profile differs from the one on the SEC record, then low."* **DPA:** if the owners or officers are individuals and you would have to gather their personal details to break the tie, you stop at the current label unless they are consenting personas or your organiser has defined that as in scope.

### Retention Anchors

**Decision triggers**

- Candidate answer in hand: trace each source to its origin, then count distinct origins before you write a label.
- Two origins: ask whether you can *name a recorded feature* that separates the competing hypotheses. If you cannot, the label is moderate at most.
- Label written: write the overturn condition as *If [where + what you'd see], then [label]*, and run the lint.
- One origin at 10 minutes: write low plus its overturn, then re-triage.

**Invariants**

- The label is computed from criteria, never from how sure you feel.
- High means "wrong only if several independent things failed", never "certain."
- Reliability rates the source, credibility rates the item, and they are separate columns.
- Confidence attaches to a claim at a stated precision.
- Every row, including high, carries an overturn condition.

**Error traps**

- Counting two look-alike hits as two sources.
- Reading a title's language, or a matching name, as a location or an identity.
- Writing "if something new comes up" as an overturn condition.
- Chasing high by collecting more personal information than the stated purpose allows.

**Spiral links:** the ledger and status labels (ch00.it02) gain judgment columns here. The overturn condition (ch01.it02) now has a required testable shape. The independence test (ch06.it01) is the first input to the label.
