## Handle pivoting and identity collision

### Advance Organizer

**Goal.** Start from one string you found inside an artifact, turn it into a short list of searches, and decide which hits are the same person and which are a different person who happens to use the same string. Every accepted link gets a ledger status.

**Three new terms.**

- A **selector** is a value that points at a person or account: a handle (username), an email pattern such as `firstname.lastname@`, or a phone number. In the Philippines that last one looks like `+63 9XX XXX XXXX`.
- A **pivot** is a new query built from one selector, to find where else it appears.
- An **identity collision** is when the same selector belongs to two different people. Common names and handles collide constantly.

**Prerequisites in one line each.**

- Competing hypotheses and overturn conditions (ch01.it02): write down what else could explain the evidence, and what observation would kill your answer.
- Passive collection and the Data Privacy Act boundary (ch00.it01): read only what is public, and work on fictional or consenting personas.
- The evidence ledger and its status labels (ch00.it02): claim, source URL, retrieval time, capture, and Confirmed / Inference / Speculation / Unverified.

**Use this when** an artifact hands you a string, such as an image field, a profile, or a challenge prompt, and the question asks about "the person behind it".

**Timebox for a novice: 25 minutes per handle.** About 5 to anchor and generate pivots, 10 to collect and capture, and 10 for the collision test and ledger.

**Stop and re-triage if:**

- 8 minutes pass and you have nothing beyond the anchor.
- More than 5 candidate accounts appear, because the collision surface has outgrown the question.
- Any step needs a login, a message to someone, or a follow request. That is active collection, so stop.

**Artifact used.** The TryHackMe **OhSINT** room. It is a free, permanent training room built around a fictional persona, not a live competition. Public write-ups agree on its starting point: the task file is a standard Windows XP wallpaper image, and its Copyright field holds a username, the handle the persona reuses across the internet. [dev](https://dev.to/kkaosninja/tryhackme-ohsint-room-walkthrough-j32)[cipherssecurity](https://cipherssecurity.com/?p=19938)

I could not load the live accounts from my environment. Everything I attribute to the room is labelled `[Unverified here]`. Open the accounts yourself, capture them, and let your capture override anything I say.

---

> [!question] Entry Prediction  
> You read the handle `OWoodflint` from an image and search it. A second platform has an account `owoodflint` with a few posts. A teammate says "same handle, so same person, log it as Confirmed."  
> Name two ways this could be wrong that the teammate has not ruled out.

> [!check]- Answer & Why
>
> 1. **The two accounts may belong to different people.** Each platform keeps its own list of names, and whoever registers an unclaimed name first owns it. Nothing links an `owoodflint` on one site to an `owoodflint` on another.
> 2. **Your search string is a guess about structure.** A handle built as initial + surname (`o` + `woodflint`) is a pattern many people share, so it is *more* likely to collide, not less.
>
> A match on the string alone shows that two accounts share a string. It does not tell you the person is the same. In this unit the highest status a handle-only match can earn is **Inference**.

---

### Conceptual Why + Worked Example

**Why the procedure works.** A handle is a name tag, not an identity. You treat "same person" as one hypothesis and "different person, same string" as its rival (ch01.it02). Then you choose evidence that **distinguishes** them. Evidence that fits both rivals, like a shared string, proves nothing.

```mermaid
flowchart TD
  A["Anchor artifact<br/>(image field, profile, prompt)"] --> B["Selector<br/>(handle / email pattern / phone)"]
  B --> C["Pivot queries<br/>(quoted, site:, intitle:)"]
  C --> D["Candidate accounts"]
  B --> E["Write discriminating attribute<br/>BEFORE opening candidates"]
  D --> F{"Does the attribute<br/>distinguish same-person<br/>from other-person?"}
  E --> F
  F -->|"matches, hard to share by chance"| G["Link: Inference<br/>(+ overturn condition)"]
  F -->|"contradicts a stable attribute"| H["Reject: collision"]
  F -->|"only weak or movable attributes"| I["Unverified"]
```

**Worked example: OhSINT, one handle.**

**Step 1. Anchor the selector in a capture.**  
Why: the string must come from the artifact, and you must be able to show where. Per the published write-ups, the room's handle sits in the image's Copyright field.

```bash
# Base: Kali or Debian container. Install: sudo apt install libimage-exiftool-perl
# Record the version in your transcript: exiftool -ver
# IMG = the task file you downloaded from Task 1 (use whatever name it has)
exiftool -Copyright "$IMG"
```

Reported output in public write-ups: the field reads `OWoodflint`. [Unverified here: I did not run this on the file. Your transcript is the evidence.] Write-ups report that searching this name turns up three profiles: Twitter, GitHub and a personal blog. [dev](https://dev.to/christinecdev/ohsint-complete-ctf-writeup-for-try-hack-me-beginners-2a4p)

Rejected alternative: treat the Copyright string as a real photographer's name. EXIF fields are self-asserted and editable, so it is only a string the file carries. Ledger status: Confirmed that the file carries it, with a capture of the field. Whether it names a person stays Unverified.

**Step 2. Generate pivots with a script, not by memory.**  
Why: typing variants by hand drifts, and you cannot reproduce it later.

```bash
#!/usr/bin/env bash
# pivots.sh HANDLE -> distinct query strings to TYPE into a search engine by hand
h="$1"
low=$(printf '\%s' ''$h" | tr '[:upper:]' '[:lower:]')           # handles are usually case-insensitive
guess=$(printf '\%s' ''$low" | sed -E 's/^(.)(.{3,})$/\1.\2/')   # HYPOTHESIS: initial + surname
{
  printf '"%s"\n' "$low"
  printf '"%s"\n' "$guess"
  printf '"%s" site:github.com\n' "$low"
  printf '"%s" site:x.com\n' "$low"
  printf '"%s" intitle:"%s"\n' "$low'' ''$low"
} | sort -u
```

Observed (Ubuntu 24.04.5 container, GNU bash 5.2.21, GNU sed 4.9, coreutils 9.4). I did not run it on Kali itself. The script uses only shell builtins and coreutils, so a Debian or Kali image should print the same lines; if yours differs, trust yours.

```text
$ ./pivots.sh OWoodflint
"o.woodflint"
"owoodflint"
"owoodflint" intitle:"owoodflint"
"owoodflint" site:github.com
"owoodflint" site:x.com
```

The second line is a guess that the handle means "O. Woodflint". That guess is a hypothesis, not a finding. The quoted-phrase and `site:` operators come from ch02.it01: write them from the artifact, and each query tests one hypothesis. The script prints query text only and sends nothing to anyone, which keeps this step passive. Rejected alternative: run a tool that fires requests at hundreds of sites. That adds dozens of candidates and so more collisions, and its "found" results come from the next step's weakness.

**Step 3. Write the discriminating attribute before opening candidates.**  
Why: if you look first, you will unconsciously choose whatever attribute fits.

Ranking by how easily a stranger could also show the attribute:

- **Weak:** avatar, display name, bio wording, current city.
- **Strong:** a link that two profiles both point to, or a rare string the artifact itself carries.

Pre-register a pair: *"if the Twitter and blog accounts link to each other, same person; if neither mentions the other, stay Unverified."*

---

### Faded Example

> [!question] Fill the missing steps  
> Use the OhSINT facts reported by public write-ups. A tweet by the persona gives a Wi-Fi access point identifier (BSSID) that a geolocation database places in London, and the blog says the persona is in New York. The room's own question treats New York as a holiday. [Unverified here: I did not load either account.]  
> [medium](https://medium.com/@aathilducky/digital-forensics-exploring-ohsint-techniques-a-tryhackme-room-walkthrough-b2af1fe2c293)  
> A student writes: *"Twitter says London, blog says New York, so they are different people. Collision, reject."*
>
> Fill in:  
> (a) What kind of attribute is "current city"?  
> (b) What status does the rejection deserve?  
> (c) What would you check instead, and what would overturn a same-person link?

> [!check]- Answer & Why  
> (a) **Weak and movable.** People travel, so a different city is *consistent with* both rivals. It does not distinguish them, so it cannot be diagnostic evidence.  
> (b) **Unverified, not "reject".** The student treated a non-diagnostic fact as diagnostic. This is the failed path of this unit: a real artifact where a location mismatch looks like a collision and is not one.  
> (c) Check for **reciprocal links** between the accounts, or a shared contact string. Write the overturn condition up front: "if the blog states a stable fact about the person that the Twitter account directly contradicts (not merely a different place), reject." Without a hit on that test, the link stays **Inference**.

---

### Boundary Conditions & Failure Modes

**Failed path, stated plainly.**

- **Wrong hypothesis:** "The same username on two platforms means the same person."
- **What kills it:** a stable, hard-to-share attribute that disagrees between the two accounts.
- **Misconception corrected:** a unique-looking handle cannot collide.

Platform namespaces are separate, and anyone may take a free name. People also build handles from the same recipe (initial + surname), and impersonators copy handles on purpose. Distinctiveness lowers the odds of a collision but never makes it impossible.

| Situation | What breaks | Catch |
| --- | --- | --- |
| Common Filipino name pattern (`msantos`, `jreyes`, `jdelacruz`) | Hundreds of unrelated holders | Require a stable attribute, not a name match |
| Tool says "found" | The tool checks that a page responds, not whose it is. Some sites answer 200 OK for names that do not exist (WhatsMyName's data file records per-site expected status codes and strings for exactly this reason) | Request a nonsense name on the same site; if that also "exists", the signal is worthless |
| Over-correction | Rejecting a true link on a movable attribute (the New York case) | Reject only on stable contradictions |
| Phone number as selector | Highest sensitivity: it ties a person to a contact channel | Search passively; never call, message or run apps that notify the owner |

**Data Privacy Act boundary (RA 10173).** A handle you can tie to a living person is personal information, and a phone number often more so. Linking accounts into one profile is processing. It must be lawful, proportionate and tied to a stated purpose, as in ch00.it01. In this course that means fictional or consenting personas only. Welding two real people into one record also fails the Act's expectation that personal data be accurate, so a collision is a harm and not just an error. The National Privacy Commission is the regulator.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (constructed scenario, no tool output)  
> Anchor: the OhSINT Copyright string, `owoodflint`. You find a fourth account, `owoodflint`, on a photo-sharing site. Its bio says "London". It has no links to the other three accounts.
>
> 1. Write the discriminating attribute you would use.
> 2. Give the ledger status for "this account is the persona".
> 3. State an overturn condition.

> [!check]- Answer & Why
>
> 1. A **reciprocal link or shared contact string** with an account already tied to the anchor. "London" is weak, since many people live there and the persona's own location is only a movable attribute.
> 2. **Inference at most, more likely Unverified.** The handle matches and a weak attribute matches, but nothing separates same-person from other-person. This unit does not let you reach Confirmed on that.
> 3. "If any account already tied to the anchor states a stable fact (a name, a long-held interest) that the photo account contradicts, reject." Add a time budget: 5 minutes for this account, then re-triage.

> [!question] Transfer (constructed Philippine scenario, no tool output)  
> A fictional-persona prompt gives the handle `msantos88`. Platform A shows "Cebu City" and a dog photo. Platform B shows "Quezon City" and no photo. Neither account links to the other, and the challenge asks for "the persona's home city".  
> What do you do, and what do you log?

> [!check]- Answer & Why  
> **Do not answer yet.** Santos is among the most common Filipino surnames, so collision risk is high.
>
> - Both cities are movable attributes and the two accounts do not link, so "same person" is **Unverified**.
> - Log each account as its own row with its own capture.
> - Look for one hard-to-share attribute: a reciprocal link, or a string present in the challenge prompt itself.
> - Re-triage at 10 minutes. If none appears, report that the prompt does not support a single home city, rather than choosing the first match.

---

### Retention Anchors

**Decision triggers.**

- One string from an artifact → name the selector, then generate pivots with a script.
- Before opening candidates → write the discriminating attribute and its overturn condition.
- A phone number, or anything needing login or contact → stop, because it is outside passive scope.

**Invariants.**

- A shared string never distinguishes same person from other person.
- A hit counts as diagnostic only if the rival hypothesis would fail the same check.
- In this unit, a handle-only link is Inference at most, and a link built on weak or movable attributes stays Unverified.

**Common traps.**

- Treating a "found" tool result as identity.
- Picking the discriminator after you have seen the candidates.
- Rejecting a link because of a movable attribute (the OhSINT New York case).
- Linking accounts of real, non-consenting people, which breaches RA 10173 and the course scope.

**Next:** ch05.it02, a public profile as evidence.
