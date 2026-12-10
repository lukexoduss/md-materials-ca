## A public profile as evidence: self-asserted claims and time zones

### Advance Organizer

**Where you are.** Chapter 5 is about personas and Philippine public records. Unit 15 (ch05.it01) taught you to pivot from one handle to new queries and to guard against identity collision, where two people share a name or handle. This unit asks a narrower question: once you have a profile page or a post, what is it actually evidence *of*?

**Two refreshers.**

- *Handle pivoting (ch05.it01):* a handle is a selector, and finding the same string elsewhere proves only that the string matches.
- *Web archives (ch02.it02):* an archived capture shows that a page existed at a time, not who wrote it.

**The problem this unit solves.** A profile mixes two kinds of statements, and a timestamp on a post can be read in several different clocks. Novices tend to copy both into the ledger as facts. By the end you will:

1. Label each attribute by *who wrote it* (self-asserted vs. written by someone outside the person's control).
2. Convert any timestamp to UTC and PHT with the offset written out.
3. Say which platform conventions make that conversion ambiguous.
4. Treat edited or deleted content as something with an archive trail.

**Timebox (novice).** About 25 minutes for the worked example and exit check. **Stop and re-triage if** you have spent more than 10 minutes on a single timestamp. You are probably hunting for a "true" time when the question only needs a bound (before X / after Y).

**Scope reminder.** Retired and public artifacts, plus fictional or consenting personas only. Everything below uses a public institutional account's tweet, never a private individual.

> [!question] Entry Prediction  
> A tweet's page shows "12:07 PM · Jun 28, 2022". You are in Manila. Before reading on, predict: (a) is "12:07 PM" a UTC time? (b) What single piece of information would settle what clock it is in?
>
> > [!check]- Answer & Why  
> > (a) Not safely. The displayed time depends on the platform's display rule (often the viewer's own clock setting), so "12:07 PM" alone has no zone attached. (b) The offset, or an underlying value that carries no zone ambiguity. This unit's main example uses the second: the tweet ID itself encodes UTC.

---

### Concrete-to-Abstract Model

#### Concrete case: one public tweet, three readings

The artifact is a public tweet by the @Wikipedia account with ID `1541815603606036480`. Wikipedia's *Snowflake ID* article documents this exact ID and states that it decodes to **June 28, 2022, 16:07:40.105 UTC**. I did not take that on trust: I re-ran the arithmetic.

**Environment actually used:** Ubuntu 24.04.5 LTS container (not Debian/Kali), Python 3.12.3, standard library only (`datetime`, `zoneinfo`). Nothing here is distro-specific, so the same script should run in a Debian/Kali container. *[Inference: I did not run it there.]* Free tool, no license needed.

Twitter/X IDs created after November 2010 pack a creation time into their top bits. Per the documentation I checked, the creation time in milliseconds is `(id >> 22) + 1288834974657`. Here `>> 22` means "drop the lowest 22 binary digits"; those digits hold a machine number and a counter, not time.

```python
# Ubuntu 24.04.5 / Python 3.12.3 (stdlib only)
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
TW = 1288834974657
tid = 1541815603606036480
ms = (tid >> 22) + TW
u = datetime.fromtimestamp(ms/1000, tz=timezone.utc)
print(u.isoformat(timespec="milliseconds"))
print(u.astimezone(ZoneInfo("Asia/Manila")).isoformat(timespec="milliseconds"))
```

Observed output:

```text
tid>>22 = 367597485448
epoch ms = 1656432460105
UTC  : 2022-06-28T16:07:40.105+00:00
PHT  : 2022-06-29T00:07:40.105+08:00
America/New_York : 2022-06-28T12:07:40-04:00
```

Read the PHT line carefully: the **calendar date changes**. 16:07 UTC on the 28th is just after midnight on the **29th** in Manila. A ledger row that records only "Jun 28" would be wrong for a Manila reader.

#### Structural model

The same instant exists in several renderings. Only some come with a zone attached.

```mermaid
flowchart TD
    A["Instant of creation (one real moment)"] --> B["Platform stores it as UTC"]
    B --> C["Tweet ID: UTC embedded, no display rule"]
    B --> D["Web page: rendered by a display rule"]
    D --> E["Viewer-local clock, zone often not shown"]
    A --> F["Person types a bio: 'based in Manila'"]
    F --> G["Self-asserted: person is the only author"]
    C --> H["Ledger: UTC and PHT with offset written out"]
    E --> I["Ledger: 'displayed time' plus unknown zone"]
```

#### Invariant (the rule to carry)

> **Every attribute has an author. Every timestamp has a clock.** Ledger the author and the clock, or the row is incomplete.

Three terms, defined once:

| Term | Meaning | Example here |
| --- | --- | --- |
| **Self-asserted attribute** | The person typed it and can change it any time | Bio text, "Location" field, "joined" claims in a post |
| **Platform- or third-party-written attribute** | Written by a system or party other than the person | The creation time inside a tweet ID; a Wayback capture timestamp |
| **Timestamp normalisation** | Converting a displayed or stored time to UTC and PHT, with the offset shown | `2022-06-28T16:07:40Z` → `2022-06-29T00:07:40+08:00` |

PHT means Philippine Time, UTC+8. Always write the `+08:00` rather than relying on the abbreviation (see the trap below).

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: timestamps from three sources

**Question (answerable):** "At what UTC instant was tweet `1541815603606036480` created, and what is that in PHT?" **Stop condition:** one UTC value with millisecond precision, one PHT value with `+08:00`, both in the ledger with the command transcript.

**Decision trail (recognition before recall):**

- *Trigger artifact:* a long numeric tweet ID in the URL. Because the ID embeds UTC, the stored ID beats reading the on-page clock.
- *Alternative rejected 1:* trust the on-page "12:07 PM" text. Rejected because no zone is attached and the display rule is the platform's choice.
- *Alternative rejected 2:* an online "tweet ID to date" website. Rejected here because the container command is reproducible and leaves a transcript. A website can be used later as a cross-check.
- *Capture:* save the command transcript and the tweet page capture (screenshot or saved copy) as the ledger's capture artifact.

**Ledger row (using the established format):**

| Claim | Source URL | Retrieval time | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| Tweet created 2022-06-28T16:07:40.105Z (= 2022-06-29T00:07:40.105+08:00) | Wikipedia "Snowflake ID" article, plus own decode transcript | (write your own UTC retrieval time) | decode transcript + saved copy | Confirmed (arithmetic reproduced; the article states the same value) |

**Two more clocks you will meet.**

1. **Wayback capture timestamps** are 14 digits, `YYYYMMDDhhmmss`, and are UTC. I confirmed this in the Wayback API help page and in Wikipedia's Wayback help. Documentation's example `20060101064348` converts (observed) to `2006-01-01T06:43:48+00:00`, which is `2006-01-01T14:43:48+08:00` in Manila.
2. **EXIF capture time** (from ch03.it01) is stored as a clock reading with *no zone*. The newer `OffsetTimeOriginal` tag, added in Exif 2.31 in 2016, can record one, but older devices omit it. For a camera that wrote `2026:03:29 16:52:55` with `OffsetTimeOriginal` of `+01:00`, the UTC instant is `15:52:55`, and in PHT it is `23:52:55` (observed arithmetic, using example values from a public bug report). If the offset tag is absent, do not assume UTC. The value is the device's local clock, which may also be wrong or edited.

#### The failed path (wrong hypothesis, killed by evidence)

**Wrong hypothesis:** "The time shown on a post is UTC."

Suppose a screenshot shows "12:07 PM" for this tweet. A learner who assumes UTC records 12:07 UTC. The decode says 16:07:40 UTC. The 4-hour gap is exactly the New York summer offset (my conversion above printed `12:07:40-04:00`). The decoded ID kills the hypothesis because the ID contains no display rule. *[Inference: this assumes the web page shows the viewer's local time. The screenshot is a constructed illustration, not a captured one. Confirm the display rule yourself in a clean browser profile before relying on it.]*

**A second failure, in the method itself.** Apply the wrong platform constant. Discord also uses snowflakes, but with a different epoch (1420070400000, per Wikipedia). Using it on the same tweet ID gives (observed):

```text
WRONG(discord epoch) UTC: 2026-08-25T14:24:45.448+00:00
```

That is a perfectly plausible date, earlier than today's date of 2026-12-05, and nothing in the output warns you. The cross-check that catches it is the platform's own displayed date and the archive capture date: a post cannot be captured by an archive before it exists, so a decoded creation time later than the earliest known capture is impossible. A plausible-looking answer is not a verified one.

**Traps that make the conversion ambiguous (platform conventions):**

- **Abbreviations collide.** In my container, the same instant printed as `PST (+0800)` for Asia/Manila and `PDT (-0700)` for America/Los_Angeles. `PST` is also the tz database's label for Philippine time while also meaning Pacific Standard Time in the US. Always use the numeric offset.
- **PHT is not always UTC+8.** In the container's tz database, Manila shows `PDT (+0900)` on 1990-06-01 through 06-04 and mid-July 1990, with daylight saving in effect. Today Manila is UTC+8 all year. For old records, check the date before assuming +8. *[Inference: I verified only the dates I sampled, not the full list of historical transitions.]*
- **Date rollover.** UTC to PHT can move the date forward by one day, as the example showed.

#### Edited or deleted content and its archive trail

If a bio line or post changed, an archive capture gives a time-bounded snapshot. A capture at time T1 shows the text existed at T1, and a later capture at T2 without it shows it was gone by T2. What happened between T1 and T2 is not visible, and capture gaps mean "no capture" is not "never existed". An archived page shows existence at a time, not authorship (ch02.it02).

**Misconception repair #1: "A profile's bio or location is a fact about the person."** It is a *claim by the person*, editable at any moment, with no check required. It becomes evidence of where the person *says* they are, and only supports a "where are they" conclusion if something outside the person's control agrees.

> [!question] Faded Step  
> You find a profile whose bio says "Manila" and a post whose ID decodes to `2022-06-28T21:30:00Z`. A colleague writes in the ledger: "Posted at 21:30 PHT, so the person was awake at 9:30 PM local." Find the error, and write the corrected PHT time.
>
> > [!check]- Answer & Why  
> > The decoded value is **UTC**, so the colleague skipped the conversion. Add 8 hours: 21:30Z becomes **05:30 PHT on 2022-06-29**, an early-morning time, not 9:30 PM. The row should also say "bio location is self-asserted", since the post time does not confirm the bio. [Inference: the post time only suggests a sleep/wake pattern if the person is actually in UTC+8, which the bio alone cannot establish.]

#### Data Privacy Act boundary (Philippine context)

A bio location and a post time about a *private individual* are personal information under RA 10173 (the Data Privacy Act). Processing must be lawful, proportionate, and tied to a purpose. In this course that means consenting or fictional personas only. If a CTF prompt points to a real private person, stop and re-triage rather than continue.

**Misconception repair #2: "The time shown on a post is UTC."** See the failed path above. Displayed times follow a display rule; stored platform values are UTC.

---

### Exit Check (Production & Transfer)

> [!question] Production  
> In two or three sentences, explain why the ledger row for a post time must include both a UTC value and an offset, and name one platform convention that makes the offset ambiguous.
>
> > [!check]- Answer & Why  
> > UTC is the only form with a fixed meaning. The offset shows how the PHT value was derived, so a reader can check it. Ambiguity examples: the abbreviation `PST` is used for both Philippine and Pacific time; displayed on-page times follow the platform's display rule; EXIF capture times often have no zone at all. Any one is acceptable.

> [!question] Transfer  
> A saved Wayback URL contains `/web/20260926025815/`. (a) Convert the capture time to PHT with the offset. (b) The captured page shows a bio saying "Manila". List which parts of the capture are self-asserted and which are written by someone else. (c) Give one condition that would make you stop and re-triage.
>
> > [!check]- Answer & Why  
> > (a) The 14-digit stamp is UTC, so 2026-09-26 02:58:15 UTC becomes **2026-09-26 10:58:15 +08:00**. (b) Self-asserted: the bio text "Manila". Written by someone other than the person: the capture timestamp (set by the archive). The capture shows the bio *existed* at that time, not that it was true or who wrote it. (c) Example: 10 minutes spent on one timestamp, or the prompt turning out to concern a real private individual. Either triggers stop-and-re-triage.

---

### Retention Anchors

**Core primitives**

- Self-asserted attribute vs. attribute written by someone outside the person's control.
- Timestamp normalisation: UTC first, then PHT with the `+08:00` shown.
- Edited or deleted content leaves a trail only where a capture exists.

**Causal edges**

- Platform stores UTC → the ID carries UTC → decoding it avoids the display rule.
- Display rule depends on viewer → on-page time has no fixed zone → misreading it shifts the instant by hours or a whole date.
- Wrong platform constant → plausible but wrong date → only a cross-check against capture or displayed dates exposes it.

**Boundary conditions**

- Snowflake decoding applies to the platforms and epochs documented for it; other platforms use other constants.
- PHT was UTC+9 with DST in some historical periods (observed in 1990); verify the date before assuming +8.
- EXIF times without `OffsetTimeOriginal` are local clock readings, not UTC.
- Real private individuals are out of scope (RA 10173); use consenting or fictional personas.

**Limits of this unit's sources:** the worked artifact is a documented public tweet, not a retired CTF challenge, and I did not locate a retired challenge using this exact timestamp mechanic. The next unit (ch05.it03) maps Philippine public registries to the questions they answer.
