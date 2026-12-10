## Time as Data: Epochs, Zones, and Skew

### Advance Organizer

**Where you are.** Chapter 0 (Forensic Field Discipline), unit 2 of 38. Unit 1 covered evidence integrity: attach read-only, hash, never touch the original. This unit covers the next problem. Once you can safely read an image, every artifact carries a time, and a timeline is only as good as your reading of those times.

**What you already have.** Two refreshers, one sentence each:

- *Hexdump and struct layout (CTF 01):* a field is a run of bytes at a known offset, and `struct.unpack` turns it into a number.
- *Read-level Python:* you can read `struct`, `datetime` and `timedelta` calls and predict what they do. You will not write production code here.

**Problem solved.** The course goal is a defensible timeline for "what did the user exfiltrate, and when". Every row of that timeline begins as raw bytes that mean nothing until you know three things: the **unit** (seconds? 100-nanosecond ticks?), the **epoch** (the zero point), and the **zone rule** (is the number UTC or local time?). Get any one wrong and the row is silently wrong, and nothing errors.

**Three new ideas (budget: 3):**

1. Unix epoch versus Windows FILETIME.
2. UTC versus local time, depending on the format that stored the value.
3. Clock skew as a bounded, measurable error.

**Time budget for a novice: 60 minutes.** About 15 to read, 20 to run the worked example, 15 for the faded step, 10 for the exit check.

> [!warning] Provenance: read this before trusting any bytes below  
> The artifact family is the retired NIST CFReDS **Hacking Case** (a Dell laptop image published as `4Dell Latitude CPi.E01/E02`). The published answer sheet gives the install date as 08/19/04 05:48:27PM and the timezone as Central Daylight Time (-05hrs GMT). My sandbox had no network, so I could **not** extract raw bytes from the image. The 8-byte values below are **constructed by me** from that published time, then decoded by real code. They show the method. They are not a hexdump of the image. Locating real timestamp bytes inside an image is a later unit's job. Everything labelled *Observed* was run by me. [nist](https://cfreds-archive.nist.gov/images/TestAnswers.pdf)[nist](https://cfreds-archive.nist.gov/images/TestAnswers.pdf)

---

> [!question] Entry Prediction  
> A laptop's clock is set to Central Daylight Time (UTC−5). At one real moment, 17:48 on its wall clock, the user saves file A to the laptop's **NTFS** disk and file B to a **FAT** USB stick. You decode both raw timestamp fields with no conversion at all. **Do the two decoded times match?** Commit to yes or no, and say which one you expect to look "off" and by how much.

> [!check]- Answer & Why  
> **No. They differ by 5 hours.** NTFS stores its timestamp as UTC, so file A decodes to about 22:48. FAT stores the machine's *local clock reading* with no zone information, so file B decodes to about 17:48. Both are correct for their own format. A reader who assumes "all timestamps are the same kind of thing" is wrong about one of them, and an investigator who merges them sorts a 5-hour phantom gap into the timeline. The rest of the unit is the machinery for not making that mistake.

---

### Concrete-to-Abstract Model

**Concrete first: one instant, three encodings.** I fixed one instant: 2004-08-19 17:48:27 CDT, which is 22:48:27 UTC. Here is how three formats would store it.

| Format | What is stored | Unit | Zero point (epoch) | Zone rule |
| --- | --- | --- | --- | --- |
| **NTFS FILETIME** | 8 bytes, unsigned integer | 100 ns "ticks" | 1601-01-01 00:00:00 **UTC** | **UTC** |
| **Unix epoch** | integer (commonly 4 or 8 bytes) | 1 second | 1970-01-01 00:00:00 **UTC** | **UTC** |
| **FAT** | two packed 16-bit fields (date, time) | 2 seconds | calendar fields, year offset from 1980 | **Local clock reading, no zone recorded** |

The gap between the two epochs is a fixed 11,644,473,600 seconds (confirmed in the output below). This is why a wrong-epoch mistake produces garbage dates instead of a small error.

**Representational: the pipeline.**

```mermaid
flowchart LR
  A["Raw bytes in the artifact"] --> B{"Which format stored them?"}
  B -->|"NTFS: 8 bytes"| C["ticks / 10^7 seconds after 1601-01-01 UTC"]
  B -->|"Unix-style integer"| D["seconds after 1970-01-01 UTC"]
  B -->|"FAT: 2 + 2 bytes"| E["local clock fields, NO zone"]
  C --> G["UTC datetime"]
  D --> G
  E -->|"zone taken from SEPARATE evidence"| G
  G --> H["Timeline row: UTC + source artifact + skew note"]
  R["Trusted reference reading"] --> S["skew = machine clock minus reference"]
  S --> H
```

**Abstract: the invariant.**

> Every stored time is a triple **(unit, epoch, zone rule)**. A raw value without all three is not yet a time.

For FILETIME the arithmetic is

$$
t_{\text{UTC}} = \text{1601-01-01T00:00:00Z} + \frac{\text{ticks}}{10^{7}}\ \text{seconds}
$$

and for a Unix value $s$ it is $t_{\text{UTC}} = \text{1970-01-01T00:00:00Z} + s$ seconds.

**Decision, with the rejected alternative.** *Chosen:* normalise every value to UTC at **ingest**, the moment you first decode it. Store UTC plus a note of the source format. *Rejected:* convert at display time, keeping raw local values in the table. Reason: with mixed zones in one table, sorting by the stored value orders FAT rows by local time and NTFS rows by UTC. The sort looks fine and is wrong, and nothing warns you.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: decode 8 bytes, step by step

**Trigger artifact.** You are handed 8 bytes from a record (here, constructed from the Hacking Case install time, see the provenance box). You must produce a UTC string.

> **Environment (Observed).** Ubuntu 24.04.5 LTS container, `python3` 3.12.3, standard library only (`struct`, `datetime`). I did **not** run this on Debian stable. The calls used are stable across Python 3.x, so Debian's `python3` should behave the same, but re-run it and compare. No licensed tool or hardware needed.

```python
import struct
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

def filetime_to_utc(raw8: bytes) -> datetime:
    (ticks,) = struct.unpack("<Q", raw8)   # 8 bytes -> one unsigned 64-bit integer
    return FILETIME_EPOCH + timedelta(microseconds=ticks // 10)  # 10 ticks = 1 microsecond

def unix_to_utc(secs: int) -> datetime:
    return datetime.fromtimestamp(secs, tz=UTC)

raw = bytes.fromhex("80 2f f4 a3 3e 86 c4 01")
print(filetime_to_utc(raw).isoformat())
print(unix_to_utc(1092955707).isoformat())
```

**Observed output:**

```
2004-08-19T22:48:27+00:00
2004-08-19T22:48:27+00:00
```

**Why each step is there:**

1. **`"<Q"`:** `Q` means "unsigned 64-bit integer", which matches the 8-byte width. The `<` means the least-significant byte is stored first, the way CTF 01 struct layouts read. That is why the printed bytes `80 2f f4 a3 3e 86 c4 01` become the integer `0x01c4863ea3f42f80` (127374293070000000 in decimal).
2. **`// 10`:** FILETIME counts 100 ns ticks, and `timedelta` takes microseconds, so 10 ticks make 1 microsecond.
3. **`FILETIME_EPOCH`:** the zero point is 1601, not 1970. This is the only difference between the two functions' logic.
4. **Result is UTC:** NTFS stores UTC, so the decoded value is already UTC. No offset is applied. The 5-hour shift between the answer sheet's 17:48:27 and this 22:48:27 is the zone, not an error.

**Why decoding right matters: I broke it on purpose (Observed):**

| Mistake | What Python did |
| --- | --- |
| Treat the FILETIME integer as Unix seconds | `OSError: [Errno 75] Value too large for defined data type` |
| Read the same bytes the other way round (`">Q"`) | `OverflowError: date value out of range` |
| All-zero bytes | `1601-01-01T00:00:00+00:00` |
| Decode correctly, then wrongly stick `-05:00` on the UTC result | `2004-08-19T22:48:27-05:00` (silently wrong by 5 h, no error) |

The first two fail loudly, which is good. The last one is the dangerous kind: it prints a plausible date. **Stop and re-triage if** a decoded date lands in **1601 or 1970** (an unset field or the wrong epoch), is far in the future (wrong byte order), or falls after **2004-09-20**, the date the case says the laptop was found (09/20/04). Re-check epoch and byte order before you believe the data. [hatenablog](https://zarat.hatenablog.com/entry/2021/12/19/223735)

#### Faded step

> [!question]  
> Your decoder from above gets these 8 bytes: `80 c3 86 1a 23 8c c4 01`. (Constructed by me, not from the image.)  
> (a) Decode them to UTC. Do **not** apply any offset.  
> (b) The earlier install time was 2004-08-19T22:48:27Z. How long between the two?  
> (c) What do you write in the timeline's zone column, and why?

> [!check]- Answer & Why  
> (a) **2004-08-27T10:46:27+00:00** (Observed). Same function, same epoch (1601), same `"<Q"`. Only the input changed.  
> (b) **7 days, 11:58:00** (Observed). Subtracting two UTC values is safe because both share one zone rule. Subtracting a UTC value from a FAT local value would not be.  
> (c) **UTC.** The decoded value is NTFS-style FILETIME, so the format guarantees UTC. You do not need a write-up to tell you the zone, and in practice you should not trust one. The published shutdown answer is 2004/08/27-10:46:27, but that write-up does not label a zone. A displayed time with no zone label is unusable until you decode the original. [exploit-db](https://exploit-db.com/docs/48254)

#### The failed path: "a timestamp is when the event happened"

**Hypothesis (wrong):** the time in an artifact is the true wall-clock time of the event.

**What kills it: a reading you can check against a reference.** A timestamp is **what the machine's clock said** when it wrote the field. The machine's clock may be off. Two tests expose that:

- Find a moment where the machine recorded its own time and an independent trustworthy source recorded the same moment. Examples: a server's HTTP `Date:` header for a download, against the downloaded file's stored time on the machine.
- Compute $\text{skew} = t_{\text{machine}} - t_{\text{reference}}$.

> **Illustrative arithmetic. These numbers are NOT read from the Hacking Case image; I found no published skew reading for it.** Reference 15:00:00Z, machine clock 15:07:30Z, so skew = 450 s (Observed from the arithmetic). A file stamped 2004-09-18T03:00:00Z becomes 02:52:30Z once corrected. That correction holds **only if the skew was constant**. A drifting clock needs several readings across time.

Skew is therefore a **bounded, measurable error**: "about 450 s, ± a few seconds from header resolution and network delay", not "unknown" and not "zero".

**Related trap, seen in real write-ups.** For this same case I found three public renderings of the install time. The NIST sheet gives 5:48:27 PM and says CDT (UTC−5). A blog labels 12:48:27 PM (UTC). A third says a nearby file was created 6:04PM CST. [Inference] The blog's value is exactly 5 hours earlier than NIST's, which is what you would get by subtracting the offset from a time that was already local, a double conversion. "CST" is UTC−6, which contradicts the case's own CDT setting. I cannot resolve this without the raw bytes. The lesson holds anyway: **a label is a claim, not evidence.** [vercel](https://bakeery.vercel.app/blog/hacking-case)[blogspot](https://betweentwodfirns.blogspot.com/2016/04/)

#### Misconception repair

| Misconception | Refutation | Evidence |
| --- | --- | --- |
| "A timestamp records the true time." | It records the machine's clock reading, which may be skewed. | Skew arithmetic above. |
| "All filesystems store UTC." | FAT stores local time with no zone, and only 2-second resolution. | Next block. |

**Observed (FAT, constructed bytes, same Ubuntu/Python 3.12.3 environment).** I asked the packer for 17:48:**27** on 2004-08-19:

```
packed bytes: 13 31 0d 8e
decoded     : 2004-08-19T17:48:26 tzinfo = None
```

Two lessons. The decoded result is **naive**: `tzinfo = None`, meaning Python has no zone to attach because the format never stored one. And the odd second **27 became 26**, because FAT stores seconds in units of 2. FAT's zone must come from separate evidence (such as the machine's timezone setting), and that is itself an assumption you state.

---

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (causal).** In your own words, explain why converting to local time at *display* time, instead of normalising to UTC at *ingest*, can reorder events without any error message.
>
> **Part 2 (transfer).** The machine's zone setting is CDT (UTC−5). One timeline row comes from an NTFS FILETIME that decodes to 2004-08-19T22:48:27Z. Another comes from a FAT stick showing 2004-08-19 17:48:26 with no zone. An analyst writes: "The FAT file was written first, one second before the NTFS file." Write the UTC value for the FAT row, then say which parts of that sentence the evidence **does** support and which it **cannot** support.

> [!check]- Answer & Why  
> **Part 1.** If the table holds raw values from mixed formats, a sort or comparison treats them as one kind of number. FAT values are local clock readings and NTFS values are UTC, so they sit on different scales, and any comparison between them is off by the zone offset. In the example it is 5 hours. The result still looks like a clean ordered list, so nothing alerts you. Normalising to UTC at ingest forces every row onto one scale once, at the point where you still know each row's format.
>
> **Part 2.** FAT value as UTC: 17:48:26 CDT + 5 h = **2004-08-19T22:48:26Z**. This assumes the stick was written on a machine set to CDT. That is an assumption, because the FAT stamp does not carry a zone.
>
> *Supported:* if that assumption holds, the two stamps differ by about one second, and the FAT one reads earlier.  
> *Not supported:*
>
> - **"Written first."** FAT stores only even seconds, so its real value could be 22:48:26 or 22:48:27. A one-second difference sits inside the format's own rounding.
> - **True order.** Each stamp is a machine clock reading, and skew is unmeasured.
> - **Same machine.** Nothing here shows both writes used the same clock.
>
> The defensible sentence is "the two writes are within about a second of each other by their stamps; their true order cannot be established from these two artifacts." Saying what the evidence cannot support is part of the result.

---

### Retention Anchors

**Core primitives**

- A stored time is **(unit, epoch, zone rule)**.
- FILETIME is 8 bytes of 100 ns ticks since 1601-01-01 UTC. A Unix value is seconds since 1970-01-01 UTC. The epochs differ by 11,644,473,600 s.
- NTFS stores UTC. FAT stores local clock readings with no zone and 2-second resolution.
- Skew is machine clock minus trusted reference, reported with an uncertainty.

**Causal edges**

- Wrong epoch leads to absurd years. Wrong byte order leads to out-of-range dates. A wrong zone label leads to a plausible but wrong time, the dangerous case.
- Mixed zones in one table lead to silently corrupted ordering, so normalise to UTC at ingest.
- A stamp is a machine clock reading, so claims about true time need a skew estimate.

**Boundary conditions**

- The unit's bytes are **constructed** from published answer-sheet times, not extracted from the image.
- A constant-skew correction fails if the clock drifted.
- A FAT zone is an assumption you must state, not a fact the format provides.

**Time budget and stop rule.** 60 minutes. Stop and re-check epoch and byte order if a decoded date falls in 1601 or 1970, or after 2004-09-20 for this case, or if your only evidence for a zone is somebody's write-up.

**Spiral link (ch00.it01).** Hash the image before and after you work. If your timestamp conversions ever disagree between sessions, a changed image is one cause you can rule out immediately, because read-only handling plus a matching hash means the bytes did not change.

**Next:** ch00.it03, Forensic CTF Mechanics (scoring, flags, triage, timeboxing).
