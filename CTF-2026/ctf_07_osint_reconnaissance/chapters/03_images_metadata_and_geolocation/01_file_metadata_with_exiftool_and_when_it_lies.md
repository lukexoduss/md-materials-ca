## File metadata with exiftool, and when it lies

### Advance Organizer

**Goal.** Run `exiftool` on an image, read what it says, and say what the metadata *claims* versus what you can *confirm*. Predict which fields survive a re-upload, and name one independent observation that catches a wrong answer.

**Prerequisites (one-line refreshers).**

- *ch00.it03:* you work in a disposable Debian/Kali container with pinned tool versions, so every command is reproducible and nothing touches the target.
- *ch01.it02:* you hold at least two competing hypotheses and write down the evidence that would overturn your favorite.

**Use this procedure when** the question involves an image file and asks *when*, *with what device*, or *where* it was taken.

**Timebox for a novice:** 20 minutes per image. **Stop and re-triage if:**

- 10 minutes pass and you have no ledger row for the file, or
- `exiftool` prints almost nothing. Empty output is a finding, not a puzzle to burn an hour on. Switch to the provenance question: where did this copy come from?

**Scope and law.** Use only retired CTF images and fictional or consenting personas. Camera coordinates can be the location of a person's home, and the owner or serial-number fields can identify a person. These are personal information under RA 10173 (the Data Privacy Act). If a retired challenge file exposes a real private person's details, stop pursuing them and redact the value in your ledger.

> [!question] Entry Prediction  
> You download a photo from a news site and run `exiftool` on it. It prints no GPS, no camera model, and no capture time. A teammate says: "Someone scrubbed this, so the location must be sensitive. Dig harder." Is that a safe conclusion?

> [!check]- Answer & Why  
> No. Missing metadata is the *default outcome* of most publishing pipelines, not evidence of a cover-up. Many sites and platforms re-encode images and drop EXIF to save bytes and protect users. The section below shows this with observed output. Absence tells you almost nothing about intent. Presence is also only a claim, as the edited-copy example shows.

---

### Conceptual Why + Worked Example

#### Three ideas, in plain words

**EXIF** (Exchangeable Image File Format) is a block of labelled fields stored *inside* the image file, next to the pixels. A camera or phone writes it when you press the shutter. A field is a name-and-value pair, like `Make: LabCam`.

| Field group | What it claims | Read it as |
| --- | --- | --- |
| **Capture time**: `DateTimeOriginal` | The camera clock's reading at the shutter press | "The device's clock said this." It carries no time zone here (zone handling is a later unit). |
| `CreateDate` / `ModifyDate` | When the image was digitized / when software last wrote the file | A `ModifyDate` that differs from capture time is normal for any edited photo. It is a flag, not proof of tampering. |
| **Device**: `Make`, `Model`, `Software`, serial numbers | What produced or last wrote the file | `Software` naming an editor or script means something other than the camera touched the file. |
| **GPS**: latitude, longitude (degrees, minutes, seconds) | Where the device *thought* it was | A position fix. It can be stale, or absent, or edited. |

**Platform metadata stripping** means a site deliberately deletes these fields when you upload. The fields were never part of what makes the picture. They are a separate block, so a pipeline can drop them without changing what you see.

**Metadata is self-asserted and editable.** It is text written by the camera and rewritable by anyone with a free tool. That makes it a *claim*, the same weight as a persona's own bio. Under your ledger labels it starts at **Unverified** until something independent supports it.

#### How the fields travel

```mermaid
flowchart LR
  A["Device writes file<br/>EXIF: time, device, GPS"] --> B{"What happens<br/>between the photographer<br/>and you?"}
  B -->|"pipeline drops EXIF<br/>(observed: Pillow save without exif, convert -strip)"| C["Copy with no EXIF"]
  B -->|"pipeline keeps EXIF<br/>(observed: convert -resize)"| D["Copy with EXIF intact"]
  B -->|"someone rewrites tags"| E["Copy whose EXIF says<br/>what the editor chose"]
  C --> F["Absence = default outcome,<br/>not evidence of hiding"]
  D --> G["Presence = a claim,<br/>not proof"]
  E --> G
```

#### Worked example (lab artifact)

> **Honest label on the artifact.** I could not run `exiftool` or fetch archived challenge files in my authoring environment (no network, tool not installed). So the observed values below come from a **synthetic lab image I generated**, read back with Python/Pillow and ImageMagick. These are the only tools I ran. The `exiftool` commands are correct usage but are **not executed by me**. Record your own output. In the Exit Check you repeat the drill on one retired-challenge image, which is what makes this unit count.

**Step 1. Collect safely (decision: work on a copy, hash first).** Environment: `debian:12` or `kali-rolling`, package `libimage-exiftool-perl`. Run `exiftool -ver` and write the version in your ledger.

```bash
apt-get update && apt-get install -y libimage-exiftool-perl
cp case.jpg work.jpg
sha256sum case.jpg work.jpg | tee hashes.txt
exiftool -a -G1 -s work.jpg | tee work.exif.txt
```

*Why each flag:* `-a` shows duplicate tags, `-G1` prints which group each field came from, `-s` prints short tag names you can paste into a ledger. Reading does not modify the file, but copy anyway because write commands do.

*Alternatives rejected:*

- `strings`: finds text but not field structure.
- `file`: names the type only.
- `identify -verbose` (ImageMagick): partial coverage.
- Online EXIF viewers: they require uploading the image to a third party, which breaks your non-contacting setup and can leak the file.

**Step 2. Build the lab sample and read it back (observed).** Environment of observation: Ubuntu 24.04, Python 3, Pillow 13.0.0.

```python
from PIL import Image, ExifTags
img = Image.new("RGB",(320,240),(90,140,200))
ex = Image.Exif()
ex[0x010F]="LabCam"; ex[0x0110]="Model-1"; ex[0x0131]="lab-script"
ex[0x0132]="2020:01:01 10:00:00"
sub = ex.get_ifd(0x8769); sub[0x9003]="2020:01:01 10:00:00"; ex[0x8769]=sub
gps = ex.get_ifd(0x8825)
gps[1]="N"; gps[2]=(14.0,35.0,0.0); gps[3]="E"; gps[4]=(120.0,58.0,0.0)
ex[0x8825]=gps
img.save("original.jpg", exif=ex)
```

If you prefer to stay inside the container with `exiftool` only, this is the equivalent (not run by me):

```bash
exiftool -Make=LabCam -Model=Model-1 -DateTimeOriginal="2020:01:01 10:00:00" \
  -GPSLatitudeRef=N -GPSLatitude=14.5833 -GPSLongitudeRef=E -GPSLongitude=120.9667 blank.jpg
```

**Observed read-back of `original.jpg`:**

```
Make: LabCam | Model: Model-1 | Software: lab-script
DateTime: 2020:01:01 10:00:00 | DateTimeOriginal: 2020:01:01 10:00:00
GPSLatitude: (14.0, 35.0, 0.0) N | GPSLongitude: (120.0, 58.0, 0.0) E
```

The GPS values are degrees, minutes, seconds. Convert: $14 + \tfrac{35}{60} + \tfrac{0}{3600} \approx 14.5833$ and $120 + \tfrac{58}{60} \approx 120.9667$. That is a point in the Metro Manila area. This is a **claim** about a synthetic image, not a place anyone stood.

**Step 3. Simulate three pipelines (observed).**

| Copy | How it was made | Fields remaining |
| --- | --- | --- |
| `reuploaded.jpg` | Re-saved with Pillow, no `exif=` argument | **None.** Read-back was an empty dictionary. |
| `resized_keep.jpg` | `convert original.jpg -resize 50%`  (ImageMagick 6.9.12-98) | **Kept.** Make, Model, Software, GPS and capture time all present, at 160×120. |
| `resized_strip.jpg` | `convert original.jpg -resize 50% -strip` | **None.** No EXIF fields, no GPS, no capture time. |

All three files have different SHA-256 hashes from the original, so a hash match only proves a byte-identical copy. A re-encoded copy will never match.

**What this teaches:** re-encoding or resizing does *not* automatically remove EXIF. Whether the fields survive depends on whether the pipeline *explicitly drops* them. That is a policy choice by whoever runs the pipeline, so you cannot predict it from "it was resized". You test it on the copy you actually have.

---

#### The failed path: a wrong hypothesis, killed

I then edited the lab image's tags (capture time to `2015:06:30 23:59:59`, GPS to $48 + \tfrac{51}{60} + \tfrac{30}{3600} \approx 48.8583$, $2 + \tfrac{17}{60} + \tfrac{40}{3600} \approx 2.2944$). **Observed read-back of `edited.jpg`:**

```
DateTime: 2020:01:01 10:00:00        DateTimeOriginal: 2015:06:30 23:59:59
Software: lab-script   Make: LabCam   GPS: 48°51'30" N, 2°17'40" E
```

|  | Hypothesis | Evidence for | Evidence against |
| --- | --- | --- | --- |
| **H1** (wrong) | "This image was taken on 2015-06-30 at those coordinates." | The fields say so. | `DateTime` still reads 2020 and `Software` names a script, so something other than a camera wrote this file after capture. |
| **H2** | "The fields were edited." | The two timestamps disagree, and `Software` is not camera firmware. | A careful forger fixes all fields together, so H2 is not proven by this alone. |

**Misconception corrected:** EXIF is not ground truth. Note the limit of the internal check: a competent editor leaves no disagreement, so *internal consistency does not confirm a claim*. You need something outside the file.

**Independent observation that catches it:** a third-party, *dated* copy of the **same file** that existed before the claimed capture time. If a snapshot or page captured earlier than the EXIF time contains an image with the same hash, the EXIF time is wrong. Remember from earlier units that a snapshot proves existence *at that capture time*, not authorship. For coordinates, the equivalent check is the persona's or challenge's own stated location, which must agree with the GPS or the GPS drops to **Unverified**. Checks that use what the picture itself shows come in later units.

**Wrong-by-accident cases (no forger needed):** a camera clock that was never set can write a default date, and a phone can report a stale or cached position. Both are honest errors with the same effect on your answer.

---

### Faded Example

Use the **observed `edited.jpg` read-back above** and write the ledger for the capture-time claim. Fill the blanks.

| Step | Your move |
| --- | --- |
| 1. Claim | Capture time is 2015-06-30 23:59:59 |
| 2. Source & capture artifact | `work.exif.txt` and `hashes.txt`, plus retrieval time |
| 3. Status label | `____` |
| 4. Competing hypothesis | `____` |
| 5. Overturn condition | `____` |
| 6. What I will not claim | `____` |

> [!question]  
> Fill rows 3 to 6, with one sentence each.

> [!check]- Answer & Why  
> 3. **Unverified.** One self-asserted source, with no corroboration yet.  
> 4. The fields were rewritten after capture. Support: `ModifyDate`/`DateTime` is later than the claimed capture time, and `Software` names a script rather than camera firmware.  
> 5. A dated third-party copy with the **same hash** from *before* 2015-06-30 would overturn the time claim. A second independent source placing the persona elsewhere would overturn the GPS claim.  
> 6. That the *photographer* was at those coordinates, or that the image was *authored* then. Metadata at best supports "this file says so", and the status stays **Unverified** until the independent observation exists.
>
> The point of the exercise is the pairing: every claim row gets a rival and an overturn condition (ch01.it02), and the label only moves when independent evidence arrives (ch00.it02).

---

### Boundary Conditions & Failure Modes

| Situation | What goes wrong | Do instead |
| --- | --- | --- |
| Empty `exiftool` output | You infer "scrubbed" or "hidden." | Record "no EXIF present in this copy" as a **Confirmed** fact about the copy, then ask where the copy came from. |
| Multiple copies of one image | The copy you hold may be the stripped one, not the original. | Hash every copy and log which one you read. |
| Timestamps agree, GPS present | Looks airtight, so you stop. | Agreement within one file is still **one** source. |
| Self-hosted vs platform-hosted | Wrong expectation of survival. | **PH angle:** agency press pages and regional news sites that host their own images may keep fields, while images re-encoded through social media pages usually do not. **[Unverified]** for any specific site. Test each copy you hold. |
| Embedded thumbnail | A cropped image can carry a thumbnail of the *uncropped* original. | Check `exiftool -a -G1 -ThumbnailImage`. If present, extract and treat as a lead, **Unverified**. |
| Real private person's data surfaces | Collection exceeds your purpose. | Redact it in the ledger, stop that line of work, and note it. RA 10173 expects processing to be lawful, proportionate, and tied to a stated purpose. |

A well-known public example of metadata surviving a self-hosted publish is the 2012 Vice photo of John McAfee, widely reported to have carried GPS coordinates in its EXIF. I haven't re-verified it here; treat it as background, not as an artifact to cite.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (15 min).** In a clean Debian/Kali container with `libimage-exiftool-perl` installed, take one *retired* CTF image you are permitted to use (or your own consenting photo). Make two copies: one resized with `convert ... -resize 50%` and one with `-strip` added. **First write your prediction** for which of capture time, device, and GPS survive in each. Then run `exiftool -a -G1 -s` on all three. Write one ledger row for the capture-time claim, with a status label, a rival hypothesis, and an overturn condition.
>
> **Transfer.** A challenge gives you a single image whose EXIF GPS says one city, while the challenge text says the photographer lives in another. `DateTime` and `DateTimeOriginal` agree and `Software` is a camera firmware string. Which do you trust, what status does each claim get, and what is your next step?

> [!check]- Answer & Why  
> **Unassisted problem.** Expected outcome by observed behaviour: the plain resize keeps the fields and `-strip` removes them. Because it depends on the tool's defaults, check against your own output and update your prediction if it surprises you. Your ledger row should read: claim, source `work.exif.txt`, retrieval time, hash, **Unverified**, rival "tags edited after capture," overturn condition "a dated, same-hash copy before the claimed time."
>
> **Transfer.** Trust neither automatically. The GPS is **Unverified**, and the challenge text's location is also a self-asserted claim. Two conflicting claims is the case for competing hypotheses: (a) the GPS is real and the text is wrong, (b) the text is right and the GPS was edited or stale. Agreement between `DateTime` and `DateTimeOriginal` and a camera-style `Software` string makes (b) *slightly* less likely but does not exclude a careful edit. The next step is to find a **second independent source** for either location (a dated third-party copy of the same file, or a record outside the file), within your remaining timebox. If none appears in time, state your answer with low confidence and list what would overturn it.

---

### Retention Anchors

**Decision triggers**

- Image in the prompt asks about *when / device / where* → run `exiftool -a -G1 -s` on a **copy**, after hashing.
- Output empty → log "no EXIF in this copy," then ask how this copy arrived.
- Output present → label every field **Unverified** until independently supported.
- Ten minutes with no ledger row → stop and re-triage.

**Invariants**

- Metadata is a self-asserted claim, never ground truth.
- Survival depends on whether a pipeline explicitly drops fields, not on re-encoding alone. Test the copy you have.
- One file is one source, however many fields agree.
- Every claim row carries a rival hypothesis and an overturn condition.

**Common error traps**

- "No metadata means someone hid it." It usually means a default pipeline dropped it.
- "The timestamp is the truth." It is the device's clock reading, or an editor's choice.
- Treating a hash mismatch between copies as tampering. Re-encoding always changes the hash.
- Forgetting RA 10173: coordinates, serial numbers, and owner fields of a private person are personal information, so keep to fictional or consenting subjects.
