## Reverse image search and provenance

### Advance Organizer

**Goal.** You are handed an image attached to a claim ("this shows X, taken at Y"). Within a 25-minute box, you will find the earliest dated appearance of the image across at least two engines. You will reject look-alike matches by naming the detail that differs. You will write a status label (Confirmed / Inference / Speculation / Unverified) and the one finding that would overturn it.

**Two refreshers.**

- **ch03.it01:** metadata inside a file (capture time, device, GPS) is self-asserted and editable, and platforms often strip it. It is a lead, never proof.
- **ch00.it01:** an image in which a living person is identifiable is, in general, personal information under RA 10173. Collection must be lawful, proportionate and purpose-bound, and in this course only retired challenges and fictional or consenting personas are in scope.

**Terms you will meet (defined once, used throughout).**

- **Reverse image search:** you give an engine a picture instead of words, and it returns pages containing the same or similar pictures.
- **Perceptual fingerprint:** a short number summarising what an image *looks like*, not its exact bytes. A resized or recompressed copy gets nearly the same number. TinEye describes computing such a fingerprint for your image and comparing it with the fingerprints of every other image in its index. [mozilla](https://addons.mozilla.org/en-US/firefox/addon/8922)
- **Indexed / crawl date:** an engine's crawler found and recorded a page. The crawl date is when the crawler first saw it, not when the image was made.

**When this applies.** Use it whenever an image arrives with a claim about *what event, when, or where*. Skip it when the question is purely about a person's identity (a later topic, and a privacy hazard).

**Timebox (novice).** 25 minutes per image: 10 for engines, 5 for the same-photo check, 5 for dating, 5 for the ledger.

**Stop and re-triage if:** three engines and 10 minutes give no candidate older than the claim. Do not write "original." Crop to the main subject and retry once (5 minutes). Then record **Unverified** and move to the next sub-question.

> [!question] Entry Prediction  
> During Hurricane Sandy (October 2012) you receive a photo of a huge dark storm cloud behind the Statue of Liberty. You upload it to one engine. The top result is a news article about Sandy showing the same picture. Is that the origin of the image? What do you do next?
>
> > [!check]- Answer & Why  
> > No. The top result is the most *visible* copy, and it sits on a page about the very event the claim names, so it only confirms the claim's own story. Snopes traced the viral picture to a digital merge of a Statue of Liberty photo with a separate photo of a Nebraska supercell thunderstorm taken by Mike Hollingshead on 28 May 2004. That composite was shared tens of thousands of times and kept being shared as real. Next step: look for *older* dated copies, not more copies of the popular one. [snopes](https://www.snopes.com/fact-check/the-imperfect-storm/)[fox13now](https://www.fox13now.com/2012/10/29/incredible-photo-of-sandy-behind-statue-of-liberty-its-fake)

### Conceptual Why + Worked Example

**Why the procedure works.** Three facts drive every step:

1. Engines match fingerprints, not captions. They find pictures, but they cannot tell you whether the caption is true.
2. Engines rank by their own relevance rules, so the top result is not the earliest one. TinEye offers a sort called Oldest, but that sort uses the date TinEye first found a copy, not the photographer's publication date, so the oldest indexed result is not necessarily the source. [eagle](https://en.eagle.cool/blog/post/find-image-source)
3. Falsifying is cheap and proving is expensive. **One** dated appearance *before* the claimed event kills "this was taken during the event." Proving "this is the original" needs authorship evidence that a search rarely gives you.

So "earliest appearance" and "most popular appearance" are different things, and neither is the origin. Coverage also differs by engine. One practical guide notes that services index different images, and gave an example where Bing guessed a wrong subject for the same photo and returned look-alike scenery. That is why you use at least two engines. [eagle](https://en.eagle.cool/blog/post/find-image-source)

```mermaid
flowchart TD
  A[Image plus a claim about what, when, where] --> B[Preserve - save file, sha256, screenshot the post]
  B --> C[Run 2 or more engines, sort by Oldest where offered]
  C --> D{Candidate - same photo or look-alike?}
  D -->|look-alike| E[Reject and name the discriminating detail]
  D -->|same photo| F[Classify each date - crawl, upload, in-image stamp]
  F --> G{Dated copy before the claimed event?}
  G -->|yes, two independent copies| H[Confirmed - not new]
  G -->|yes, only one copy| I[Inference - not new]
  G -->|none found| J[Unverified - absence is not originality]
  H --> K[Write the overturn condition in the ledger]
  I --> K
  J --> K
```

#### Worked example: Typhoon Rolly, November 2020 (real, publicly archived fact-check)

**Artifact.** Super Typhoon Rolly (Goni) made landfall on 1 November 2020. Facebook users then posted photos, captioned "prayfor #Bicol," allegedly showing its destruction. VERA Files found that only one of the images actually showed Rolly's aftermath. [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')

**Sub-question (answerable form):** "Was this photograph taken during Rolly? Give the earliest dated appearance."

**Competing hypotheses.**

- **H1:** new, from Rolly.
- **H2:** older, from another storm.
- **H3:** composite.
- **H4:** a look-alike confusion. Mud-and-debris scenes from different storms resemble each other.

> **Reproducibility note.** Engine result screens change over time, so I do not reproduce them. Everything below about what the engines and archives showed comes from VERA Files' published report, and I opened that report, not the archives. In your ledger those rows stay **Secondary** until you capture the pages yourself.

| Step | Action | Decision and rationale |
| --- | --- | --- |
| 1. Preserve | Save the image, run `sha256sum`, screenshot the post (clean browser profile, no logged-in accounts) | Capture at collection time. The post may be deleted. |
| 2. Search | Run Google Lens, TinEye (sort **Oldest**), Bing, Yandex. Record engine, time, and the oldest dated candidate | Rejected: one engine, because silence from one index proves nothing. Rejected: keyword search on the caption, because the caption is the claim being tested. |
| 3. Triage candidates | For each candidate, ask "same photograph or look-alike?" and name a fixed detail (see lab below) | Reming and Rolly damage look alike, so H4 is live. |
| 4. Classify dates | Label each date as upload, crawl, or in-image stamp | They are different kinds of evidence (ch02.it02, ch03.it01). |

**Photo A (house submerged in mud near Mayon Volcano).**

- VERA found it had been online for at least ten years, hosted by a DILG site and by Bicol Home Page. [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
- Metadata from both copies, read with FotoForensics, gave a shot date of 4 December 2006. Bicol Home Page described it as Typhoon Reming's aftermath, and Reming made landfall on 30 November 2006. [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
- Two independent publishers, both older than Rolly by roughly a decade, make this **Confirmed (not from Rolly)**.
- The shot date of 4 December 2006 is only **Inference**, because it is self-asserted metadata (ch03.it01).

**Photo B (muddy creek with fallen wires).**

- The image carries a burned-in stamp reading "2006 12 2." Its earliest traceable copy is an archived Panoramio post (a now-defunct photo-sharing site) uploaded on 1 November 2007 by a user named "epinito," titled "Devastation of Super Typhoon Reming (Durian)." [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
- One archived upload plus a self-asserted stamp gives only **Inference (predates Rolly)**.
- An archive capture shows *existence at a time*, not authorship. "epinito" is the earliest *uploader*, not a proven photographer. Authorship for B stays **Unverified**.

**The failed path.**

- **Wrong hypothesis:** "These posts appeared within hours of landfall and the scene fits Bicol, so H1 holds."
- **Killer evidence:** dated copies from 2007 and earlier.
- **Misconception corrected:** a plausible look and fast posting do not make an image new.

#### Look-alike lab: runnable, with observed output

Engines do not expose their numbers, so this lab models the *behaviour*. It also lets you test a candidate you have saved.

- **Base image:** Ubuntu 24.04.5 LTS, the sandbox where I ran it. Your CTF 00 lab is Debian/Kali. These are pure-Python wheels, so I expect the same commands to work there. [Inference] Your hash values may differ slightly if your JPEG decoder differs. If they do, record yours.
- **Packages:** `pillow==11.1.0`, `imagehash==4.3.2`, `scikit-image==0.25.2`. These pulled in numpy 2.5.5 and scipy 1.18.1.
- **Samples (not a challenge, labelled as such):** scikit-image's bundled `chelsea` (a cat photo, CC0, Stefan van der Walt) and `coffee` (CC0, Rachel Michetti). Per their docstrings, both carry no copyright restrictions.

```bash
python3 -m venv /tmp/lab && . /tmp/lab/bin/activate
pip install "pillow==11.1.0" "imagehash==4.3.2" "scikit-image==0.25.2"
cat > phash_lab.py <<'EOF'
import hashlib, io
from PIL import Image, ImageOps
import imagehash
import skimage.data as d

def sha(b): return hashlib.sha256(b).hexdigest()[:16]
def png_bytes(im):
    b = io.BytesIO(); im.save(b, "PNG"); return b.getvalue()

orig  = Image.fromarray(d.chelsea())
other = Image.fromarray(d.coffee())
small = orig.resize((orig.width//2, orig.height//2))
b = io.BytesIO(); small.save(b, "JPEG", quality=50); b.seek(0)
laundered = Image.open(b).convert("RGB")
mirrored  = ImageOps.mirror(orig)
edited    = orig.copy(); edited.paste((128,128,128), (300, 200, 345, 230))

cands = [("orig", orig), ("laundered(50%,JPEG q50)", laundered),
         ("mirrored", mirrored), ("edited(grey block)", edited),
         ("different photo (coffee)", other)]
ho = {n: (imagehash.phash(i), imagehash.dhash(i)) for n, i in cands}
print(f"{'candidate':28s} {'sha256[:16]':18s} {'pHash dist':>10s} {'dHash dist':>10s}")
for n, i in cands:
    p, dh = ho[n]
    print(f"{n:28s} {sha(png_bytes(i)):18s} {ho['orig'][0]-p:>10d} {ho['orig'][1]-dh:>10d}")
EOF
python3 phash_lab.py
```

Observed output:

```
candidate                    sha256[:16]        pHash dist dHash dist
orig                         9540e8d656047041            0          0
laundered(50%,JPEG q50)      c09011d5a5d08e3b            0          0
mirrored                     10de73e338d9ce50           30         33
edited(grey block)           946bd7f36f929970            2          0
different photo (coffee)     1b334876bab6bccd           30         38
```

**How to read it.** "Dist" is the number of differing bits out of 64, so 0 means identical fingerprints.

| Row | What it shows | Consequence |
| --- | --- | --- |
| laundered | The byte-level SHA-256 changed completely, but the fingerprint distance is 0 | This is why engines use perceptual fingerprints: platforms resize and recompress constantly |
| edited | Distance 2 and 0 despite a changed region | **Look-alike false match:** "near-identical" does not mean "same picture." You need a named discriminating detail |
| mirrored | Distance 30, the same as the unrelated coffee photo | A flipped copy can look "different" to a fingerprint. Search the flipped version too |

**Real-world mirror case.** VERA Files traced a landslide clip that circulated as Philippine typhoon footage to an Indonesian Facebook upload dated 21 June 2016. The circulating reel had been cropped and mirrored. [verafiles](https://verafiles.org/articles/vera-files-fact-check-fb-reel-of-a-landslide-not-in-the-philippines)

### Faded Example

Another Sandy-week image, a wave towering over the Statue of Liberty. Fill the blanks, then open the answer.

> [!question] Complete the ledger row  
> Claim: "Storm surge hitting the Statue of Liberty during Sandy."
>
| Field | Your entry |
| --- | --- |
| Hypotheses | H1 new / H2 recycled / H3 ___ |
| Diagnostic evidence | A dated source *before* ___ |
| Date type of that source | ___ (upload / crawl / stamp) |
| Independent sources found | NPR and Snopes. Are they independent of each other? ___ |
| Status | ___ |
| Overturn condition | ___ |
>
> > [!check]- Answer & Why
> >
> > - **H3:** composite or staged scene. The evidence points elsewhere, but you list it so it is tested rather than ignored.
> > - **Diagnostic evidence:** a dated source before 29 October 2012 showing the same frame.
> > - **Date type:** a film-industry attribution, not a crawl date. Snopes calls the image a promotional still from the 2004 film *The Day After Tomorrow*, and NPR likewise described it as a still from that film.
> > - **Independence:** partly. Two outlets agreeing is weaker if one copied the other, so record that you have not shown they investigated separately. Cite Snopes as primary reasoning and NPR as a consistent second.
> > - **Status:** **Confirmed (not a Sandy photograph)** if you can retrieve a pre-2012 film still of the same frame yourself. Otherwise **Inference**, because you are relying on reports.
> > - **Overturn condition:** a verified photographer's original dated during Sandy that matches the frame. A film still cannot be a Sandy photograph, so this condition is very unlikely, and writing it down is still mandatory. [snopes](https://www.snopes.com/fact-check/the-imperfect-storm/)[NPR](https://www.npr.org/2012/10/30/163981223/social-media-thrived-during-sandys-worst)

### Boundary Conditions & Failure Modes

**1. "No match means it is original."**

- In a Typhoon Ulysses fact-check, VERA Files traced the flooded-Cagayan photo to a Facebook post dated 6 December 2019 from the Cagayan Provincial Information Office. The companion "before" photo could not be traced via online search. [verafiles](https://verafiles.org/?p=63642)
- The claim collapsed because of the *traced* image. The untraced one proves nothing either way.
- Rule: silence is **Unverified**, never "original."

**2. The caption on a matching copy can be wrong while the pixels match.**

- Snopes notes the Hollingshead supercell photo has circulated many times as showing a variety of different storms around the world. [snopes](https://www.snopes.com/fact-check/the-imperfect-storm/)
- Your engine will correctly return many copies, each with a different false story.
- Corroboration catches this. Trust the photographer's dated original and the independent fact-check, not the caption.

**3. Look-alikes in both directions.**

- A hash-near match with one changed detail (lab "edited") is a false "same."
- A mirrored or cropped copy is a false "different."
- The discriminating-detail test, with the local diff below, is how you decide.

**4. Date-type confusion.**

- Crawl date, upload date and in-image stamp answer different questions.
- Only an upload or publication date from an independent third party can falsify "new."

**Local diff: finding the changed detail.**

Same environment as above. You hold a half-size, JPEG q50 copy of the *edited* image, and you compare it with the candidate original.

```python
import io
from PIL import Image, ImageFilter
import numpy as np
import skimage.data as d

orig = Image.fromarray(d.chelsea())
edited = orig.copy(); edited.paste((128,128,128), (300, 200, 345, 230))
small = edited.resize((edited.width//2, edited.height//2))
b = io.BytesIO(); small.save(b, "JPEG", quality=50); b.seek(0)
held = Image.open(b).convert("RGB").resize(orig.size)

g1 = orig.convert("L").filter(ImageFilter.GaussianBlur(3))
g2 = held.convert("L").filter(ImageFilter.GaussianBlur(3))
diff = np.abs(np.asarray(g1, dtype=int) - np.asarray(g2, dtype=int))
for t in (60, 40, 25, 15, 10):
    ys, xs = np.where(diff > t)
    print(f"threshold {t}: pixels={len(xs)}",
          (int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())) if len(xs) else "none")
```

Observed output:

```
threshold 60: pixels=0 none
threshold 40: pixels=0 none
threshold 25: pixels=55 (305, 202, 330, 226)
threshold 15: pixels=553 (300, 199, 333, 230)
threshold 10: pixels=726 (299, 198, 335, 231)
```

The true edit was the box (300, 200, 345, 230). A strict threshold found nothing, because the overwritten area averaged RGB about (146, 109, 77), close in brightness to the grey patch. This is a second failure path. "No difference found" at one threshold is not "no difference." Lower the threshold before concluding the images are the same. If a low threshold lights up the whole frame, you have found noise, not a detail.

**5. The Data Privacy Act boundary for images of private individuals.**

- Uploading an image to an engine is a disclosure to a third party. Assume the engine may retain it, and check its terms. [Unverified: policies vary]
- A face of an identifiable private person is, in general, personal information. Images that reveal things like health or children may be sensitive personal information. [Inference, not legal advice]
- **Proportionality:** crop to the minimum region the question needs and drop bystander faces. In this course, search only retired-challenge images or fictional or consenting personas.
- **Purpose-bound:** the question is "when did this scene first appear?" It is not "who is this person?"
- Practical note: many of VERA's Philippine cases involve disaster images. One typhoon fact-check traced photos to a 151-photo Facebook album published by an Iligan native on 17 December 2011. Albums like this can contain identifiable people. Record the page and date, not extra detail about the individuals. [verafiles](https://verafiles.org/?p=64681)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (Typhoon Odette, December 2021)  
> Facebook posts claim photos show damage from Typhoon Odette. A reverse search leads to a Facebook album published on 17 December 2011 by an Iligan native. It has 151 photos about Tropical Storm Sendong.  
> (a) What status do you give "these photos are from Odette"?  
> (b) What status do you give "these photos are from Sendong"?  
> (c) Does the album's uploader count as the photographer?  
> (d) What second source would you seek?
>
> > [!check]- Answer & Why  
> > VERA Files concluded that the photos were ten years old and showed Sendong's aftermath. The original photos were traced to the 2011 album.
> >
> > - **(a)** False, so write it as **Confirmed (not from Odette)** only if you retrieve the album page or an equivalent yourself. A second independent dated copy would make that robust. Until then it is **Inference**, resting on a secondary report.
> > - **(b)** **Inference.** A 2011 upload with a Sendong description supports it, but the uploader's own caption is self-asserted.
> > - **(c)** **Unverified.** An album shows existence at a time, not authorship (ch02.it02).
> > - **(d)** An independent publication, such as local news from December 2011, or a photographer's statement. [verafiles](https://verafiles.org/articles/vera-files-fact-check-10-year-old-photos-falsely-passed-effe)[verafiles](https://verafiles.org/?p=64681)

> [!question] Transfer case: the one genuine Rolly photo  
> In the same Rolly fact-check, one image was real. It was first uploaded by the Be An INQUIRER Twitter account just a few hours before the false posts. Suppose your engines find no older copy of it. Write its status and overturn condition. Does "no older copy found" make it original?  
> [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
>
> > [!check]- Answer & Why  
> > "No older copy" does not make it original, since silence is never evidence (Boundary 1). What *supports* the claim is a dated, third-party first appearance from an outlet that publishes citizen photos. That is consistent with "taken during Rolly." Status: **Inference** from one source, upgraded toward **Confirmed** by a second independent account of the same scene or by the uploader's own capture information (checked with exiftool, noting that it is self-asserted). Overturn condition: any dated copy from before 1 November 2020, or a duplicate with a different earlier caption.

### Retention Anchors

**Decision triggers**

- Image plus a claim: run at least two engines and sort by oldest *before* reading any caption.
- Best match is a post about the claimed event: treat it as most popular, not earliest, and keep searching.
- Only one dated appearance: **Inference** at most.
- A candidate looks right: name one fixed detail that matches, or reject it.

**Invariants**

- One independent dated appearance before the event can falsify "taken during the event."
- Nothing found proves origin or authorship.
- Crawl date, upload date and in-image stamp are three different kinds of evidence.
- Every ledger row ends with an overturn condition.

**Error traps**

- Trusting the caption on a matching copy.
- Reading TinEye's Oldest as the creation date.
- Writing "original" because nothing older was found.
- Treating a near-identical fingerprint as proof of the same picture.
- Searching only the unflipped image.
- Uploading a private person's uncropped face to a third-party engine.

**Next unit:** working out where a photo was taken from what is visible inside it.
