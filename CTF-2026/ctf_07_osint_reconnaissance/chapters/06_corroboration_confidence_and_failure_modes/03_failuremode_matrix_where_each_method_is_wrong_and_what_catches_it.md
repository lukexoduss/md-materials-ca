## Failure-mode matrix: where each method is wrong and what catches it

### Advance Organizer

**Where you are.** This is Chapter 6, unit 20 of 23. You can already run seven kinds of collection: search operators, archives, file metadata, reverse image search, WHOIS/DNS, handle pivots, and registries. This unit asks the opposite question for each one: **when does it hand you a wrong answer, and what do you check next?**

**Four things you already have:**

- *Overturn condition (ch06.it02):* you state confidence as low, moderate, or high, and write the observation that would change your answer.
- *File metadata (ch03.it01):* fields like camera, capture time, and GPS are the file describing itself, and anyone can edit them.
- *Shared infrastructure (ch04.it03):* an IP address or CDN can sit in front of many unrelated sites, so a link between infrastructure and a person is not ownership.
- *Identity collision (ch05.it01):* a handle or name that matches in two places may belong to two different people.

**Three new ideas:**

- **Decoy (planted or staged artifact):** content placed so that a collector will find it and believe it. The author may be the target, an adversary, or a challenge designer.
- **Stale-data failure:** the source was once correct, but the world or the source's own record moved on and you read the old state as the current one.
- **Failure-case / check pair:** for each method, one concrete case where it returns a wrong answer, paired with the second check that exposes it.

**Timebox for a novice:** 45 minutes. That is about 10 minutes on the matrix, 20 on the bench run, and 15 on the exit check.

**Stop and re-triage if** you have spent 10 minutes on a single matrix row, or a bench command errors twice. Read the observed transcript instead and move on.

> [!question] Entry Prediction  
> A target wants to mislead you using *only* the metadata inside a photo file. (1) What would they have to do? (2) Would the file itself show you the deception? Commit to an answer before opening the check.

> [!check]- Answer & Why  
> (1) They only have to rewrite the fields (camera, time, GPS). The file stores them as plain values, with no signature to break. (2) Usually no. A faked field looks identical to a real one because the file is the only witness for its own contents. Only a check that comes from *outside* the file can contradict it. You will see this happen in the bench run below.

### Concrete-to-Abstract Model

**Concrete case.** In April 2016, journalist Kashmir Hill reported that a commercial IP-geolocation database, MaxMind's, had mapped about 600 million IP addresses to one house in rural Kansas. The reason was a design default. When the database knew only that an address was somewhere in the US, it pointed to the center of the country. For years, people chasing scammers and stolen devices arrived at that property, including police. The tool did not malfunction. It answered a question it could not really answer, with a precise-looking coordinate. [The Country +2](https://www.nzherald.co.nz/the-country/news/how-a-quiet-us-home-wound-up-with-600-million-ip-addresses-and-a-world-of-trouble/BRXF7QZJMVPO4ZVOX6XBTNMRZM)

**Representational view.** Every method returns a *claim* with an origin. The claim fails in a small number of ways, and each failure points to a different second check.

```mermaid
flowchart TD
  A["Method returns a claim"] --> B{"Who or what produced the claim?"}
  B -->|"Target or adversary"| C["Decoy risk: planted or staged artifact"]
  B -->|"Database or registry"| D{"How old is the data?"}
  B -->|"Match by name, handle or face"| E["Collision risk: label matched, entity not"]
  D -->|"Unknown or older than the event"| F["Stale-data risk"]
  D -->|"Known and current"| G["Still check defaults and false precision"]
  C --> H["Second path: different origin AND different failure mode"]
  E --> H
  F --> H
  G --> H
  H --> I["Paths agree: raise confidence one step"]
  H --> J["Paths disagree: log both, find the weaker origin"]
```

**Invariant.** A second source corroborates only if its *origin* and its *way of failing* both differ from the first. Two fields in the same file, or two sites quoting the same post, are one source counted twice.

#### The matrix

| Method | Case where it is wrong | Why | Check that catches it | Anchor |
| --- | --- | --- | --- | --- |
| Search operators | A quoted phrase returns many hits, all copies of one post, or a snippet of text since edited | Circular origin; stale index | Trace each hit to its origin; compare against capture date | Pattern (no archived case chosen); exit-check practice |
| Archive snapshot | Reader infers the owner wrote what the snapshot shows | Shows existence at a time, not authorship; gaps | Second capture path plus a third-party attribute | Pattern |
| File metadata | Camera, time, GPS all agree and all were typed by hand | Self-asserted, so decoy | Scene check outside the file (landmarks, shadows, satellite vs street) | Bench run below; MH17 imagery |
| Reverse image | Earliest or most popular hit is a re-upload or a look-alike | Visual match, not same source | Non-visual attribute: dated third-party record | Pattern |
| WHOIS / DNS / IP | An IP "located" at a house; a shared host blamed for a tenant | Database default; co-tenancy | Block holder via RDAP and hosting ASN; look for many unrelated IPs at one coordinate | Kansas case above |
| Handle or name pivot | Same name, different person | Identity collision | Third-party attribute plus a second, unshared selector | Tripathi case below |
| Registry | "No record" read as "never existed"; same name read as same entity | Stale or lapsed record; scope | A different registry covering the same entity, plus date fields | DTI business-name rules below |

> [!warning] Philippine Data Privacy Act boundary (RA 10173)  
> A registry row that names a person, such as a sole proprietor's business-name record, is **personal information**. It does not become free to compile because it is "public". Processing must still have a legitimate purpose, be transparent, and be proportionate. In this course you work on retired challenges and on fictional or consenting personas only. Nothing here asks you to look up a real private individual. Sensitive personal information (health, government IDs, and similar) stays out of any ledger.

### Worked → Faded Practice + Misconception Repair

#### Worked example A: a decoy image (real, archived, retired)

**Artifact.** On 21 July 2014, the Russian Ministry of Defence presented satellite images at a press briefing about the MH17 shootdown. In May 2015, Bellingcat published a forensic analysis of them. [slideshare](https://www.slideshare.net/slideshow/forensic-analysis-ofsatelliteimagesen/48885382)[bellingcat](https://www.bellingcat.com/news/uk-and-europe/2015/05/31/mh17-forensic-analysis-of-satellite-images-released-by-the-russian-ministry-of-defence)

**Step 1, read the file's own claims.** Bellingcat reported that metadata tags showed the images had been edited and compressed in Adobe Photoshop CS5. [themoscowtimes](https://www.themoscowtimes.com/archive/report-russias-defense-ministry-doctored-mh17-satellite-images)

- *Wrong hypothesis:* "The Photoshop tag proves the scene was fabricated."
- *What kills it:* the tag shows only that the file passed through that program. Cropping and recompression would leave the same tag. It proves a path, not a falsehood.
- *Alternative rejected:* stopping at the tag and publishing "doctored" would have been a metadata-only conclusion, and metadata is self-asserted.

**Step 2, move to a check outside the file.** The stronger line of evidence compared ground features in the MoD images against dated imagery collected separately. Bellingcat matched the size of a pool and crop patterns to Google Earth images from about a month earlier. Later, Bellingcat bought DigitalGlobe imagery of 17 July 2014, collected at 11:08 a.m. local time, and found clear discrepancies with the MoD image. [themoscowtimes](https://www.themoscowtimes.com/archive/report-russias-defense-ministry-doctored-mh17-satellite-images)[bellingcat](https://www.bellingcat.com/news/europe/2015/06/12/july-17-imagery-mod-comparison/)

**Step 3, test your own independence.** Google Earth and a purchased commercial image may share an upstream satellite provider. Trace each to its origin before counting them as two. [Unverified for this case: I did not trace the provider overlap.]

**Step 4, note contested method.** One image-forensics specialist publicly called parts of the report's image analysis a "how to not do image analysis". That is why the date conclusion should rest on comparison with dated outside imagery, not on error-level analysis or the tag alone. [Inference: my reading of which evidence carried the conclusion.] [bellingcat](https://www.bellingcat.com/news/uk-and-europe/2015/05/31/mh17-forensic-analysis-of-satellite-images-released-by-the-russian-ministry-of-defence)

**Ledger rows** (what I could honestly record from this authoring session):

| Claim | Source URL | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- |
| MoD images misdated and edited | bellingcat.com/news/2015/05/31/mh17-forensic-analysis-of-satellite-images-released-by-the-russian-ministry-of-defence | 2026-12-05, search snippets only | None. Save the full report yourself | Unverified until you read the primary |
| 17 July imagery contradicts MoD image | bellingcat.com/news/europe/2015/06/12/july-17-imagery-mod-comparison/ | 2026-12-05, snippet only | None | Unverified until read |

**Confidence, as a learner reading secondhand:** low to moderate, because you have read reporting *about* the analysis. **Overturn condition:** an independently sourced, dated image from 14 or 17 July showing the same pool and field state as the MoD image.

**Timebox:** 25 minutes to read the primary report and fill the ledger. **Stop and re-triage if** you cannot trace both imagery sources to an origin in 10 minutes. Then label that row Inference.

#### Worked example B: a decoy you can build (bench demonstration)

This is a bench demonstration, **not a retired challenge**. It exists only to show the mechanism, and it makes no claim about any real person.

**Environment.** Ubuntu 24.04.5 LTS container (Debian family), Python 3, Pillow 13.0.0, ImageMagick 6.9.12-98, all as observed. The course tool is `exiftool` (Debian/Kali package `libimage-exiftool-perl`). It was not installed in my sandbox, so I used Pillow, the free equivalent, to write and read the fields. `exiftool -G -a staged.jpg` is therefore **[Unverified: not run here]**.

```bash
mkdir -p /tmp/demo && cd /tmp/demo
python3 - <<'EOF'
from PIL import Image
from PIL.ExifTags import Base, GPS, IFD
img = Image.new("RGB", (64, 64), "gray")
ex = Image.Exif()
ex[Base.Make] = "Canon"
ex[Base.Model] = "Canon EOS 5D"
ex[Base.DateTime] = "2015:01:01 08:00:00"
sub = ex.get_ifd(IFD.Exif)
sub[Base.DateTimeOriginal.value] = "2015:01:01 08:00:00"
gps = ex.get_ifd(IFD.GPSInfo)
gps[GPS.GPSLatitudeRef] = "N";  gps[GPS.GPSLatitude] = (14.0, 35.0, 0.0)
gps[GPS.GPSLongitudeRef] = "E"; gps[GPS.GPSLongitude] = (120.0, 59.0, 0.0)
img.save("staged.jpg", exif=ex)
EOF
sha256sum staged.jpg
python3 - <<'EOF'
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS, IFD
e = Image.open("/tmp/demo/staged.jpg").getexif()
for k,v in e.items():
    if k in TAGS: print("IFD0", TAGS[k], v)
for k,v in e.get_ifd(IFD.Exif).items(): print("Exif", TAGS.get(k,k), v)
for k,v in e.get_ifd(IFD.GPSInfo).items(): print("GPS", GPSTAGS.get(k,k), v)
EOF
convert staged.jpg -strip stripped.jpg
python3 -c "from PIL import Image; print('EXIF fields after strip:', len(Image.open('/tmp/demo/stripped.jpg').getexif()))"
```

Observed output:

```text
c6e3db605a1cd11423ae688df721412d22f9a191fe2b7c24dac1cc278491870b  staged.jpg
IFD0 GPSInfo 152
IFD0 ExifOffset 114
IFD0 Make Canon
IFD0 Model Canon EOS 5D
IFD0 DateTime 2015:01:01 08:00:00
Exif DateTimeOriginal 2015:01:01 08:00:00
GPS GPSLatitudeRef N
GPS GPSLatitude (14.0, 35.0, 0.0)
GPS GPSLongitudeRef E
GPS GPSLongitude (120.0, 59.0, 0.0)
EXIF fields after strip: 0
```

**What this shows.**

- Camera, capture time, and a Metro Manila coordinate all agree, and every value was typed by hand. **Wrong hypothesis of this unit: "fields that agree with each other corroborate each other."** The file is internally consistent and entirely fake. Agreement inside one source is not independence.
- Stripping left zero fields. A platform that strips metadata gives you no evidence either way, so "no EXIF" proves nothing.
- Your hash will differ from mine, because it depends on library versions. Do not try to match it.

**Stale-time trap, same environment:**

```bash
TZ=Asia/Manila date -d '2024-03-09 16:30:00 UTC' '+%F %T %Z (%z)'
```

```text
2024-03-10 00:30:00 PST (+0800)
```

A post shown as 9 March, 16:30 UTC (a Saturday) is 00:30 on Sunday 10 March in the Philippines. Here `PST` is the tz database's abbreviation for Philippine Standard Time, not US Pacific. "Posted on 9 March" is true in UTC and false locally.

**Timebox:** 15 minutes. **Stop and re-triage if** `Image.Exif` or `get_ifd` raises an error. Your Pillow is probably older, so read the transcript above instead of debugging.

#### Faded step

> [!question] Fill in the Kansas row  
> A log claims an IP address "is at 38°N 97°W" per a commercial geolocation database. Write: (a) the origin of the claim, (b) the failure lens, (c) one second path that is independent, (d) a status label and an overturn condition written as an observation.

> [!check]- Answer & Why  
> (a) A commercial database's estimate, not the subscriber or the network operator. (b) False precision from a default placeholder, plus the infrastructure-vs-attribution trap. (c) The RDAP record for the IP block (holder, country, network) and the hosting ASN. These come from the registry that allocated the address, so the origin and the way of failing both differ. A second diagnostic: check whether *many unrelated* IPs resolve to the identical coordinate, which is the tell. (d) Inference at best, likely Unverified, since a database coordinate is one claim. Overturn: RDAP shows the block belongs to a hosting or CDN network, or unrelated addresses share the exact coordinate. Even after MaxMind moved its default point to a lake, reportedly customers do not often update their data, so stale copies of the old coordinate can persist. [muckrock](https://cdn.muckrock.com/outbound_composer_attachments/hexadecim8/106799/Kansas_couple_sues_IP_mapping_firm_for_turning_their_life_into_a_digital_hell__Ars_Technica.pdf)

#### Misconception repair

| Belief | What kills it | Evidence |
| --- | --- | --- |
| "Targets never plant or leave misleading information." | A decoy needs no tool; it needs only a collector who accepts it. | The MoD imagery above; `staged.jpg` |
| "Only tool bugs cause wrong answers." | The database worked as designed and returned its default. The method was wrong, not the software. | Kansas case |
| "A sound method means a correct answer." | A name spread as an identity claim: a Reddit user asked whether a missing student was a bombing suspect, and the claim was false and led Reddit to apologize to the family. The authoritative identification came from outside the crowd, once the actual suspect was identified and caught by law enforcement. | Tripathi case [cacm.acm.org +2](https://cacm.acm.org/?p=224907) |

> [!warning]  
> The Tripathi case is a cautionary record of harm to a real family. Study it as a failure of independent checking, and never as a template for targeting a real person.

#### PH registry: stale data in practice

The DTI Business Name Registration System covers sole-proprietorship names. Its own FAQ states a registration is valid for five years from the date of registration, and a name is registered at a stated territorial scope (barangay, city or municipality, regional, or national). A DTI notice also says it can only provide data on business names registered within the past five years. [dti](https://bnrs.dti.gov.ph/index.php/faq)[foi](https://foi.gov.ph/agencies/dti/executive)

**Question this registry answers:** "Is there a registered sole-proprietorship name, at what scope, and is the registration current?" It cannot answer "does this business exist?" A lapsed name, a corporation (registered with the SEC instead), or a different scope each produces a silent miss. [Unverified: check the live portal for which fields are public today.]

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In worked example B, the camera, timestamp, and GPS all agree. A teammate says, "Three fields agree, so confidence is high." Explain what is wrong with that reasoning, using the terms *origin* and *independence*.

> [!check]- Answer & Why  
> The three fields have one origin: the file describing itself, and here one author typed them all. Agreement among fields that share an origin does not test that origin. It is one claim counted three times, so it is not independent corroboration. Confidence stays low until a path with a different origin and a different way of failing (a scene check against satellite and street imagery, a dated outside record of the photo) agrees with it.

> [!question] Novice transfer, fictional persona  
> A *fictional, consenting* persona in a practice challenge claims to run "Marikit Test Bakery" (invented). A BNRS-style name search returns no active record. A teammate writes: "No such business. Confidence: high." (1) Name the failure mode. (2) Give two independent checks. (3) Give a status label and an overturn condition. (4) State your timebox and re-triage trigger.

> [!check]- Answer & Why  
> (1) Stale or lapsed data, plus scope. Absence from one registry is a silent miss, not proof of non-existence: a registration lapses after five years, the name may sit at a different scope, or the entity may be a corporation that would appear at the SEC instead. (2) Check the SEC for a corporate record, and look for procurement awards (PhilGEPS) or archived copies of the persona's own page with capture dates. Each has a different origin from the DTI search. (3) Status: **Unverified**, ordinal confidence **low**. Overturn: any dated record of the business, in any of those paths, from after the DTI search's cut-off. (4) A realistic novice box is 20 minutes, 10 per path. **Re-triage if** neither path yields a dated record in the time: stop and log the row as Unverified rather than searching longer. Stay inside the fictional or consenting persona. Do not run the same query on a real individual.

### Retention Anchors

- **Core primitives:** a claim has an origin; a failure has one of a few lenses (decoy, stale, collision, false precision); a second path counts only if its origin *and* failure mode differ.
- **Per-method pairs:** metadata fails by self-assertion, so check the scene; IP location fails by default placeholder, so check the block holder; name or handle fails by collision, so check a third-party attribute; registry fails by lapse and scope, so check a different registry.
- **Causal edges:** self-asserted fields cause decoys to be undetectable inside the file; unknown data age causes stale-data failures; label matching causes collisions; a shared upstream provider causes fake independence.
- **Boundary conditions:** this matrix describes failure shapes, not a complete list of sources. Several rows rest on patterns, not archived cases, and are labeled so. Everything here stays within retired material and fictional or consenting personas, and any registry row about a person is bounded by RA 10173.
