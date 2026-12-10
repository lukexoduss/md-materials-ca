## Chapter 3 Synthesis: Images, Metadata, and Geolocation

This chapter gave you three tools for one job: deciding what an image can honestly support as evidence. Metadata tells you what the file *claims*. Reverse image search tells you where the picture *appeared and when*. Feature extraction tells you what the *scene itself* shows. None of them proves anything alone, and each one feeds the claim ledger.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Image arrives with a claim"] --> B["Hash it, work on a copy"]
    B --> C["exiftool: what the file asserts"]
    B --> D["Reverse search: where and when it appeared"]
    B --> E["Feature ledger: what is visible in the scene"]

    C --> C1["Fields present: label all Unverified"]
    C --> C2["Output empty: log it, ask how this copy arrived"]
    C2 --> D

    D --> D1["Oldest independent dated appearance can falsify the claim"]
    D --> D2["Nothing found: proves nothing about origin"]

    E --> E1["Movable features give priors only"]
    E --> E2["Candidate from a sign, search or AI tool"]
    E1 --> E2
    E2 --> E3["Confirm with 3+ fixed features not used to find it, on two layers"]

    C1 --> L["Ledger row: claim, rival hypothesis, overturn condition"]
    D1 --> L
    D2 --> L
    E3 --> L
    L --> R["Label: Fact, Inference or Speculation"]
    R --> T["Ten minutes with no row: stop and re-triage"]
```

Read the map from top to bottom. Every branch ends at the ledger because every tool produces a *claim about the image*, and a claim is only as strong as the independent support behind it. The empty-metadata branch loops into reverse search because "how did this copy arrive?" is a provenance question.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **exiftool fields** vs **reverse-search dates** | You want what the *file* says about its device, time or place (always Unverified) | You want *independent* evidence of when the picture existed publicly | Treating one file's internal fields as a second source, when one file is one source |
| **Empty metadata** vs **"stripped on purpose"** | Output is empty: log "no EXIF in this copy" and ask how the copy travelled | You have separate evidence of deliberate editing | Assuming a cover-up when a default upload pipeline dropped the fields |
| **Hash mismatch** vs **tampering** | Same copy, hash changed: investigate | Different copies of the "same" photo: expect different hashes, since re-encoding always changes them | Calling a re-saved copy "doctored" |
| **Crawl date** vs **upload date** vs **in-image stamp** | Crawl date: the engine saw it *no later than* this | Upload date: a page claims it was posted then. In-image stamp: a device clock or editor's choice | Reading TinEye's "Oldest" as the creation date, or the stamp as truth |
| **Most popular match** vs **earliest match** | Popular: shows who shared it widely | Earliest: sort by oldest *before* reading captions | Stopping at a news post about the claimed event |
| **Movable feature (prior)** vs **fixed feature (test)** | Plates, cars, graffiti: narrow the region, never name a place | Building shapes, road layout, river bends, skyline: can confirm a place | "The most common plate code is the city" |
| **Candidate found by search** vs **candidate confirmed** | You found it using a sign or a search | You matched it using features you did *not* search with | Chains and city-standard fixtures repeat, so one landmark can mislead |
| **Street-level imagery now** vs **on capture date** | You want to know the place as it was on a given date | You need to compare with an older frame | Rejecting the right place because the street was rebuilt |
| **Inference** vs **Speculation** | Inference: one dated appearance or a caption awaiting imagery confirmation | Speculation: an AI tool's guess, or a single unverified resemblance | Writing "original" because nothing older was found |

### Interleaved Practice Set

> [!question] Problem 1: The empty file  
> A fictional practice image arrives in your exercise prompt with the caption "Taken at 2 pm yesterday during the flood." You hash it, copy it and run `exiftool -a -G1 -s`. The output is empty. A teammate says, "Someone scrubbed it, so it's suspicious." What do you do next, and what do you write in the ledger?

> [!check]- Answer & Why  
> **Next steps:**
>
> 1. Log "no EXIF in this copy" and ask how this copy arrived. A chat app, social platform or screenshot would have dropped the fields by default.
> 2. Move to provenance. Run at least two reverse-search engines and sort by oldest *before* reading any caption, including the one you were given.
>
> **Ledger row:** Claim: "taken yesterday, 2 pm, during the flood." Status: untested, not "suspicious." Rival hypothesis: it is an older image reposted. Overturn condition: one independent dated appearance before the flood falsifies the claim.
>
> **Why:** Empty metadata usually means a default pipeline dropped the fields. It does not mean someone hid them. The metadata branch and the provenance branch link here, because "how did this copy arrive?" is the bridge between them.

> [!question] Problem 2: Three fields agree  
> Another fictional image does have metadata. `DateTimeOriginal`, a GPS pair and a camera model all match the claim "photographed at Pier X on 3 March." A teammate says, "Three fields agree, so it's confirmed." You then run a reverse search and TinEye's Oldest result shows the same picture on a page crawled in January of that year. Also, your copy's hash differs from the copy on that page. Evaluate each point.

> [!check]- Answer & Why
>
> - **Three agreeing fields:** these are still one source. They are one file's self-asserted claims, so all are **Unverified**. A device clock reading or an editor's choice can produce all three.
> - **The January result:** "Oldest" is a crawl date, not a creation date, so do not write "created in January." But a crawl date means the picture existed publicly *no later than* that date. If you verify that appearance independently, it can falsify "taken on 3 March." Record it as an Inference-level challenge to the claim until the page's date is confirmed.
> - **The hash mismatch:** this is expected. Two different copies that have been re-encoded will have different hashes, so it is not evidence of tampering.
>
> **Ledger row:** Rival hypothesis: older image, metadata edited or clock wrong. Overturn condition: the January page is shown to be mis-dated or to be a different picture.

> [!question] Problem 3: The tidy match  
> You have a fictional street photo with no region given. It shows a pharmacy sign from a national chain, a jeepney-style vehicle and a plate fragment. You write the feature ledger, search the chain's name, and find a branch in a city. A blog post captions a similar photo with the same city. Street-level imagery of that branch shows a different building facade. A colleague says, "Rejected, it doesn't look right." What is the correct handling?

> [!check]- Answer & Why
>
> - **The chain sign:** chains repeat, so it is a candidate generator, not a location.
> - **The vehicle and plate fragment:** these are movable, so they are priors only. They can raise a region's likelihood but never name a place.
> - **The blog caption:** it is third-party, so it is **Inference** until the imagery confirms it.
> - **"Doesn't look right":** this is not a valid elimination, because every elimination needs a stated reason. Read the street-level **capture date** and try an older frame, since the facade may have changed.
> - **To confirm:** match at least three fixed features you did *not* use to find it (for example roofline, road geometry, a distant structure), on two layers such as street-level and satellite.
>
> Also, you are locating a scene. Do not trace the plate to an owner.

> [!question] Problem 4: Twelve minutes, no row  
> You are twelve minutes into a practice case. You have run several searches, an AI tool has suggested a city with great confidence, and your ledger is empty. The photo shows a bystander's face clearly, and you are about to upload the whole uncropped image to a third-party search engine. The question asks for a **street name**. What should you do?

> [!check]- Answer & Why
>
> - **Stop and re-triage.** Ten minutes with no ledger row is the trigger. Write the feature ledger *before* more searching.
> - **The AI tool's answer** is **Speculation** until verified on two layers with three fixed features you did not use to find it.
> - **Do not upload the uncropped face.** Crop to the scene features before using any third-party engine. Coordinates, serial numbers, owner fields and faces of private persons are personal information under RA 10173, so keep practice to fictional or consenting subjects.
> - **Answer in the form asked.** The question wants a street name, so a city is not an answer. If you can only support the city, say so and label it as such.

### Novel Transfer Challenge

> [!question] The screenshot of a post  
> In a practice exercise, a teammate sends a **screenshot** of a social-media post. It shows a photo of a harbour at dusk with the claim: "Filmed at Harbour Y this morning." The screenshot has no visible watermark. The team lead asks for a plan you can complete in 30 minutes and wants a clear statement of what you can and cannot conclude. Describe your first three actions, what each could show, what would count as confirming the claim, and how you would label your findings. Assume every person pictured is fictional or has consented.

> [!check]- Answer & Why  
> **Action 1: Hash, copy, then exiftool.** Hash the screenshot and work on a copy. Whatever metadata exists describes the *screenshot file* (the capturing device and time of the screenshot), not the original photo. Even if fields are present, they are Unverified and say nothing about when the harbour photo was taken. If output is empty, log it and note that a screenshot is exactly how fields get lost.
>
> **Action 2: Reverse search on the photo area.** Crop out the post's interface elements and run at least two engines, including a flipped version, and sort by oldest before reading any caption. An independent dated appearance before "this morning" would falsify the claim. If nothing turns up, you have found nothing, which does not prove the photo is original. The post's own timestamp and the engines' crawl dates are different kinds of evidence, so record them separately.
>
> **Action 3: Feature ledger, then elimination.** Before any search, list fixed features (breakwater shape, crane positions, shoreline curve, distant hills) and separate them from movable ones (boats, vehicles, signage on temporary banners). Movable features give priors only. Generate candidates, then confirm one using at least three fixed features you did not search with, on two layers, reading the street-level or satellite capture date.
>
> **What would confirm the claim:** location and time are separate claims. The scene can be matched to Harbour Y by fixed features on two layers. The "this morning" timing can only be supported, never proven, by absence of earlier appearances plus consistent conditions such as light direction. It can be falsified by one dated earlier appearance.
>
> **Labels:** a verified two-layer match is a supported location finding. The timing stays **Inference** at best. The post's caption, any AI suggestion and any resemblance on a single feature stay **Speculation** or **Inference** until verified. Each ledger row carries a rival hypothesis (older photo, different harbour) and an overturn condition.
