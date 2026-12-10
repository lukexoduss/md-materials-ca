Weighing whether to search for a real challenge

Searched the webBellingcat geolocation challenge walkthrough answer how we solved

Prüfung der Fahrzeugkennzeichen als Ausschlussverfahren

Fetched: Bellingcat - Urban Exploration - Name that street! - Write-up | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street>

Building a structured geolocation lesson with worked and exit examples

Fetched: Bellingcat - Urban Exploration - What a Dump! - Write-up | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/>

Planning how to organize the examples and avoiding certain terms

Fetched: Bellingcat | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/>

Searching for a cross-layer source on the Globetrotters.

Fetched: Bellingcat - Natural Wonders - Up The Creek - Write-up | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek>

Drafting the layered verification and its overturn conditions

## Geolocation by feature extraction and elimination

### Advance Organizer

**Goal.** Given a retired challenge image and a question whose answer is a place (a street name, a river name, or coordinates), you will produce the answer in the requested format. It must be checked on two imagery layers, carry a status label, state your confidence, and name what would overturn it, all inside a timebox.

**Prerequisites, one line each.**

- *Reverse image search (ch03.it02)* finds where else an image appeared. The earliest appearance is not the most popular one, and a look-alike is not a match.
- *Competing hypotheses (ch01.it02)* means you write at least two explanations and look for diagnostic evidence, which is evidence that would differ between them.

**Three terms, defined before use.**

- **Feature extraction:** reading the image like a witness statement. You write down every observable detail (sign language, plates, road paint, plants, building shapes) as a separate row, before you search anything.
- **Elimination:** for each feature, you say which places it rules out or makes unlikely, and why. You do not search for "where is this?" until the list is written.
- **Cross-layer verification:** a candidate must match on two different kinds of imagery. The first is a top-down aerial or satellite image, which shows layout. The second is street-level imagery, which is photos taken from a vehicle on the road (for example Google Street View) and shows facades and street furniture.

**Timebox for a novice, street scene: 30 minutes.**

| Sub-question | Budget | Stop and re-triage if |
| --- | --- | --- |
| Capture and feature ledger | 7 min | the ledger has fewer than 6 rows. Look again at corners, signs and the ground. |
| Region-level hypothesis | 8 min | you have no region-level hypothesis. Switch feature class instead of staring at the same sign. |
| Candidate search and layer 1 | 10 min | 2 candidates fail layer 1. Go back to elimination and re-read your reasons. |
| Layer 2, answer, confidence | 5 min | two candidates survive. Report both and name the feature that would split them. |

**Scope.** Retired challenges and consenting or fictional subjects only. Bellingcat's *December Daily* set is **live** as of 5 December 2026. Do not work it with this method or look up its answers. Use the archived puzzles named below.

---

### Capture before you analyse

Run this in a disposable container. The downloaded image goes into the container and nothing else is mounted. Download it in your clean browser profile.

```bash
# Base image: debian:bookworm (Debian 12). Kali alternative: kalilinux/kali-rolling.
# Package: libimage-exiftool-perl (provides `exiftool`). Free, no licence needed.
apt-get update && apt-get install -y --no-install-recommends libimage-exiftool-perl ca-certificates
exiftool -ver                                   # record this version in your ledger
apt-cache policy libimage-exiftool-perl | sed -n '1,3p'
sha256sum name-that-street.png                  # your saved copy of the challenge image
exiftool -a -G1 -s name-that-street.png         # list every metadata field present
```

**Author status: not executed in this build.** The authoring sandbox had no network, so there is no observed output to show. Do not read this block as a transcript. Save your own stdout to `capture.txt` and paste it into your ledger.

What to expect is a prediction, not an observation. A challenge built to be solved visually normally carries no GPS tags. If you do find GPS tags, they are self-asserted and editable, so they are Unverified until two layers agree.

---

> [!question] Entry Prediction  
> A retired-challenge photo shows a street with five parked cars whose plates are legible, one shop sign, and a blue parking sign. A learner types the shop name into a map search. The first result is a street in the city where that shop chain is best known. They write that street as their answer.
>
> In two sentences: (1) why could this be wrong even if it turns out correct, and (2) what is the smallest extra step that fixes the weakness?

> [!check]- Answer & Why  
> (1) A name search returns places that *have that name*, not places that *match the photo*. Chains repeat. The write-up for this puzzle reports the sign's brand in three German cities, so the first search hit is a ranking accident, not evidence. A correct answer reached this way would be luck.  
> (2) Check the candidate on a second layer against at least three fixed features that you did *not* use to find it. Using the same sign to find and to confirm is circular. Features you found the candidate with cannot also confirm it.

---

### Conceptual Why + Worked Example

#### Concrete: what the photo gives you

The archived puzzle is Bellingcat's *Urban Exploration → Name that street!* (author: Kolina Koltai). The question is "What is the name of this street?", so the answer is a street name. The published write-up is at `https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street/`. The challenge site is `https://challenge.bellingcat.com/`.

**Provenance note.** The author read the published write-up and did not re-render the imagery. Your first job is to repeat every imagery claim yourself. Treat each claim below as a hypothesis until you have a capture of it.

Features the write-up reports, one row each. Reach says how small an area the feature can narrow things to.

| # | Feature | Reach | Fixed or movable |
| --- | --- | --- | --- |
| 1 | Plates with a "D" country marker | country | movable (cars travel) |
| 2 | Five readable area codes: OF, WI ×2, HG, GG | region | movable |
| 3 | Shop sign JP STOFFE | city, weak | fixed but chain-like |
| 4 | Mansard roof on the right; glass-and-concrete façades on the left | site | fixed |
| 5 | Blue "P" parking sign, double-lamp streetlight | city-standard | fixed |
| 6 | Wooden construction fence with graffiti | site, short-lived | **temporary** |

**Fixed or movable** matters because a car can be driven anywhere. Plates say where cars are *registered*, not where this street is. A fence or graffiti can disappear within months.

#### Representation: the elimination chain

```mermaid
flowchart TD
A["Capture image and hash"] --> B["List features: reach, fixed or movable"]
B --> C["Eliminate regions, one stated reason each"]
C --> D{"Region hypothesis within 8 min?"}
D -- no --> R["Re-triage: switch feature class"]
R --> B
D -- yes --> E["Search candidates inside the region only"]
E --> F["Layer 1: satellite layout match"]
F --> G{"3 or more fixed features match?"}
G -- no --> X["Drop candidate, record why"]
X --> E
G -- yes --> H["Layer 2: street-level match, read capture date"]
H --> I["Answer in requested format, confidence, overturn condition"]
```

#### The worked steps, with the decision shown

| Step | Artifact that triggers it | Action | Alternatives rejected, and why | Result and status |
| --- | --- | --- | --- | --- |
| 1 (4 min) | Plates show "D" | Check country. | Not a country-wide reverse image search: nothing here is unique yet. | Germany, **Inference**. The sign text is also German-language, so two features agree. |
| 2 (5 min) | Five plates | Read each area code against a public list of German codes. | Not "pick the most frequent code". That treats a prior as a test. | Codes OF, WI, WI, HG, GG all lie in Hesse. The write-up concludes the street is probably in southern Hesse around Frankfurt. **Inference**. |
| 3 (6 min) | Sign JP STOFFE | Search it inside Hesse. | Not a whole-Germany search, because the plates already narrowed the region. | The write-up reports the brand in three German cities, including Frankfurt. **Candidate**, not a result. |
| 4 (5 min) | Candidate street | Layer 1 (aerial): look for the layout. | Not street-level first. Facades are easy to confuse, but layout is harder to fake. | The write-up reports a matching construction zone, a small-domed building and perpendicular parking. |
| 5 (5 min) | Same candidate | Layer 2 (street-level). Use features you did not search with. | Not the sign again: that would be circular. | The write-up reports a matching double-lamp streetlight and blue P sign, and names the street as Stiftstraße (no. 26), Frankfurt am Main. |
| 6 (2 min) | Question asks for a street name | Map the finding to the requested form. | Not coordinates or a house number. The prompt did not ask for them. | **Answer in the requested form:** the street name. Status: **Confirmed on two layers**. [name that street +3](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street) |

**Confidence and overturn.** High for the street name. A house number is weaker, so label it **Inference**. This would overturn the answer:

- another Hesse street with the same shop and the same layout, or
- dated imagery showing the small-domed building did not exist when the photo was taken.

The write-up itself says the two views show the same location from different perspectives at different points in time. That is exactly where an age mismatch could hide, so read the capture date. [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street)

#### Abstract: the rule

Each fixed feature shrinks the possible places. Suppose three features each match 1 in 10 streets in a city and were truly unrelated. Then the chance that a *wrong* street matches all three is $0.1^3 = 0.001$. They are not unrelated. City-standard fixtures such as blue parking signs and lamp styles repeat across a whole city, so treat that number as an optimistic ceiling on confidence.

---

#### The failed path: "Wiesbaden is the answer"

The wrong hypothesis is **H-W: the street is in Wiesbaden, because WI is the only code that appears twice.**

- **Why it is tempting:** it is the most frequent plate code, and counting feels like evidence.
- **What kills it:** the five codes come from four different districts, and a 2-of-5 plurality is not a majority. None of the five readable plates is Frankfurt's own code (F), yet the five codes surround Frankfurt's urban area. A cluster points at the middle of the cluster, not at its most frequent member. The kill shot is positive: Frankfurt matches layout and furniture on two layers. Wiesbaden has no match on record.
- **Misconceptions corrected:** *"One distinctive landmark is enough."* The sign JP STOFFE found a shop, but the shop exists in three cities per the write-up. *"Plates name the city."* They are a movable prior.

> [!question] Check: which row would you distrust first?  
> In the six-row feature table above, which single row is most likely to have *changed* between the photo being taken and today, and what would you do about it?

> [!check]- Answer & Why  
> Row 6, the construction fence and graffiti. Temporary features are the first to vanish, so a clean Street View of the right street can show no fence at all. You do not reject the candidate on that basis. You match the fixed features (rows 4 and 5) and use the missing fence as a clue to the *age* of the capture.

---

### Faded Example

The archived puzzle is Bellingcat's *Urban Exploration → What a Dump!* (author: Jake Godin). The write-up is at `https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/`. The question asks where the photographer stood, in decimal latitude and longitude to three decimals. That is a coordinate answer, not a street name. [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)

**Budget:** 20 minutes. **Stop and re-triage if:** 8 minutes pass with no region-level hypothesis.

**Features reported in the write-up:**

- a graffiti-covered green dumpster with a "Waste Management" logo
- visible text "Howard U" and "Guilt Parade"
- brick and metal-sided industrial buildings with roll-up doors
- cracked pavement

**Steps 1 and 2 are given.**

1. Features listed (above).
2. *"Howard U" reads like a university reference, so the hypothesis is that the city is Washington, D.C.* Status: **Inference**.

**Steps 3 to 5 are yours. Fill each blank before opening the key.**  
3. Classify each feature by reach (country, city, site, none). For the "Waste Management" logo, which reach would you assign, and why? ______  
4. A reverse image search returns a social post whose caption names a neighbourhood. What status label does the *caption* get, and what would upgrade it? ______  
5. The candidate alley looks "almost" like the photo, but some buildings differ. What do you do next, and what question does the answer to that depend on? ______

> [!question] Faded steps 3–5  
> Fill in blanks 3, 4 and 5 above in your own words, then open the key.

> [!check]- Answer & Why  
> **3.** The "Waste Management" logo has no useful reach. A company logo does not help find where the photo was taken, because the company operates widely. It is consistent with many places, so it is not diagnostic. "Howard U" and "Guilt Parade" are painted or posted text, which means movable and self-asserted. They are weak evidence for a city, not a site.
>
> **4.** The caption is third-party and self-asserted, so it is **Inference** at best. The write-up reports two posts, an Instagram post from 22 September 2023 and a Facebook post from 27 August 2021, both showing a similar alley. The capture date of the posts is not the capture date of your photo. Matching on imagery layers upgrades it.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)  
> **5.** Do not drop the candidate. The write-up reports that the alley on Morse Street Alley seemed to match with some architectural differences, and that checking Street View from 2018 resolved the match. The decision hinges on *when* each image was taken. A mismatch with the *newest* imagery does not eliminate a place. It sends you to an *older* capture.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)  
> **Answer in the requested format:** decimal coordinates of 38.910, -76.998. Confidence is high for the alley area. The exact standing point is **Inference** until you align the photo's angle against the alley.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)  
> **Overturn condition:** an older capture showing different buildings that cannot be reconciled with the photo.

---

### PH-specific cues, read with care

A cue's reach depends on the country. These are the cues to know for Philippine scenes.

| Cue | What it supports | Reach | Caution |
| --- | --- | --- | --- |
| Traffic drives on the right | rules out left-driving countries | weak | most of the world drives on the right |
| Plate layout | country and era | country | Letter blocks are serial series, so do **not** treat letters as a region code unless you have verified an allocation table. [Unverified] |
| "Brgy." (barangay) roadside markers | Philippines, administrative unit | country, strong | The unit is the smallest local government division. A name still repeats across provinces. |
| Kilometre posts | distance from Kilometer Zero in Manila along a national road | a *distance*, not a point | "KM 84" fits many roads. Add the route and direction. |
| Fast-food and store chains | consumer environment | weak | Chains are also abroad, for example Jollibee outside the Philippines. A diaspora storefront can carry Filipino text too. |
| Dense overhead wiring on poles | built environment type | weak | Common across many countries. |

**Sources, each with the question it answers:**

- *Which municipalities and barangays exist inside this province, so I can test a sign's name?* → the Philippine Standard Geographic Code list from the Philippine Statistics Authority (PSA).
- *What does official base mapping show here?* → NAMRIA, the national mapping agency. [Verify the current geoportal address, availability and licence at time of use.]
- *What did this place look like earlier?* → a dated satellite history layer, plus crowd-sourced street-level imagery such as Mapillary as a second provider. Different providers reduce the chance that one vendor's quirks mislead you.

**Age of street-level capture.** Coverage in the Philippines varies by area and by year, so read the displayed capture date for every frame you use. [Inference] A capture from before a typhoon, flood or construction can show buildings that no longer exist. A capture from after can show ones the photographer never saw.

> **Data Privacy Act (RA 10173) boundary.** Geolocating a *scene* is different from locating a *person*. A photo of a private individual's home, or a plate that can lead to an owner, becomes personal information once you tie it to who lives or drives there. Processing must stay lawful, proportionate and tied to a stated purpose.
>
> For this unit: work retired challenges and consenting or fictional subjects only. Read plates for region and era, never for an owner. If an image shows a private person, stop at the neighbourhood level and do not publish a house.

---

### Boundary Conditions & Failure Modes

| Failure | Trigger | What catches it |
| --- | --- | --- |
| **Look-alike match** | A street with the same city-standard fixtures (blue P sign, lamp style) | Require at least 3 fixed features that were *not* used to find the candidate, on both layers. |
| **Stale street-level** | Street View shows buildings the photo does not | Read the capture date, then try an older capture or a dated satellite history. Compare capture date with your photo's likely date. |
| **Movable feature mistaken for a place** | Plates, parked cars, signs on vehicles | Treat as a prior only. Look for clusters, not single plates. |
| **Chain sign** | One shop name, many branches | The brand's branch list is a *candidate list*, not an answer. The same sign cannot also be your confirmation. |
| **Mirrored or cropped image** | Text looks reversed or cut | Flip it. Re-read all text. |
| **LLM-assisted guess** | An AI tool names a place | Label **Speculation** until two layers confirm. Bellingcat's own October 2026 benchmark found models improved but that humans remain key. [bellingcat](https://www.bellingcat.com/resources/how-tos/2026/10/22/can-llms-supercharge-geolocations-our-tests-show-big-improvements-but-humans-remain-key/) |

**Timebox breaker.** If two candidates survive at minute 25, report both and name the single feature that would split them.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (25 minutes)  
> Open the archived Bellingcat puzzle *Natural Wonders → Up The Creek* (author: Kolina Koltai) from `https://challenge.bellingcat.com/`. It is an aerial photograph of a meandering river. The question asks for the river's **name, without the word "River"**.
>
> **Do not open the write-up first.** Produce: (1) your feature ledger with reach and a status label for each row, (2) the answer in the requested form, (3) a match on at least two layers, (4) confidence, and (5) an overturn condition.
>
> If you are stuck at minute 12, re-triage. Say which feature class you will switch to.

> [!check]- Answer & Why  
> **Answer:** The Snoqualmie River, in Washington State, USA.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek)  
> **Features that matter:**
>
> - Sharp oxbow-like bends, cultivated farmland, a white bridge at one bend, forest, and a mountain range in the haze.
> - The meanders alone are **not diagnostic**: many lowland rivers look this way. The white bridge at a bend is the feature that survives checking.  
>   [pages](https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek)  
>   **Path:** A reverse image search returned an article image of the same landscape that named the Snoqualmie Valley. A satellite check near the town of Novelty then showed the same bend pattern, field layout and a white bridge near NE 124th Street.  
>   [pages](https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek)  
>   **Status and confidence:**
> - The article's caption is third-party and self-asserted, so it stays **Inference** until the satellite layer confirms it.
> - After the match it is **Confirmed on two layers**.
> - Confidence is high for the river and moderate for the exact standing point of the photographer.
>
> **Overturn condition:** a second river bend with the same bridge and field layout, or dated imagery showing the bridge was built after the photo was taken.
>
> **Why this is the right method:** look-alike rivers are the trap. The reverse image search proposes. The satellite match tests. Only a layout that fits in a place the search did not name can reject the proposal.

> [!question] Transfer case (constructed drill, not a real photograph)  
> The features below are a *constructed* list. They stand in for no real place, so they are stimuli, not evidence. A trainee reports:
>
> 1. Traffic on the right with a yellow centre line.
> 2. A roadside marker reading "Brgy." followed by an unreadable name.
> 3. A Jollibee branch across the road.
> 4. A kilometre post reading "KM 84", with no route number visible.
> 5. Street-level imagery for this road exists, dated 2015. Recent satellite imagery shows a new overpass at the junction. The photo itself shows no overpass.
>
> Answer: (a) Rank features 1–3 by how strongly they support "Philippines". (b) What does feature 4 fix, and what does it leave open? (c) The 2015 street-level frame lacks the overpass. Does that eliminate this junction, and what does it suggest about the photo's date? (d) Write the confidence statement and an overturn condition.

> [!check]- Answer & Why  
> **(a)** Strongest first: feature 2, then 3, then 1. The "Brgy." marker is Philippine administrative vocabulary, so it is the most specific cue. [Inference] Jollibee is common in the Philippines but also operates abroad, so it supports the hypothesis without excluding other countries. Right-hand traffic excludes almost nothing.
>
> **(b)** It fixes a *distance*, about 84 km by road from Kilometer Zero in Manila along a national road. It leaves open *which road and which direction*, because several roads radiate from Manila. It is a ring-like constraint, not a point.
>
> **(c)** No. A 2015 frame is expected to differ from recent satellite imagery. The photo shows no overpass, so the photo most likely predates the overpass. That is a dating clue, so the photo is older than the satellite frame. Reject a candidate only if fixed features other than the overpass fail to match.
>
> **(d)** *Example statement:* "Philippines, [Inference], on the barangay marker and branch. A road about 84 km from Manila, [Inference]. No site-level answer yet." *Overturn:* a Filipino-language or "Brgy." marker in a diaspora community abroad, or a km post whose count starts from a different origin on that route. Next step: find the road list that matches KM 84, then test layout on satellite before street-level.

---

### Retention Anchors

**Decision triggers**

- Photo in hand, no region → write the feature ledger *before* any search.
- A feature that is movable (plates, cars, graffiti) → treat it as a prior, never as a place.
- A candidate found by sign or search → confirm it with features you did not search with.
- Street-level mismatch → read the capture date and try an older frame before rejecting.
- The question asks for coordinates, a street, or a river name → answer in exactly that form.

**Invariants**

- Every elimination states a reason. "Doesn't look right" is not a reason.
- A match needs two layers, and at least three fixed features that were not used to find it.
- Capture the image and a hash before analysing, and record the retrieval time of every page you rely on.
- Third-party captions are **Inference** until the imagery confirms them.
- You locate a scene, not a person. Plates are never traced to owners.

**Common error traps**

- "One distinctive landmark fixes the location" → chains and city-standard fixtures repeat. Corrected by the second layer.
- "Street-level imagery shows the place as it is now" → it shows the place on the capture date. Corrected by reading the date.
- "The most frequent plate code is the city" → a prior is not a test.
- "An AI tool named it, so it's solved" → **Speculation** until verified on two layers.
