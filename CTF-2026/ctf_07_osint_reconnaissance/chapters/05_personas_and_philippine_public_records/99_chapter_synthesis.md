## Chapter 5 Synthesis: Personas and Philippine Public Records

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Scope gate: fictional or consenting persona only (RA 10173); no login, no contact, no phone"] --> B["One string from an artifact"]
    B --> C["Name the selector, generate pivots with a script"]
    C --> D["Write discriminating attribute + overturn condition BEFORE opening candidates"]
    D --> E{"Would the rival hypothesis fail the same check?"}
    E -->|"Yes, diagnostic"| F["Link graded by evidence strength"]
    E -->|"No, shared string or movable attribute"| G["Handle-only: Inference at most / weak: Unverified"]
    F --> H["Public profile as evidence"]
    G --> H
    H --> I["Self-asserted claim vs third-party-written attribute"]
    H --> J["Timestamps: decode or read in UTC, then convert to PHT +08:00"]
    I --> K["Ask a question, then pick the registry by entity type"]
    J --> K
    K --> L["Company: SEC | Sole proprietor trade name: DTI | Purchase: PhilGEPS | Ruling: SC E-Library | Law text: Official Gazette"]
    L --> M["Hit = a record exists under this string at this time; Miss = this search found nothing"]
    M --> N["Pivot on a number, not a name; a copy of a record is a lead, not a registry"]
    N --> O["Record what you saw and when"]
    O --> P["Next: ch06.it01, are two records really two?"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Reach for A when | Reach for B when | Failure mode if confused |
| --- | --- | --- | --- |
| **Shared string** vs **same person** | A: you only need a *pivot*, a lead to generate candidates. | B: you have a discriminating attribute that the rival hypothesis would fail. | A handle-only match gets treated as identity. The best it earns is Inference. |
| **Discriminating attribute** vs **weak or movable attribute** | A: the attribute is hard for the other person to share (it can overturn the link). | B: never use it as the sole basis, since location or interests can change or coincide. | Unverified links get promoted, or a true link gets rejected on a movable attribute (the OhSINT New York case). |
| **Discriminator chosen before** vs **after** seeing candidates | A: always. Write it, plus its overturn condition, before opening anything. | B: never. | You pick whatever fits the candidate you already like, so the check can't fail. |
| **Self-asserted** vs **third-party-written** attribute | A: bio, "about" text and claims are leads about what the persona *says*. | B: attributes written by someone outside the persona's control carry more weight as corroboration. | A claim is treated as a fact. |
| **UTC** vs **PHT** vs **on-page time** | A: UTC first, as the platform stores it or an ID carries it. Then convert to PHT, showing `+08:00`. | B: on-page relative or local times depend on the viewer and have no fixed zone. | The instant shifts by hours or a whole date. A wrong platform constant gives a plausible but wrong date. |
| **EXIF time with offset** vs **without** | A: `OffsetTimeOriginal` is present, so the instant can be anchored. | B: no offset means a local clock reading, not UTC. | A camera's local time is read as UTC. |
| **Registry hit** vs **registry miss** | A: "a record exists under this string at this time." | B: "this search found nothing." It is not "this entity does not exist." | A miss is read as proof of non-existence, or a hit as proof of identity. |
| **Registry** vs **copy of a government record** | A: the official registry (SEC, DTI, PhilGEPS, SC E-Library, Official Gazette). | B: a mirror, blog or screenshot is only a lead to confirm at the registry. | A copy is cited as the source. |
| **Pivot on a number** vs **pivot on a name** | A: a registration or reference number is a stable key. | B: a name is a fallback, and name matches collide. | Identity collision across similarly named entities. |
| **Passive collection** vs **contact or login** | A: public, no-login lookups only. | B: phone numbers, logins and contact are outside scope, so stop. | The scope and RA 10173 line is crossed. |

### Interleaved Practice Set

> [!question] **Problem 1: A handle and a screenshot**  
> Your fictional persona's profile lists the handle `kape_at_code`. A script turns it into candidate accounts on four other sites, and one has the same handle. A teammate attaches a screenshot of that account's post showing "posted 3 hours ago" and says, "Same person, case closed." Before opening anything else, what do you do, and how do you grade the link?

> [!check]- Answer & Why  
> **Do this:**
>
> 1. Name the selector: the handle string.
> 2. Write the discriminating attribute and what would overturn the link, before looking at the candidates. For example, an attribute the persona controls elsewhere that a stranger with the same handle would not share.
> 3. Treat the screenshot's "3 hours ago" as unusable for timing. On-page time depends on the viewer and has no fixed zone, so find a stored timestamp (UTC) and then convert to PHT.
>
> **Grade:** until a diagnostic check passes, the link is **Inference at most**, because a shared string never separates same person from other person. If the only supporting attributes are weak or movable, it stays **Unverified**.
>
> **Why:** this combines the handle-collision invariant (units 1–2) with the display-rule problem (unit 2). Both are traps of treating a visible surface as an identity or a fixed fact.

> [!question] **Problem 2: Choosing the cabinet**  
> A fictional persona, "Aling Rosa's Carinderia," advertises on its page, "We are a registered company." You want to check this claim. A second fictional entity, "Pilipinas Data Works Inc.," claims to have sold services to a government agency. For each, which registry answers the question? Your SEC search for the carinderia returns nothing. What may you conclude?

> [!check]- Answer & Why
>
> - **Carinderia:** it reads like a sole proprietor trade name, so the entity type points to **DTI**, not SEC. The claim "registered company" is also self-asserted, so it is a lead about what the persona says.
> - **Data Works Inc.:** being a company points to **SEC** for existence. The purchase claim points to **PhilGEPS**, because a purchase is a procurement question.
> - **The SEC miss:** it only means *this search found nothing* (under this string, at this time). It does not mean the carinderia doesn't exist, and it doesn't refute the claim, because the SEC was the wrong cabinet for a sole proprietor.
>
> **Why:** this follows the registry rule "question first, registry second; entity type picks the cabinet" and the hit/miss semantics. The self-asserted-versus-third-party distinction from unit 2 explains why the advertisement is only a claim.

> [!question] **Problem 3: Moved location**  
> You hold two candidate profiles for a fictional persona. Profile X says "Manila" like your persona, but shares only the handle. Profile Y says "New York," but its content is written in a style and links to resources unique to your persona. A teammate says, "Reject Y, wrong city." Evaluate this.

> [!check]- Answer & Why  
> Don't reject Y on location alone. Location is a **movable attribute**, and rejecting a link because of one is the OhSINT New York trap. X's matching city plus a shared handle is a weak basis, so X is at most **Inference** and may remain **Unverified** if its other support is weak.
>
> What matters is whether the rival hypothesis would fail the same check. Write the discriminator and overturn condition *first*. If you only choose them after seeing X and Y, you will pick whichever fits the profile you like.
>
> **Why:** this ties handle collision (unit 1) to the idea that self-asserted attributes (a bio saying a city) are weaker than attributes outside the persona's control (unit 2).

> [!question] **Problem 4: The helpful phone number**  
> A PhilGEPS record you found for a fictional supplier lists a phone number. A teammate suggests calling to confirm the supplier exists. Separately, you note that a photo from the supplier's page has an EXIF time of `2021-06-14 09:30:00` with no `OffsetTimeOriginal`. What do you do about each?

> [!check]- Answer & Why
>
> - **Phone number:** stop. Anything needing contact is outside passive scope, so you do not call. Confirm existence via other public registry searches by number, such as an SEC lookup. Treat any copy you find elsewhere as a lead, not a registry.
> - **EXIF time:** without `OffsetTimeOriginal` it is a **local clock reading, not UTC**. Don't convert it as if it were UTC. Record it as a local time, and look for a stored UTC timestamp or a capture to anchor it. For dates, verify before assuming +8 (PHT was UTC+9 with DST in some historical periods, observed in 1990). The 2021 date makes that moot here, but the habit stays.
> - Write down what you saw and when, because access terms, fees and systems change.
>
> **Why:** this blends the scope decision trigger (unit 1), EXIF/time-zone boundary conditions (unit 2) and the registry habits (unit 3).

### Novel Transfer Challenge

> [!question] **The Barangay Supplier Post**  
> A fictional challenge artifact is a screenshot of a social post by the persona `@lakan_ops` of the fictional "Lakan Fabrication Inc." The post says, "Our contract was awarded this week, thanks to everyone!" The platform's post link contains a long numeric ID, and the platform documents that its IDs embed a UTC time. A second account with the handle `lakan_ops` appears on another site, with no stated location. A teammate wants to (a) call the number in the bio to confirm, (b) say the second account is the same person, and (c) read the on-page "Tuesday, 4:10 PM" as the time of the award.
>
> Plan the investigation: what do you do, in what order, and how do you grade each of the teammate's three claims? Note any limit on what you can assume.

> [!check]- Answer & Why  
> **Plan, in order:**
>
> 1. **Scope gate:** the persona is fictional, so it's in scope. Real, non-consenting people would not be (RA 10173). Calling the number requires contact, so **(a) is out**. Stop.
> 2. **Selector:** the handle `lakan_ops`. Generate pivots with a script, then write the discriminating attribute and overturn condition *before* opening candidates.
> 3. **Second account (b):** a shared handle alone is **Inference at most**. With no location stated, and location being movable anyway, it can't discriminate. It stays Inference or **Unverified** until a diagnostic attribute passes that the rival hypothesis would fail.
> 4. **Time (c):** the on-page "Tuesday, 4:10 PM" depends on the viewer, so it has no fixed zone and can't date the award. Decode the UTC time from the ID *only if* the platform's documented constant and epoch apply. Then convert to PHT and show `+08:00`. Cross-check against a capture or displayed dates, because a wrong platform constant gives a plausible but wrong date. Also, the post's claim is self-asserted.
> 5. **Registry questions:** company existence → **SEC** (it is an Inc.). The "contract awarded" claim → **PhilGEPS**, since it is a purchase. Pivot on a number once you have one (a registration or reference number) rather than the name. Any copy elsewhere is a lead, not a registry.
> 6. **Interpreting results:** a hit means a record exists under that string at this time. A miss means only that this search found nothing. Record what you saw and when.
>
> **Grades:** (a) refused, outside scope. (b) Inference/Unverified. (c) Not valid as stated, because it must be rebuilt from UTC (if decodable) and converted to PHT. The "awarded this week" claim stays an unconfirmed self-assertion until the PhilGEPS record supports it.
>
> **Limit:** snowflake-style decoding applies only to the platforms and epochs documented for it. This plan relies on the artifact stating that the platform documents it, and does not assume it for other platforms. The earlier worked time artifact was a documented public post, not a retired challenge, so treat this as an unfamiliar case rather than a known pattern.
>
> **Why:** this synthesizes scope and handle collision (unit 1), timestamp normalisation and self-asserted claims (unit 2) and the question-first registry mapping (unit 3). Next: ch06.it01, once you hold two records, how do you tell whether they are really two?
