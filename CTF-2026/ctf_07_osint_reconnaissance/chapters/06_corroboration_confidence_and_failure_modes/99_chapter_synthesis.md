## Chapter 6 Synthesis: Corroboration, Confidence, and Failure Modes

All scenarios below use retired material or fictional or consenting personas. Any registry row about a person stays inside RA 10173 (collect only what the stated purpose needs).

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Claim, written at a stated precision"] --> B["Trace each source to its origin<br/>Where did each one get this?"]
    B --> C{"Shared upstream or<br/>circular chain?"}
    C -- "chain not traced" --> U["UNDETERMINED<br/>(no independence credit)"]
    C -- "yes" --> D["Agreement adds no check<br/>count collapses to 1 origin"]
    C -- "no" --> E["Count distinct origins"]
    D --> F
    E --> F["Failure-mode matrix:<br/>do the paths also differ in failure lens?<br/>decoy / stale / collision / false precision"]
    F --> G["Label computed from criteria<br/>low / moderate / high"]
    R["Reliability (source) and<br/>credibility (item) kept as separate columns"] --> G
    G --> H["Overturn condition<br/>If where + what you would see, then label"]
    H --> I["Run the lint on the overturn condition"]
    I --> J["Ledger row: claim, precision, label, overturn"]
    U --> J
    P["Boundary: retired material, fictional or consenting personas,<br/>RA 10173 for person-related registry rows"] -.-> F
```

Read the map top to bottom. Independence feeds the count, the failure-mode matrix tests whether the paths can fail together, the label is computed from both, and the overturn condition makes the label testable.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Typical failure | What catches it |
| --- | --- | --- | --- | --- |
| **Independent source** vs **look-alike hit** | A distinct collection path reaches the same claim | Another page or site repeats the claim | "Two websites means two sources" | Trace both chains; check origins and shared nodes |
| **Circular reporting** vs **real corroboration** | You see the claim loop back through other sources to itself | Separate origins, each with its own evidence | Press or reference-work repetition looks like wider support | Find the earliest appearance; ask what each source actually saw |
| **Reliability** vs **credibility** | Rating the *source* (track record) | Rating the *item* (plausible, checkable here) | A reputable outlet "needs no corroboration" | Keep two columns; one never fills in the other |
| **UNDETERMINED** vs **low** | You have not traced the chain, so independence is unknown | You traced it and found one origin, or weak support | Treating an untraced chain as a second source | Trace first, then label |
| **Moderate** vs **high** | Two origins, but you cannot name a recorded feature that separates the competing hypotheses | Several independent things would all have to fail for you to be wrong | Chasing high by collecting more personal data than the purpose allows | Criteria, not feeling; high still carries an overturn condition |
| **Decoy** (metadata) vs **false precision** (IP location) | A self-asserted field can be planted | A lookup returns an exact-looking point that is only a placeholder for a wider area | Trusting the field or the dot on the map | Check the scene (metadata); check the block holder (IP) |
| **Stale** (registry) vs **collision** (name or handle) | Data age is unknown, or the registry's scope is narrow | Two things share a label | Lapsed record read as current; matching name read as identity | Check a different registry; check a third-party attribute |
| **Archive capture or later copy** vs **second witness** | It shows when a claim appeared | It repeats the claim | A copy treated as another observation of the fact | Ask what the copy observed rather than copied |

**Field habit:** *Where did each one get this?* Ask it before you count anything.

**Overturn lint (quick check):** it names a place (where), names something observable (what you'd see), and names the resulting label. "If something new comes up" fails all three.

### Interleaved Practice Set

> [!question]  
> **Problem 1.** In a retired practice challenge, the fictional persona "Kapitan Ilo" posts a photo. A candidate answer says it was taken at "Pier 9." The file's GPS field says Pier 9. Two fan pages say Pier 9, and both link to the persona's original post. Your teammate writes "high, three sources agree."
>
> Count the distinct origins, state the label, and write the overturn condition in the required shape.

> [!check]- Answer & Why  
> **Origins: one.** The GPS field is self-asserted by whoever made the file, and both fan pages trace back to the same post. Shared upstream means a shared error, so agreement adds no independent check. The GPS field and the post also share a failure lens (decoy), so even counting them separately would not give two paths with different failure modes.
>
> **Label: low** at "Pier 9" precision. Nothing has yet checked the scene itself.
>
> **Overturn condition (example):** *If the pier's recorded layout (breakwater shape, crane positions) in a dated third-party image shows a different pier than the photo's background, then reject Pier 9. If it matches, then moderate.*
>
> Why this works: it names where (a third-party image of the pier), what you'd see (a layout match or mismatch), and the resulting label.

> [!question]  
> **Problem 2.** A consenting CTF participant's fictional persona is "nightowl_fic." You find the same handle on two platforms. Both have a similar avatar style. Your draft ledger row reads: "Same person, high." The stated purpose is only to decide which of the two accounts belongs to the persona. A teammate suggests also looking up the persona's home address "to be sure."
>
> What is wrong with the row, what would you do instead, and what do you do about the address idea?

> [!check]- Answer & Why  
> **Problem with the row:** two look-alike hits are not two sources. A matching handle is a label match, so the failure lens is collision, and the avatar style is too weak to separate the hypotheses. Writing "high" here reflects confidence, not criteria.
>
> **Fix:** label it **low** for now. Check a third-party attribute, such as the organizer's own published roster listing the handle, or a link back from a page the persona does not run. If the roster names one of the two accounts, move to **moderate**. If it names a different handle, reject the match.
>
> **Overturn condition (example):** *If the organizer's roster lists a different handle for the persona, then reject this account.*
>
> **The address idea:** decline it. It is chasing high by collecting more personal information than the stated purpose allows, and the question can be answered without it. This also respects RA 10173.

> [!question]  
> **Problem 3.** Two IP-lookup sites both return the same coordinates for an address, in the middle of a city, and both say that city. A teammate says the agreement proves the city. How do you read this? Which failure lenses apply, how would you word the claim, and what do you check?

> [!check]- Answer & Why  
> **Lenses:**
>
> - **False precision.** An exact-looking dot can be a default placeholder for a much wider area, so it may not mean a street or even a city.
> - **Shared upstream.** Lookup sites can draw on the same underlying data, and until you trace that, treat their independence as **UNDETERMINED**.
> - **Stale.** The age of the data is unknown, and blocks change hands.
>
> **Claim wording:** state the precision you can defend (for example, country or region) and keep the label **low** until the upstream is traced.
>
> **Check:** the block holder, meaning who the address block is registered to and where. That is a different origin with a different failure mode.
>
> **Overturn condition (example):** *If the block-holder record shows an operator registered in another country, then reject the city-level claim.*

> [!question]  
> **Problem 4.** A reference page states a nickname for a public figure, with no source for months. Later, newspapers print the nickname. Then the reference page adds those newspaper articles as its citations. Someone argues, "Now it has press support, and there's an archive copy of the page too, so that's three witnesses." After ten minutes you have traced only that chain.
>
> What is the independence verdict, what do you write at the ten-minute mark, and what would change it?

> [!check]- Answer & Why  
> **Verdict:** circular reporting. The claim returns through other sources to support itself, and press repetition makes it look like wider support when no new evidence exists. A later copy or archive capture shows *when* the claim appeared, not that it is true. This is the pattern documented in the Jarre quote and "Brazilian aardvark" cases in the sources.
>
> **At 10 minutes:** one origin, so write **low** plus its overturn condition, then re-triage.
>
> **Overturn condition (example):** *If a primary record dated before the first appearance (an original interview recording or document) contains the nickname, then moderate. If none exists, then stay low.*
>
> The label comes from counting origins, not from how reputable the newspapers are. A reputable outlet still needs the origin traced.

### Novel Transfer Challenge

> [!question]  
> **Retired fictional challenge, "Lantern Night."** The persona is a fictional production company's mascot, and the participants consented. The question is: *at city precision, where was the featured photo taken?*
>
> Your notes contain:
>
> 1. The file's GPS field points to Cebu City's port area.
> 2. Two fan-wiki pages say "Cebu." Both link to the mascot's original post.
> 3. A business registry lists the fictional production company at an address in Cebu, last updated in 2019.
> 4. The post's caption is written in Tagalog.
> 5. In the photo, a ferry livery and part of a breakwater are visible, but you have not compared them to anything.
>
> For each numbered item, name the failure lens (or say it speaks to nothing). Then count origins about *the photo's location*, give a label with its precision, write the overturn condition, and name the single next check.

> [!check]- Answer & Why  
> **Item by item:**
>
> 1. **Decoy.** It is a self-asserted file field.
> 2. **Shared upstream.** Both pages trace to the same post, so they add no independent check.
> 3. **Stale, and scope.** The registry says where the *company* is registered, not where the *photo* was taken, and it is dated 2019. Different origin, but it does not speak to this claim.
> 4. **Nothing about location.** A caption's language is not a location, so do not read it as one.
> 5. **Untested.** It is the only item that could separate competing locations, but it has not been compared to anything yet.
>
> **Origins about the photo's location: one**, the uploader's own assertion (items 1 and 2 collapse into it).
>
> **Label: low** at "Cebu City port area" precision. Two origins with different failure modes would be needed for moderate, and only a nameable recorded feature that separates the hypotheses could support more.
>
> **Overturn condition:** *If the breakwater shape and ferry livery in a dated third-party image of the Cebu port match the photo's background, then moderate. If they match a different port's layout, then reject Cebu.*
>
> **Next check:** compare item 5 against an independent, dated image of the candidate port. The scene is the one path that does not rely on what the uploader says about it.
>
> **What this synthesizes:** tracing origins and spotting shared upstream, keeping reliability apart from credibility, matching a method to its failure lens (decoy for metadata, stale and scope for the registry), computing the label from criteria, and writing a testable overturn condition.
