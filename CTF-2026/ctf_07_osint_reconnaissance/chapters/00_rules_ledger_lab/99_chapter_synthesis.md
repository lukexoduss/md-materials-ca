## Chapter 0 Synthesis: Rules, Ledger, Lab

This chapter gave you three connected habits. The **Rules** decide whether you may look at a subject at all. The **Lab** decides how you look without being seen or leaving your own traces. The **Ledger** decides what you are allowed to say about what you saw. If any one of them is missing, the other two stop being trustworthy.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Candidate subject<br/>(person, page, handle)"] --> B{"Scope gate<br/>retired challenge, fictional<br/>or consenting persona?"}
    B -- "No / unsure" --> STOP["STOP<br/>no collection at all"]
    B -- "Yes" --> C{"Purpose stated?<br/>lawful, proportionate,<br/>purpose-bound (DPA)"}
    C -- "No" --> STOP
    C -- "Yes" --> D{"Passive or active?"}
    D -- "Active: reaches the target" --> E["Needs explicit<br/>authorization"]
    D -- "Passive: observe only" --> F["Lab: disposable container,<br/>clean profile, no logins,<br/>pinned image"]
    E -- "Authorized" --> F
    E -- "Not authorized" --> STOP
    F --> G["Capture first:<br/>transcript + hash<br/>or screenshot + hash"]
    G --> H["Ledger row:<br/>claim, source URL,<br/>retrieval time, artifact"]
    H --> I{"Two captured sources,<br/>different origins,<br/>each states claim directly?"}
    I -- "Yes" --> J["Confirmed"]
    I -- "No, but premises listed" --> K["Inference<br/>(lists premise rows)"]
    I -- "No premises" --> L["Speculation"]
    H -. "Source later killed" .-> M["Strike the row,<br/>cite what killed it,<br/>never delete"]
    F -. "Single probe failed" .-> N["Run second name +<br/>local control before<br/>claiming anything"]
    N --> G
```

Read the map left to right. The gates come before the lab, and the lab comes before the ledger. Capturing comes before interpreting, and a status label is only assigned after a row exists.

### Side-by-Side Discrimination Table

| Pair | Use the first when… | Use the second when… | Failure mode if confused |
| --- | --- | --- | --- |
| **Personal information vs. sensitive personal information** | A detail identifies someone (name, handle, workplace) | The detail is in the protected subset (e.g., age, education) | Treating sensitive details like ordinary ones, or assuming "visible" means "free to use" |
| **Passive vs. active collection** | You only observe what is already published, without touching the target | Your action reaches the target (login, form submission, probing) and you have explicit authorization | Believing a "harmless" probe is passive, which causes unauthorized contact |
| **Section 4(a) position-related details vs. private life** | The detail concerns a government officer's or employee's position or function | The detail concerns their private life | Stretching the Section 4(a) narrowing to cover private details of the person |
| **Public archive record vs. permission to collect** | You are reading a registry or archive entry for a stated, in-scope purpose | You are tempted to collect because the record is "already public" | Forgetting that real people named in public archives are still covered by the gate |
| **Confirmed vs. Inference** | Two captured sources with different origins each state the claim directly | The claim follows from listed premise rows but no source states it | Promoting a strong Inference because it *feels* certain |
| **Inference vs. Speculation** | You can list the premise rows behind the claim | The claim feels obvious but has no premises and no source | Writing Speculation as Inference, which hides the missing support |
| **Three pages vs. three origins** | Sources trace back independently | Sources copy or republish each other | Counting copies as corroboration and reaching Confirmed too early |
| **Bookmark vs. capture artifact** | You need a record that proves what you saw | You only want to find the page again | Relying on a bookmark, which leaves no evidence if the page changes |
| **Incognito vs. disposable container** | You only want local storage not to persist | You want isolation, reproducibility, and a clean profile | Treating incognito as anonymity |
| **Hash vs. truth** | You need to show your copy has not changed | You need to know whether the content was accurate | Claiming a hash validates the claim, when it only proves the copy is intact |
| **Pinning by digest vs. `latest`** | You need the same environment on every run | You accept that the image may change | Results that cannot be reproduced because `latest` moved |
| **One failed probe vs. a down site** | You have a second name and a local control that agree | You have only a single failed load | Claiming something about the target based on a fault in your own path |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You are working a retired CTF challenge. A forum post gives a persona's alias, and a second blog post gives the same biographical details word for word. You screenshot both and are about to record the claim as Confirmed. What should you check first, and what status are you allowed to write if the check fails?

> [!check]- Answer & Why  
> Check whether the two sources share an **origin** (the blog may simply copy the forum post). Three pages are not three origins. If they are the same origin, only one independent source exists, so the row cannot be Confirmed. Without a second independent source stating the claim directly, the row cannot be Confirmed. If you can list premise rows that support it, mark it **Inference** with those rows named. If no premises support it, it is **Speculation**. The screenshots are still worth keeping (with hashes), but they only show what each page said, not that it was true.

> [!question]  
> **Problem 2.** Your scripted page fetch against a persona's site times out. You note in your log "site is down" and move on. Separately, you realize the container was launched with an image tagged `latest` and you were logged into your personal account in the browser profile. List everything wrong with this workflow, and say what you would do before claiming anything about the site.

> [!check]- Answer & Why  
> Three problems: (1) **One failed load does not mean the site is down.** Probe a second name for the target and run an independent local control (e.g., confirm your own path reaches something known-good) before claiming anything. (2) **`latest` moves**, so the environment is not reproducible. Pin by digest or built-image ID. (3) **A logged-in view is not harmless.** It ties your identity to the visit, and a logged-in session also breaks the clean-profile rule. Also, if the script only redirected stdout, or you read `$?` after a pipe, you may have lost the real failure. Capture the result (transcript plus hash) *before* interpreting it.

> [!question]  
> **Problem 3.** A public procurement registry lists a municipal employee's full name, office role, and (in a footnote) their home barangay and age. You want to add all of it to your ledger for a practice exercise on a real, current office. Which gates apply, and what can you record?

> [!check]- Answer & Why  
> The **scope gate fails first**: CTF scope means retired challenges and fictional or consenting personas, and a real current employee is none of those. A failed subject check stops everything. That the details are visible in a public registry does not remove the DPA principles, so you would still need a lawful, proportionate, purpose-bound reason. Section 4(a) narrows the DPA for **position-related** details of government employees, but it does not reach their private life, and a home barangay and age are not position-related. Age is also in the **sensitive** subset. So you do not collect this in a practice exercise. Use a fictional or consenting persona with the same structure instead. (This is not legal advice.)

> [!question]  
> **Problem 4.** You hold three ledger rows for a fictional persona. Row A: a captured profile page says the persona works at "Northgate Logistics." Row B: a captured job listing from the same company site says Northgate is hiring in the persona's city. Your note says "Persona lives in that city." No source states that. You also want to open the persona's contact form to see whether it confirms the address. What are the correct status for the note, and the right decision about the contact form?

> [!check]- Answer & Why  
> The note is an **Inference**, not Confirmed. No source states it directly, so it must list its premise rows (A and B). It stays an Inference however strong it feels. Rows A and B also need checking for origin, because the job listing and profile may both come from the company. Submitting a contact form is an **active** action that reaches the target. It needs **explicit authorization**, so unless the exercise explicitly authorizes it, you do not do it. Keep collecting passively and capture before interpreting.

### Novel Transfer Challenge

> [!question]  
> You are given a new practice case: a consenting volunteer ("Persona K") has agreed to be your OSINT subject. Your task is to establish where K's hobby club meets. You find (1) a club newsletter PDF, (2) a social media post by the club repeating the same location, and (3) a photo caption on a site that links back to that same newsletter. Midway through, your first attempt to load the club site fails.
>
> Walk through how you would proceed, in order: what you check before you start, how you set up and run collection, what you do about the failed load, how you record the three findings, and what status you can honestly give the meeting location. Then say what additional step could legitimately upgrade it, and what would NOT.

> [!check]- Answer & Why  
> **Before starting:** Run the scope gate. K is a consenting persona, so the subject check passes. Write down a purpose (establish the club meeting location for the exercise) so the collection is lawful, proportionate, and purpose-bound. Stay **passive**: no messaging the club, no forms, no friend requests. Anything active would need explicit authorization, and a failed subject check would stop everything.
>
> **Setup and collection:** Use a disposable container pinned by digest or built-image ID (not `latest`), with a clean profile and no logged-in accounts. Incognito alone is not enough. Keep the evidence folder outside the disposable container. Capture each result (transcript plus hash, or screenshot plus hash) *before* interpreting it.
>
> **The failed load:** Do not write "site is down." Probe a second name for the site and run a local control. Check that you redirected stderr as well as stdout, and that you read the exit status before any pipe. Only after the control passes and the second name also fails can you say something about the site, and even then it only describes what your path saw at that moment.
>
> **Recording:** One row per claim, each with a claim, source URL, retrieval time, and capture artifact. The three findings are not three origins: the social post repeats the newsletter, and the caption links back to it. So you have effectively **one origin** (the newsletter), and the location cannot be Confirmed. It can be recorded as a single-source claim (or an **Inference** if you reason from listed premise rows, such as the newsletter plus the caption). Do not use Speculation, since a source does state it.
>
> **What upgrades it:** A second captured source with a **different origin** that states the location directly, for example an independent listing by the venue itself, or an authorized statement from K. Two captured sources with different origins, each stating the claim directly, is the Confirmed standard. What would NOT upgrade it: more pages that copy the newsletter, a stronger feeling that it is right, or a hash on the newsletter (a hash only proves your copy is unchanged, not that the page was true). If a source later proves wrong, strike the row, cite what killed it, and never delete it.
