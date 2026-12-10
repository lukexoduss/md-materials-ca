## Chapter 4 Synthesis: Infrastructure Reconnaissance

This chapter has one habit running through all three units: **every lookup returns a claim captured at a time, and no single claim is a verdict.** Registration records, certificate rows, passive DNS samples and IP-to-ASN hops each narrow the search. None of them names the person behind the infrastructure.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    D["Target domain"] --> B["IANA bootstrap or root record: find the authoritative server"]
    B --> R["WHOIS / RDAP record: save and hash before reading"]
    R --> RED{"Registrant redacted?"}
    RED -->|"yes"| F["Read dates, registrar, status, name servers"]
    RED -->|"no"| L1["Label the name: registrant, never operator"]
    F --> L1
    L1 --> CLAIM1["Claim = record at a capture time. Registry says who rents the name, not who is behind it"]

    D --> CT["CT search on the parent domain"]
    CT --> NAMES["Candidate names = leads: issuance records, not live services"]
    D --> PDNS["Passive DNS: sampled, with first-seen / last-seen"]
    NAMES --> SECOND["Find a second source before any stronger claim"]
    PDNS --> SECOND
    SECOND --> IP["Resolved IP address"]

    IP --> HOP["IP to prefix to ASN to network owner: each hop is a lookup, none is a verdict"]
    HOP --> CO{"Shared or CDN range?"}
    CO -->|"one IP serves many names via Host and TLS name"| PIV["Reverse-IP list = pivot leads, not attribution"]
    CO -->|"CDN address"| EDGE["Edge is the relay. Origin is hidden by design"]
    PIV --> CTRL["Run a known non-match through the same check"]
    EDGE --> CTRL

    CLAIM1 --> LEDGER["Ledger row: claim, source URL, retrieval time, capture artifact, status label"]
    SECOND --> LEDGER
    CTRL --> LEDGER
    LEDGER --> LIVE["Re-pull live before anything above Inference"]
    NS["Tool wants to contact the target's name servers"] -.->|"STOP: that is active"| CT
```

**How to read it:** the three branches (registration, names, hosting) are separate evidence streams. They only meet at the ledger, and each carries its own limits with it. The registration branch caps at "who rents the name", the names branch caps at "this name was issued or seen", and the hosting branch caps at "this network carries it". Joining them for a stronger claim requires a second independent source and a live re-pull.

### Side-by-Side Discrimination Table

| Confusable pair | Use **A** when… | Use **B** when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **Registrant** vs **operator** | A name appears in a registration record. Write *registrant*. | You have independent evidence of who runs the service (not the registry). | Treating the person who rents a name as the person running the site. |
| **Authoritative server** vs **directory site's WHOIS server** | You start any lookup: go to IANA's bootstrap or root record first. | Only as a convenience cross-check, never as the source of record. | Trusting a directory site's WHOIS server over IANA's own record. |
| **Redacted** vs **stop** | A field is redacted: keep reading dates, registrar, status, name servers. | You have read all the unredacted fields and logged them. | Stopping at "redacted" and losing the usable fields. Or buying licensed history to un-redact a person's data. |
| **Absent** vs **blank** vs **empty** | A field is *absent* from the record (not returned). | A field is *blank* in the response. Note that blank is not empty at the registry. | Reading "no value shown" as "nothing registered". |
| **Name server** vs **ownership** | You want to know who handles DNS for the name. | Never. Name servers are not an ownership signal. | Equating a DNS provider with the owner of the domain. |
| **CT row** vs **live service** | You want to know what names have had certificates issued under a parent. | You have a current, second-source observation that the host answers. | Reading a historical issuance as "this service is up now". |
| **CT / passive DNS (passive)** vs **contacting name servers (active)** | You search logs or sampled datasets without touching the target's infrastructure. | Only with explicit authorization and a changed scope. A tool that wants to query the target's name servers is active, so stop. | Quietly crossing from passive to active reconnaissance. |
| **Wildcard certificate** vs **"no subdomains"** | You see `*.example` in CT: the subdomains are hidden, not absent. | You have positive evidence (other sources) that none exist. | Treating a wildcard as "no subdomains", or absence from CT or passive DNS as non-existence. |
| **Lead** vs **Confirmed** | A candidate came from one source or a writeup. Label it a lead. | A claim you observed yourself and reproduced with a capture artifact. | Writing [Confirmed] for something you only read in a writeup. |
| **Edge address** vs **origin address** | The IP belongs to a CDN or hosting range: it is the relay. | You have evidence of the origin from outside the CDN path. | Believing a CDN address reveals the origin. |
| **Pivot** vs **attribution** | You list other names on an IP (reverse-IP) to generate leads. | You have corroboration beyond co-hosting that links the operators. | "Same IP means same owner" (the co-tenancy trap). |
| **Snapshot** vs **current** | You need a dated claim for the ledger: record the capture time. | You need a present-tense statement: re-pull live first. | Quoting a snapshot's expiry date as current. |

### Interleaved Practice Set

> [!question] **Problem 1: The tidy-looking handoff**  
> A teammate hands you notes on `shop-example.test`. They wrote: *"WHOIS registrant is REDACTED, so it is a dead end. Name servers are at a large CDN/DNS provider, so the CDN company owns the domain. The IP is in that provider's range, so the origin server is that IP."*  
> Identify every reasoning error, and say what you would do instead as your first three moves.

> [!check]- Answer & Why  
> **Errors (three, one per unit idea):**
>
> 1. *"Redacted = dead end."* Redaction hides personal fields only. Dates, registrar, status and name servers are still readable and still useful.
> 2. *"Name servers = owner."* Name servers show who handles DNS, not who owns the name. The registry says who rents the name, and it cannot say who is behind it.
> 3. *"CDN IP = origin."* A CDN address is the edge (the relay). The origin is hidden by design, so this IP cannot identify the operator or the origin.
>
> **First three moves:**
>
> 1. Get the authoritative server from IANA's bootstrap or root record, query it, and save and hash the response before reading it.
> 2. Read the unredacted fields (dates, registrar, status, name servers) and log them as a dated claim, with any named party labelled *registrant*.
> 3. Run a CT search on the parent domain for candidate names, and label whatever you find a lead.
>
> **Why:** each wrong conclusion treats a lookup result as a verdict. The correct approach keeps every result at the level of claim it supports.

> [!question] **Problem 2: Old certificate, new confidence**  
> CT shows a certificate for `vpn.corp-example.test` issued 14 months ago. A passive DNS sample shows that name resolving, with a *last-seen* date 9 months ago. Your colleague wants to write in the report: *"[Confirmed] Company runs a live VPN gateway at this name."* The same search also shows a wildcard certificate for `*.corp-example.test`, and they add: *"so there are no other subdomains."*  
> What status label do the two findings deserve, and what would you need before upgrading either claim?

> [!check]- Answer & Why  
> **VPN claim:** label it [Lead] (at best a dated observation). A CT row records issuance at a time, not a service now. Passive DNS is a sample with first-seen and last-seen times, and the last-seen date is 9 months old. Neither shows the host is up today.  
> **Upgrade path:** find a second, independent source, then re-pull live (within scope and still passive where required) before claiming anything above Inference. Record the capture artifact and retrieval time in the ledger.  
> **Wildcard claim:** wrong. A wildcard certificate means individual names are not listed in CT. It says nothing about whether subdomains exist, and absence from CT or passive DNS is not non-existence.  
> **Why:** the common thread is that indirect records have blind spots. Silence in a dataset is not evidence of absence.

> [!question] **Problem 3: Forty neighbours**  
> You resolve a suspect domain to one IP. A reverse-IP lookup lists 40 domains, one of which belongs to a company you were told is "connected" to the suspect. Your draft ledger row says: *"Suspect and Company share an IP, therefore the same operator. [Confirmed]."*  
> You also saved a registration record's expiry date from your notes last week and plan to write "expires next month."  
> (a) Fix the ledger row. (b) Fix the expiry statement. (c) What control would you run before trusting your prefix check, and what should it return?

> [!check]- Answer & Why  
> **(a)** Rewrite as a lead: the two names co-resolve to one address, which is a pivot, not attribution. One address serves many names (selected by the `Host` header and TLS name), so the address cannot identify the operator. Set the status to [Lead], and find corroboration beyond co-hosting. Record claim, source URL, retrieval time, capture artifact (transcript, hash), the prefix you used, and the date of the published-range page.  
> **(b)** A snapshot is a claim at a capture time. Re-pull the record live, then write the expiry date with its new retrieval time. Until then, say "as of [capture date], the record showed…".  
> **(c)** Run a known non-match through the same prefix-membership check. In this chapter's example, `216.90.108.31` correctly returns `False`. If a control that should fail returns `True`, your check is broken and every positive result is suspect.  
> **Why:** co-tenancy produces many false links, and stale data produces false facts. Controls and dating are the two cheap defenses.

> [!question] **Problem 4: The helpful tool**  
> You paste a domain into a recon tool. Its "full discovery" mode would contact the target's own name servers to enumerate names, and it also offers a one-click "unmask owner" button that buys licensed historical WHOIS records.  
> (a) What do you do about each feature? (b) You hit step 3 of your triage and the IP sits inside a CDN range, and you are now 8 minutes into that step. What does the chapter's rule say?

> [!check]- Answer & Why  
> **(a) Name-server enumeration:** stop. A tool that wants to contact the target's name servers is active, and this chapter's work is passive. Use CT search on the parent and passive DNS instead.  
> **(a) "Unmask owner":** do not use licensed history to un-redact a person's data. Redaction is a deliberate protection, and the registry cannot name who is behind a domain anyway. Work with the unredacted fields (dates, registrar, status, name servers) and independent evidence.  
> **(b)** Stop and re-triage. The rule is: any step beyond 6 minutes, or a CDN/hosting range at step 3, triggers re-triage. Here both conditions hold. Log what you have as leads, note that the edge is not the origin, and choose a different pivot.  
> **Why:** the speed a tool offers is not worth breaking scope or privacy boundaries. Time-boxes and stop triggers keep you from sinking effort into a dead pivot.

### Novel Transfer Challenge

> [!question] **Scenario: The pop-up charity**  
> You are asked to assess `relief-fund-example.test`, a donation site that appeared two weeks ago and is being shared on social media. You have 20 minutes, no authorization to touch the site or its infrastructure beyond passive sources, and you must hand over a ledger of what is and is not supported.  
> What you find:
>
> - The authoritative registration record (pulled from IANA's pointer, saved and hashed) shows a registrar, a creation date 16 days ago, a status, two name servers at a hosting company, and a redacted registrant.
> - CT shows two certificates for the parent: one for `relief-fund-example.test`, one for `donate.relief-fund-example.test`. Both were issued 15 days ago.
> - Passive DNS shows both names resolving to one IP (first seen 15 days ago, last seen 3 days ago).
> - That IP's prefix belongs to a mass-hosting provider. A reverse-IP list shows 200+ unrelated names, including two that imitate well-known charities.
> - A blog post you found says "the same gang runs all the fake charity sites on this host."
>
> Write the ledger: at least five rows, each with a claim, a status label ([Lead], [Inference] or [Confirmed]), and the evidence limit. Then state in two sentences what you may and may not conclude about *who runs the site*.

> [!check]- Answer & Why  
> **Ledger (example answer):**
>
| # | Claim | Status | Source / capture | Limit |
| --- | --- | --- | --- | --- |
| 1 | The domain was created 16 days ago, with the listed registrar, status and name servers. | [Confirmed] (for the capture time) | Authoritative record via IANA pointer; saved and hashed; retrieval time logged | A claim at a capture time. Re-pull live before stating present status. |
| 2 | The registrant is redacted. | [Confirmed] (as a fact about the record) | Same record | Redaction hides identity, and the registry cannot name who is behind the site anyway. Do not label any later name *operator*. |
| 3 | Certificates were issued for the parent and `donate.` 15 days ago. | [Confirmed] (as issuance records) | CT search results saved | Issuance is not a live service. Absence of other names is not non-existence. |
| 4 | Both names resolved to one IP between 15 and 3 days ago. | [Inference] | Passive DNS sample with first/last seen | A sample, not complete. It says nothing about now without a live re-pull. |
| 5 | The IP sits in a mass-hosting provider's prefix. | [Inference] | IP to prefix to ASN lookup; prefix and published-range page date recorded; known non-match control returned False | Network owner is not site operator. |
| 6 | Two imitation-charity names share the IP. | [Lead] | Reverse-IP list | A pivot from co-tenancy. The address serves many names, so this proves nothing about common operators. |
| 7 | "The same gang runs all fake charity sites on this host." | [Lead] (unverified secondary) | Blog post, URL and retrieval time | Read in a writeup, not observed. Never write [Confirmed] for it. |
>
> **Conclusion (two sentences):** You may state that the domain is new, was certificated within a day of registration, resolved to a shared mass-hosting address, and has a redacted registrant. You may not state who runs it, that it is linked to the imitation sites, or that it is live now, because the registry shows only who rents the name, shared-hosting adjacency is a lead and not attribution, and every dated record needs a live re-pull before anything above Inference.
>
> **Why this works:** it uses all three units in one pass. It starts from the authoritative record and reads past the redaction. It treats CT and passive DNS as dated, incomplete leads, and it handles the shared IP as a pivot rather than a verdict. It stays passive throughout, and the ledger keeps each claim at the level of evidence behind it.
