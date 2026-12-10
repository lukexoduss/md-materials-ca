---
deck: Tech::CA-CTF::ctf_07_osint_reconnaissance
tags: [weave, ch04]
status: draft
---

<!-- anki-mod: 1796868430 -->
<!-- anki-hash: 7e6e40c80b -->
<!-- anki-id: 1796868430572 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] A WHOIS/RDAP record shows the registrant fields as "redacted." What do you do next?  
A: Keep reading: dates, registrar, status codes and name servers still carry usable evidence.  
Extra: Redaction hides the person's data, not the record's metadata, so stopping there throws away the leads that remain.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: 37d20cb162 -->
<!-- anki-id: 1796868430688 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] Why label a name in the registration record "registrant" rather than "operator"?  
A: The registry only records who rents the domain, not who runs or is behind the site.  
Extra: The registry cannot say who is behind a name, so "operator" would claim more than the source supports.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: db1158e265 -->
<!-- anki-id: 1796868430812 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] Registrant details versus the name servers listed: what can each support, and what can neither prove?  
A: The registrant field supports a claim about who rents the name; name servers support a claim about where DNS is hosted. Neither proves ownership of the site's operation.  
Extra: Treating name servers as ownership is a listed error trap; they show a DNS provider relationship, not an owner.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: e8f2a5e72e -->
<!-- anki-id: 1796868430939 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] Why must a WHOIS record be dated, and re-pulled live before any claim above Inference?  
A: A record is a claim as of its capture time, so a snapshot's values (expiry date, status, name servers) may no longer be true.  
Extra: Quoting a snapshot's expiry date as current is the error this invariant prevents.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: ebca0ef615 -->
<!-- anki-id: 1796868431076 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] Your capture of a record looks "blank" in a field. Why is that not the same as "empty at the registry"?  
A: Absent, blank and empty are different states; a field may be redacted, omitted by the tool, or genuinely unset, and only the authoritative source distinguishes them.  
Extra: Reading a blank as "nothing there" turns a display artifact into a false finding.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: 391da006cb -->
<!-- anki-id: 1796868431220 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] Redaction hides a person's data in the registry record. Why is buying licensed WHOIS history the wrong response?  
A: It is an attempt to un-redact a person's data, reaching past what open-source recon can legitimately and defensibly establish.  
Extra: The fix for redaction is to work the remaining metadata and a second source, not to buy around the privacy control.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: c3ce1da7a8 -->
<!-- anki-id: 1796868431340 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / WHOIS & RDAP] Why save and hash a WHOIS response before reading it?  
A: It fixes the evidence as captured at that time, so later claims can cite an unchanged artifact.  
Extra: Records change; the hash proves what you saw when you saw it.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: d88589f9d5 -->
<!-- anki-id: 1796868431466 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] The question is "what names exist under example.org?" Which source do you check first, and why?  
A: A certificate transparency search on the parent domain, because issuance is publicly logged and searchable without touching the target.  
Extra: It is passive, so it enumerates candidate names without alerting or querying the target's infrastructure.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: b0002b0ed6 -->
<!-- anki-id: 1796868431599 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] What does a CT log row establish, and what does it not?  
A: It establishes that a certificate was issued for a name at a time; it does not show a service running there now.  
Extra: Issuance is a historical event, so "a cert exists" cannot be restated as "the site is live."
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: 4da3a4696b -->
<!-- anki-id: 1796868431719 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] A subdomain turns up in CT. What status do you give it, and what is needed before a stronger claim?  
A: Label it a lead, then find a second independent source before upgrading the claim.  
Extra: A single source can be a stale issuance or a typo; corroboration is what earns a stronger label.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: cc6c94e776 -->
<!-- anki-id: 1796868431837 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] Why is a tool that contacts the target's name servers a stop signal in this workflow?  
A: Querying the target's own name servers is active contact, which breaks the passive-only constraint of this stage.  
Extra: Passive DNS and CT answer from third-party data, so the target never sees the lookup.
---
<!-- anki-mod: 1796868431 -->
<!-- anki-hash: 5c92f3bd0b -->
<!-- anki-id: 1796868431970 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] Passive DNS shows a name with first-seen and last-seen times. How should you read those timestamps?  
A: As a sample of what a sensor observed in that window, not a complete or current record of the name.  
Extra: The sensor only sees queries that passed it, so the times bound observation, not existence.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 432fc43d9a -->
<!-- anki-id: 1796868432097 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] Why is "not found in CT or passive DNS" not evidence that a name doesn't exist?  
A: Both are partial sources: a name may be unissued, uncertified, or simply never observed by the sensors.  
Extra: Absence from a sample is only absence from the sample.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 648fd8b3d9 -->
<!-- anki-id: 1796868432246 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] CT shows only a wildcard certificate (*.example.org). Why can't you conclude there are no subdomains?  
A: A wildcard covers any single-label subdomain without listing them, so it hides the actual names rather than proving there are none.  
Extra: The wildcard is the reason the log is silent, which makes it a reason to pivot to other sources.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 9e8d1318d8 -->
<!-- anki-id: 1796868432371 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] You read in a blog writeup that a host belongs to the target. Why can't you record it as [Confirmed]?  
A: [Confirmed] requires your own evidence you captured; a writeup is secondhand and stays at a lower label until you verify it.  
Extra: The status label records how you know, not how plausible it sounds.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 39dfe6c913 -->
<!-- anki-id: 1796868432541 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / CT & Passive DNS] Every claim gets a ledger row with a status label. Why does the label matter more than the claim wording?  
A: It tells a later reader how much weight the claim can bear and what verification is still owed.  
Extra: Identical sentences can sit at Lead or Confirmed; only the label separates them.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 641dbe8d69 -->
<!-- anki-id: 1796868432672 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] What is the lookup chain from an IP to a network owner, and what does each hop produce?  
A: IP → prefix → ASN → network owner; each hop is a lookup that yields a fact about the network, none a verdict about the site.  
Extra: The result names who runs the network, which is a different party from whoever runs a service on it.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 5b79a41349 -->
<!-- anki-id: 1796868432785 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] Why does "same IP means same owner" fail?  
A: One address serves many names, selected by the `Host` header and TLS server name, so co-located sites can belong to unrelated operators.  
Extra: The address identifies a server endpoint; the name sent in the request decides which site answers.
---
<!-- anki-mod: 1796868432 -->
<!-- anki-hash: 6c1f95285e -->
<!-- anki-id: 1796868432916 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] Why does "a CDN address reveals the origin" fail?  
A: A CDN address is the edge relay, and hiding the origin behind it is the CDN's design purpose.  
Extra: Resolving a name to a CDN range tells you about the relay, not where the origin server sits.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: b928d37ab8 -->
<!-- anki-id: 1796868433034 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] A reverse-IP lookup returns 40 domains on one address. What status do those domains get, and why?  
A: Leads only, because a pivot is not attribution: co-tenancy shows shared hosting, not shared control.  
Extra: Each listed domain needs independent corroboration before any link to your target is claimed.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: f23c969ec8 -->
<!-- anki-id: 1796868433170 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] Pivot versus attribution: what is the boundary between them?  
A: A pivot finds candidates that share a property with your target; attribution requires independent evidence tying them to the same party.  
Extra: Shared infrastructure is a property many unrelated parties share, so it cannot stand in for that evidence.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: cb99af781e -->
<!-- anki-id: 1796868433313 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] Why run a known non-match through the same check (for example `216.90.108.31` returning `False`)?  
A: A control shows the check can return a negative; if everything matches, the method is not discriminating.  
Extra: Without a control you cannot tell a real match from a check that always says yes.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: 7a299b5621 -->
<!-- anki-id: 1796868433443 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] Transfer: you resolve the target's name and the IP falls in a large CDN's published range. What do you do?  
A: Stop and re-triage: treat the address as an edge relay, drop origin-by-IP attribution, and look for other passive sources.  
Extra: A CDN/hosting range at step 3 is a named stop condition, since further IP-based steps would yield co-tenancy noise.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: 43cfa64d96 -->
<!-- anki-id: 1796868433573 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] Which fields belong in the ledger row for an IP-to-owner claim, and why record the prefix and range-page date?  
A: Claim, source URL, retrieval time, capture artifact (transcript, hash) and status label, plus the prefix used and the date of the published-range page.  
Extra: Prefix assignments and published ranges change, so the dated prefix lets anyone replicate or challenge the result.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: f77ab0daba -->
<!-- anki-id: 1796868433687 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Shared Infrastructure] What time-box rule applies to a pivot, and what does it trigger?  
A: Any single step running beyond 6 minutes triggers a stop and re-triage.  
Extra: A long-running step usually signals a low-yield path, so the limit forces a method check instead of sunk-cost digging.
---
<!-- anki-mod: 1796868433 -->
<!-- anki-hash: 30bf95acd5 -->
<!-- anki-id: 1796868433817 -->
<!-- status: approved -->
Q: [Ch4 Infrastructure Recon / Cross-concept] Transfer: a domain's WHOIS is redacted, CT shows three subdomains, and all resolve to one shared-hosting IP. What can you claim about who operates the site?  
A: Nothing about the operator; you can claim a registration timeline, three leads on names, and co-tenancy on one host, each with its status label.  
Extra: Each source is a claim at a time, and none identifies a controlling party, so the ledger should hold leads awaiting independent corroboration.
