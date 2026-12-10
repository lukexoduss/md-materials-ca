## Registration records: WHOIS, RDAP, and redaction

### Advance Organizer

**Goal.** Pull the public registration record for a domain name. Read the fields that survive privacy redaction. Write down, in ledger form, what the record proves and what it cannot.

**When this applies.** A challenge or case gives you a domain name and asks "who is behind this?" or "how old is this?". This is the first infrastructure step. It queries a public registry, not the target's own servers.

**Two refreshers.**

- *ch00.it03:* run everything in your disposable Debian/Kali container, so the command transcript is your evidence.
- *ch00.it01:* a registry lookup is passive collection. A registrant who is an individual still carries personal information under RA 10173, so you collect only the fields the question needs.

**Three new ideas, three look-alike words:**

| Word | Plain meaning | Analogy |
| --- | --- | --- |
| **Registry** | The organisation that runs the master database for one top-level domain (TLD: the last label, such as `.com` or `.ph`) | The land titles office |
| **Registrar** | A retail company that rents names to customers and reports to the registry | The agent who files your paperwork |
| **Registrant** | The party the name is registered to | The name on the paperwork, which may not be the person living in the house |

**Two protocols.**

- **WHOIS** is the old protocol. It uses a plain-text connection on "port 43" (a numbered door on a server) and returns free text with no fixed layout.
- **RDAP** is the newer protocol. It uses ordinary HTTPS and returns JSON, which is labelled key–value data that tools can read reliably.

> [!warning] Timebox  
> **Novice budget: 15 minutes for one domain.** Stop and re-triage if you have no registry record saved after **5 minutes**. Typical causes: the wrong server for that TLD, an HTTP 429 rate limit, or a TLD that publishes no RDAP. Change method (see Boundary Conditions) instead of retrying the same query.

> [!note] Provenance legend (used throughout)  
> **[Captured]** means the author retrieved the output from a public page on 2026-12-05. **[You capture]** means the author could not run the command in this environment, so you run it and your transcript is the record. Nothing below is invented. Where a value is not known, it is marked as such.

---

> [!question] Entry Prediction  
> You look up a domain and the registrant fields read "redacted". A teammate says: "Dead end, the registrant is hidden. And if it *had* shown a company name, that company would be the one running the site."  
> Predict: (1) Is the redacted record worthless? (2) Is the second half of the claim safe?
>
> > [!check]- Answer & Why  
> > Both halves are wrong. (1) Redaction removes *personal contact fields*. Dates, the registrar, name servers and status codes remain, and those answer "how old?", "where was it rented?", "who answers DNS for it?" (2) A registrant is whoever the name is registered *to*. That can be a company, an agency that registered on someone's behalf, a privacy service, or the registrar itself. It is a legal paperwork fact, not proof of who runs the site.

### Conceptual Why + Worked Example

**Why these steps work.** A domain name is rented, not owned. Every rental is recorded in the registry's database. A public lookup shows a slice of that record. Since 2018 privacy pressure (GDPR), most registrars hide the personal slice, so registrant name, email, phone and address are redacted for most domains, though the data still exists inside the registry's records. The non-personal slice stays public, so the method is: ask the *authoritative* registry, read the surviving fields, and record each as a claim with a status label. [whoisxmlapi](https://whois.whoisxmlapi.com/rdap-endpoint-lookup)

```mermaid
flowchart TD
  Q["Question: who is behind example.com?"] --> B["Step 1: which server is authoritative for .com?<br/>(IANA bootstrap list)"]
  B --> REG["Registry (Verisign for .com)<br/>holds: name, status, dates, name servers, registrar"]
  REG --> REC["Public RDAP record (JSON)"]
  REG -. "personal contact data<br/>at registrar/registry, redacted for most names" .-> RED["Not public"]
  REC --> L["Ledger rows: claim, URL, time, capture, status"]
  L --> V["Second look before any label above Inference"]
```

**Decision table.** Each row shows the trigger and the alternatives rejected.

| Option | Verdict | Why |
| --- | --- | --- |
| Registrar's web lookup page | Rejected | Layout differs per site and the output is hard to capture as a file |
| Port-43 `whois` client | Kept as fallback | Needed when a TLD publishes no RDAP, but output has no fixed format |
| **RDAP via `curl` (free)** | **Chosen for `.com`** | Defined field names; the capture is a saved file plus a hash |
| Commercial WHOIS-history service (licensed) | Rejected | Licensed. It can surface old personal data, which fails the proportionality test from ch00.it01. No free equivalent is needed for this unit. |

**Step 1: setup.** The Debian package tracker lists `whois` 5.6.3 for the stable release, while oldstable carries 5.5.17. [debian](https://tracker.debian.org/pkg/whois)

```bash
# Base image: debian:trixie (Debian 13) disposable container; pinned tools: whois 5.6.3 (tracker), curl, jq
apt-get update && apt-get install -y whois curl jq
dpkg-query -W whois curl jq        # record these lines in your transcript
```

*Observed output:* **[You capture]**. The package versions your mirror serves are the pin of record.

**Step 2: find the authoritative server.** IANA publishes a bootstrap list that maps each TLD to its RDAP server. For `.com`, Verisign's RDAP service is the authoritative one, at the base URL `https://rdap.verisign.com/com/v1/`. The base URL plus `/domain/<name>` forms the query. [verisign](https://www.verisign.com/en_US/domain-names/registration-data-access-protocol/index.xhtml)

**Step 3: capture before you read.** Save the raw bytes, then hash them (the "capture at collection time" rule).

```bash
mkdir -p ~/ledger && cd ~/ledger
curl -sS -o rdap-example.com.json -D rdap-example.com.headers \
  https://rdap.verisign.com/com/v1/domain/example.com
sha256sum rdap-example.com.json | tee rdap-example.com.sha256
date -u +%Y-%m-%dT%H:%M:%SZ | tee rdap-example.com.retrieved
```

*Observed output:* **[You capture]**. If `curl` returns HTTP 429, you have hit a rate limit. A rate-limited server tells you to back off and retry later, so wait rather than hammering it. [github](https://github.com/letstool/http2rdap)

`example.com` is the domain IANA reserves for documentation. It is a public sample built to be looked up, so no real person's data is involved.

**Step 4: read the fields.**

```bash
jq '{name: .ldhName, status, events,
     nameservers: [.nameservers[].ldhName],
     signed: .secureDNS.delegationSigned,
     registrar_id: (.entities[] | select(.roles | index("registrar")) | .handle),
     roles_present: [.entities[].roles[]]}' rdap-example.com.json
```

**[Captured]** The values below come from a third-party page that reproduces Verisign's response for `example.com`. Your live run will have the same keys. The values may differ. [whoisxmlapi](https://whois.whoisxmlapi.com/rdap-endpoint-lookup)

| Field | Value in that capture | What it proves |
| --- | --- | --- |
| `ldhName` | `EXAMPLE.COM` | The name queried, in standard form |
| `registration` event | `1995-08-14T04:00:00Z` | Creation date, and the oldest the name can be. Copy date strings exactly. |
| `last update of RDAP database` | `2026-07-01T03:56:27Z` | **How old this snapshot is.** It dates the copy, not the domain. |
| `expiration` event | `2026-08-13T04:00:00Z` | A date earlier than today (2026-12-05) means: re-pull live before trusting it |
| Registrar entity | handle `376`, name `RESERVED-Internet Assigned Numbers Authority` | Where the name is rented. Here it is a reserved placeholder, not a shop. |
| `status` | three "client … prohibited" codes | Locks that block deletion, transfer and update |
| Name servers | `ELLIOTT.NS.CLOUDFLARE.COM`, `HERA.NS.CLOUDFLARE.COM` | Who *answers DNS* for the name |
| `roles_present` | registrar, plus a nested abuse contact whose name, phone and email are empty strings | **No registrant role appears at all** |

Two kinds of "nothing" show up here. The registrant role is *absent*. The abuse contact is *present but blank*. Neither tells you the registry holds no data. It tells you the public view omits it.

**Step 5: registry vs registrar data.** The registrar entity in this record contains only a handle, a name and blank contact slots. That matches the "thin" model, where the registry stores the domain, name servers, dates and registrar, while contact detail lives at the registrar. `.com` is a thin registry, which is why the record has no registrant. [Unverified for `.ph`: step 7 shows how to check.]

**Step 6: the failed path, and the corroboration that catches it.**

> **Wrong hypothesis (H1):** "The name servers identify who runs the site, so reading the record names the operator."  
> **Evidence that kills it:** two captures of the *same* Verisign record disagree on name servers. The Cloudflare capture above lists `ELLIOTT`/`HERA`. A second capture in a software project's documentation lists `a.iana-servers.net` and `b.iana-servers.net`, with DNS signing off. Creation date `1995-08-14T04:00:00Z` and the expiry string are the same in both. The registrar is the reserved IANA entry in the capture that includes it.  
> **What it corrects:** name servers *move*. They identify a DNS host, not a person. And the first capture you find may be stale. [github](https://github.com/letstool/http2rdap)

Only the first capture carries an internal timestamp, so the other capture is undated. Which one is current is **Unverified** until you pull it live. This is why Step 3 saves a time and a hash.

| # | Claim | Source URL | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | `example.com` created `1995-08-14T04:00:00Z` | `https://rdap.verisign.com/com/v1/domain/example.com` | author 2026-12-05 via two reproductions; yours: `.retrieved` | yours: `rdap-example.com.json` + sha256 | Inference until your live pull matches |
| 2 | Registrar ID is 376 (reserved IANA entry) | same | same | same | Inference, then Confirmed on your pull |
| 3 | Name servers are Cloudflare's | same | same | same | Unverified: the two captures conflict |
| 4 | The registrant is X | none | none | none | **Not claimable:** the record has no registrant role |

**Overturn condition for row 1:** a live pull whose `registration` event differs from `1995-08-14T04:00:00Z`.

**Step 7: the same question for a `.ph` name.** For Philippine names, the TLD-level record sits in IANA's root zone database. **[Captured]** (contact blocks and addresses omitted on purpose, because proportionality applies even to organisations):

```bash
# Base image: debian:trixie; package: whois 5.6.3
whois -h whois.iana.org ph
```

```text
domain:       PH
organisation: PH Domain Foundation
nserver:      1.NS.PH <addresses omitted>
whois:
status:       ACTIVE
remarks:      Registration information: http://dot.ph
created:      1990-09-14
changed:      2026-08-05
```

*Observed output:* the excerpt above is from IANA's web gateway to the same record, which is a front end to that server. Your own transcript is the record of use. Your `changed:` line may differ.

Three things to read. IANA names PH Domain Foundation as the organisation, shows 1990-09-14 as the creation date, and leaves the `whois:` line empty. That blank line means IANA lists *no* port-43 server for `.ph`. Separately, Wikipedia says dotPH Domains Inc. is the official registry operating `.ph`, `.com.ph`, `.net.ph` and `.org.ph`. The sponsor named at IANA and the operator named by Wikipedia are different organisations, and how they relate is [Unverified]. [iana](https://www.iana.org/whois?q=ph)[Wikipedia](https://www.wikipedia.org/wiki/.ph)

Now the disagreement. Three directory pages give three answers for the `.ph` WHOIS server: `whois.dot.ph`, `whois.nic.ph`, and "no official server". The method "ask a directory site" gives the wrong answer at least twice here. Corroborating against IANA, the source that owns the TLD's published details, catches it. All three claims stay **Unverified**. IANA's blank line is **Confirmed** once your transcript reproduces it. [domaindetails.com +2](https://domaindetails.com/tlds/ph)

### Faded Example

**Question:** For a `.ph` domain, what is your next step to find registration data, and what labels do your claims get?

**Step 1 (done):** `whois -h whois.iana.org ph` returned the record above, with a blank `whois:` line. Sponsor: PH Domain Foundation.

**Step 2 (done):** Three directory sites name three different WHOIS servers. None is IANA.

**Step 3 (yours):** Which label does each directory claim get, and why?

**Step 4 (yours):** Before querying any server a directory named, which file or list do you check for an RDAP route to `.ph`? Write the command.

**Step 5 (yours):** One overturn condition for the claim "IANA lists no WHOIS server for `.ph`".

> [!question] Fill Steps 3–5, then open the answer
>
> > [!check]- Answer & Why  
> > **3.** All three directory claims are **Unverified**. They disagree with each other and none comes from the owner of the TLD's published details. Agreement among sites that copy one another would not fix that.  
> > **4.** The IANA bootstrap file, which maps TLDs to RDAP servers: `curl -s https://data.iana.org/rdap/dns.json | jq '.services[] | select(.[0] | index("ph"))'`. A match returns the server entry. No match returns nothing. The author did not retrieve this file, so whether `.ph` has an RDAP entry is **Unverified**. Many country-code TLDs offer only WHOIS, so a "no match" result would be unsurprising. It would not be a failure.  
> > **5.** Overturn: a later IANA pull showing a non-empty `whois:` line. This is why the capture records its retrieval time, since the record's `changed:` date shows it is edited over time. [whoisxmlapi](https://whois.whoisxmlapi.com/rdap-endpoint-lookup)

### Boundary Conditions & Failure Modes

| Failure | Symptom | Response |
| --- | --- | --- |
| **Stale copy** | Record has an expiry before today, or two copies disagree | Re-pull live. Trust the internal "last update" event only as snapshot age. |
| **No RDAP for the TLD** | Bootstrap has no entry (common for country-code TLDs) | Fall back to port-43 `whois` *only if IANA lists a server*. Otherwise stop and log it. |
| **Rate limit (HTTP 429)** | Server refuses repeated queries | Back off; do not loop |
| **Proxy registrant** | Registrant is a privacy service, not a person | Report it as a *proxy*. The real customer is not in the public record. |
| **Registrant ≠ operator** | A company name appears | It is paperwork. An agency, a registrar or a family member may hold the name for someone else. |
| **Un-redacting** | Temptation to use licensed history data | Out of scope. It fails the lawful, proportionate, purpose-bound test, and a CTF does not need it. |
| **Scope** | A real person's domain | CTF scope is retired challenges and fictional or consenting personas only. Stop. |

**Not covered here:** how registry data connects to certificates, history of DNS, or hosting. Those are the next units.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (15 minutes)  
> In your container, pull the RDAP record for `example.net` (the sibling reserved sample). Save and hash the capture. Produce three ledger rows with status labels, plus one overturn condition. Name two fields you expect to match `example.com`'s record in *kind*, and one you would *not* put a label above Inference on.
>
> > [!check]- Answer & Why  
> > The base URL is `https://rdap.verisign.com/net/v1/`, because Verisign serves `.net` as well as `.com`. The author did not retrieve `example.net`, so no values are given; your capture supplies them. Expect the same *kinds* of field: registrar entity, events, status codes, name servers. Creation date and registrar ID are slow-changing, so they suit rows labelled Confirmed after a live pull. The name servers are the field to hold at Inference or Unverified, per the failed path. The overturn condition names a specific differing value on a later pull. A claim of "registrant" would be wrong whatever you find, because the thin record has no registrant role to cite. [verisign](https://www.verisign.com/en_US/domain-names/registration-data-access-protocol/index.xhtml)

> [!question] Transfer: a novel case  
> A practice prompt says: "The flag is the name of the person who runs the site." Your RDAP pull shows a registrant organisation: a small web-design company. What label does "that company's owner runs the site" get, and what diagnostic evidence would you need to change it?
>
> > [!check]- Answer & Why  
> > **Inference** at best, and the claim "operator = this owner" is **Speculation** as stated. A design company typically registers names on behalf of clients, so the registrant being the agency fits both "agency runs the site" and "agency registered it for a client". Diagnostic evidence must *separate* those: for example, an earlier or later record showing a different registrant, or the site's own pages naming who operates it. Also check the requested answer format first (the ch00 habit). The prompt may want an organisation name, not a person. Because individuals' data carries RA 10173 weight, record only the field the question needs.

### Retention Anchors

**Decision triggers**

- Given a domain → get the **authoritative** server first (IANA bootstrap or root record), then query. Save and hash before reading.
- See "redacted" → read dates, registrar, status and name servers. Do not stop.
- See a registrant name → label it *registrant*, never *operator*.

**Invariants**

- A record is a **claim at a capture time**. Date it, and re-pull live before anything above Inference.
- The registry says who rents the name. It cannot say who is behind it.
- Absent is not blank, and blank is not empty at the registry.

**Common error traps**

- Trusting a directory site's WHOIS server over IANA's own record.
- Treating name servers as ownership.
- Quoting a snapshot's expiry date as current.
- Reaching for licensed history to un-redact a person's data.
