## Certificate transparency and passive DNS

### Advance Organizer

**Goal.** Given a parent domain and a question like "what hostnames exist under it?", produce a list of candidate subdomains from two sources that never contact the target. Label every candidate a **lead**, say what each source cannot prove, and stop inside a timebox.

**Refresher (ch04.it01).** A WHOIS/RDAP record tells you who registered a domain and when, but registrars often redact it. It describes the *registered* name (`example.ph`). It does not list the hostnames *under* it (`vpn.example.ph`).

**Terms, pre-trained.**

- **Subdomain**: a name added to the left of a registered domain, such as `vpn.example.ph`.
- **Certificate transparency (CT) log**: a public, append-only list of certificates that certificate authorities (CAs) have issued. Anyone can read it.
- **SAN (Subject Alternative Name)**: the list of hostnames a certificate claims. One certificate can name many hosts.
- **Passive DNS**: a database of DNS answers that sensors saw while watching ordinary resolver traffic, stored with first-seen and last-seen times. You query the database, not the target.

**When it applies.** The question is "what names exist or existed under X?" and you want to avoid sending the target a single packet.

**Novice timebox: 30 minutes total.** Spend 10 on CT, 10 on passive DNS, and 10 on corroboration and the ledger.

**Stop and re-triage if:**

- 15 minutes pass with no candidate beyond the parent domain.
- Your only support for a candidate is one source.
- You catch yourself typing `dig @<target's name server>` (see Boundary Conditions).

> [!question] Entry Prediction  
> A retired CTF prompt says: *"We forgot what our secret domain name was… it starts with `6a..`. Hint: the domain name is not bruteforcable."* You know the parent domain, `jctf.pro`. Before reading on, predict two things: (1) why does guessing names with `dig` fail, and (2) which public record might still contain the name?
>
> > [!check]- Answer & Why  
> > (1) The unknown part is a long label, 48 hex characters in the real challenge. With only the first 2 characters known, 46 unknown hex digits give $16^{46} = 2^{184}$ possibilities, so no wordlist or brute force can cover it. (2) A CA must log a certificate for that hostname, and CT logs are public. They are the one place a name can be *listed* without anyone having to guess it.

### Conceptual Why + Worked Example

**Why CT works.** Browsers distrust certificates that cannot be shown to be in public logs. A CA therefore submits each certificate and the log returns a signed receipt. Whoever deploys `secret.example.ph` with a public certificate has also published that name, usually without noticing. The diagram below shows the flow. No arrow reaches the target's servers.

```mermaid
flowchart LR
  O[Site owner requests certificate for a name] --> CA[CA issues certificate]
  CA --> L[Public CT log appends entry]
  L --> S[Search index such as crt.sh]
  S --> Y[You read: names, issuer, dates]
  R[Ordinary resolver traffic] --> P[Passive DNS sensor stores answers with first/last seen]
  P --> Y
  T[Target web server and name servers]
  Y -. you never contact .-> T
```

**Worked example: justCTF 2020, "Forgotten name" (retired; CTFtime task 14635).** Source: terjanq's writeup at <https://ctftime.org/writeup/25870>, retrieved 2026-12-05.

1. **Read the prompt for the answer it wants.** The answer form is a hostname beginning `6a`. [Confirmed: prompt text in the writeup.]
2. **Choose the technique, with the alternatives rejected.**
   - *Brute-force the label.* Rejected: the $2^{184}$ arithmetic above, and the hint says not to.
   - *WHOIS/RDAP.* Rejected: it describes `jctf.pro`, not hostnames below it.
   - *CT search.* **Chosen.** The trigger artifact is that other challenges from that CTF were hosted under `*.*.jctf.pro`, so a family of names under a known parent exists. [Confirmed: writeup.]
3. **Run the query.** Everything here is **base image Kali (kali-rolling), package `curl`, plus `jq`**. I could not run it successfully in my authoring sandbox, so no result rows are shown.

   

   ```bash
   # Base image: kali-rolling container. Packages: curl, jq. Record `curl --version | head -1` and `jq --version`.
   curl -s 'https://crt.sh/?q=%25.jctf.pro&output=json' | jq -r '.[].name_value' | sort -u
   ```

   Observed in my sandbox (Ubuntu 24.04.5, not Kali; curl 8.5.0; jq not installed): `curl: (6) Could not resolve host: crt.sh`. The sandbox blocks that host. Run this yourself and keep your own transcript. `%25` is a URL-encoded `%`, the wildcard crt.sh uses for "any label here". If your container also fails to resolve `crt.sh`, you have hit the stop-and-re-triage trigger. Check your container's DNS before suspecting the technique.
4. **Read the finding.** The writeup reports a listed name of the form `<48 hex characters>.web.jctf.pro`. [Confirmed: writeup. Not re-observed by me.]
5. **Decode.** Observed in my sandbox:

   

   ```bash
   # Base image: Ubuntu 24.04.5 (Debian-family; Kali equivalent: package `xxd`). xxd 2023-10-25, Python 3.12.3.
   L=6a7573744354467b633372545f6c34616b735f6f3070737d
   echo -n "$L" | wc -c          # 48
   echo -n "$L" | xxd -r -p      # justCTF{c3rT_l4aks_o0ps}
   echo -n "$L" | xxd -r -p | wc -c   # 24
   ```

   Each pair of hex digits is one byte, so 48 characters decode to 24 bytes, and `6a` is `j`. That is why the prompt's "starts with `6a`" works as a cue.
6. **Write the ledger row.**

| Claim | Source URL | Retrieved | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| A CT listing for `jctf.pro` contained the hex-label hostname | <https://ctftime.org/writeup/25870> | 2026-12-05 | none saved | [Unverified]: I read the writeup and did not re-query crt.sh |

   On a live task you would save your own crt.sh result page, a hash of it, and the transcript.

### Faded Example

**Case: DEF CON CTF Quals 2019, "Can't Even Unplug It" (retired, solved offline).** Source: <https://oooverflow.io/archive/c/cant_even_unplug_it/>, retrieved 2026-12-05. The description says the team deployed a site on a `military-grade-secrets.dev` subdomain and got a certificate. The boss then wanted another name and finally "unplugged" the server. The archive's own notes say the *first* domain names are recoverable only via certificate transparency, and Hint 2 points to "a very reliable Internet time machine".

> [!question]  
> Fill in the four blanks, then check.
>
> 1. The first query is a CT search for ______ (what exact name pattern?).
> 2. A teammate says: "The certificate exists, so I'll just open the site." Why does that fail here? ______
> 3. The second source that corroborates content existed at some time is ______.
> 4. Write the status label for "the site was publicly reachable at some point" and one overturn condition. ______
>
> > [!check]- Answer & Why
> >
> > 1. A wildcard search on the parent: `%.military-grade-secrets.dev`. Subdomains are what you lack, so you search the parent.
> > 2. The server was unplugged. A certificate listing records that a name was *issued*, not that anything answers there now. This is the misconception the unit refutes.
> > 3. The Internet Archive's Wayback Machine. A capture proves a page existed at a time. It does not prove who wrote it (an archived page shows existence, not authorship).
> > 4. For example: **[Inference]** the site was reachable at some point, supported by a CT entry plus an archive capture. Overturn if the capture's recorded URL turns out to be a different name than the CT entry, because then the two sources describe different hosts.

### Boundary Conditions & Failure Modes

> [!warning] The failed path, named  
> **Wrong hypothesis: "A certificate for a name means a service is running there now."** The DEF CON 2019 case kills it. The names came from CT, the server was gone, and the content came only from an archive. A CT row records *issuance* (issuer, validity dates, log entry time). It never records a live service.

| Failure | Why it happens | What to do |
| --- | --- | --- |
| Wildcard certificate (`*.example.ph`) | One certificate covers every label, so no individual subdomain is named | Treat absence as *unknown*. Look at passive DNS instead. |
| Name missing from CT | Internal CAs, plain HTTP, and non-web services have no public certificate | Absent from CT does not mean the name does not exist. |
| Many names in one certificate | A SAN list can bundle unrelated hosts | Label each name a lead. Do not assume one organisation runs them all. |
| Passive DNS gap | Sensors only see traffic they sit on; a name nobody queried is not recorded | Treat the database as a sample, not a census. |
| Direct query to the target's name servers | `dig @ns1.<target>` and wordlist guessing send the target traffic its operator can log | That is **active** collection. Querying only through CT and passive DNS keeps you passive. |

**Second misconception: "any DNS query to the target's name servers is passive."** It is not. If you ask the target's own authoritative server, they see your address. A query through a public resolver reaches that server from the *resolver's* address. [Inference: general DNS behaviour; I did not test it here.] Brute-forcing names is still a stream of queries about the target. Keep it out of this procedure.

**Passive DNS access.** Every passive DNS service I know of needs an account or an application. [Unverified: current terms, check each provider.] That conflicts with the clean-browser-profile rule from earlier units. Use a dedicated research account that is not your personal one, and record it in the ledger.

**Data Privacy Act boundary (RA 10173).** Spiral from ch00.it01.

- A hostname for an organisation is normally not personal information.
- A hostname can embed a person's name, and certificate or passive DNS history can carry an email address. Those become personal information.
- Keep collection lawful, proportionate and tied to the stated CTF purpose, and stop at the leads. [Inference: not legal advice.]
- Run this only on retired challenge domains or domains you own or have written authority over. That includes a `.gov.ph` project domain.

**PH-specific sources, tied to the question each answers.**

| Question | Source | What it cannot tell you |
| --- | --- | --- |
| Who administers the parent? | `.gov.ph` registration has been handled by DICT since 3 Feb 2020, at dns.gov.ph [Confirmed: DOST-ASTI notice]. `.ph` is run by DotPH and the PH Domain Foundation [Confirmed: IANA record]. | The subdomains beneath it |
| What names were issued certificates? | CT search (this unit) | Whether any is live |
| Which names resolved, and when? | Passive DNS (this unit) | Content; names nobody queried |
| What did a page show then? | Archive captures | Authorship |

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (SunshineCTF 2022, "Transparency", retired).** Prompt: *"…look where you might look at the cryptographic history of the sunshinectf.org domain! There's a Yeti in one and a Nimbus in another!"*  
> Source: <https://ctftime.org/writeup/36003>. Unassisted, write:  
> (a) the first query and what it searches;  
> (b) what "a Yeti in one and a Nimbus in another" plausibly refers to;  
> (c) the stop-and-re-triage condition and timebox.
>
> **Transfer.** A teammate writes: "crt.sh shows a certificate for `vpn.<domain>` issued last week, so their VPN is up." Reply with a status label, one second source you would use without touching the target, and an overturn condition.
>
> > [!check]- Answer & Why  
> > **(a)** A CT search on `sunshinectf.org` that returns every logged certificate for the name over time. The prompt's "cryptographic history" means the history of certificates. The writeup reports the flag in the identifiers of the certificate dated 18 November. [Confirmed: writeup. Not re-observed by me.]  
> > **(b)** [Inference] Yeti and Nimbus read as the names of CT logs. A certificate can be logged in more than one, so the same entry shows up in several places. [Unverified: I have not checked the logs' current status.]  
> > **(c)** Timebox about 15 minutes. If the first page of results gives no certificate with an unusual identifier, re-read the prompt and the listing's date range before widening the search.  
> > **Transfer:** Label it **[Inference]**, not [Confirmed]. Issuance does not mean the VPN is up. Corroborate with passive DNS first-seen and last-seen times for that name, or an archive capture. Overturn if passive DNS shows the name never resolved, or last resolved before the certificate was issued. Note that an *absent* passive DNS record would only be a sampling gap, not proof either way.

### Retention Anchors

**Decision triggers**

- Question is "what names exist under X?" → CT search on the parent first.
- Candidate found → label it a lead and find a second source before any stronger claim.
- A tool wants to contact the target's name servers → stop. That is active.

**Invariants**

- A CT row is a record of issuance at a time, not a service now.
- Passive DNS is a sample with first-seen/last-seen times.
- Every claim gets a ledger row with a status label.

**Error traps**

- Treating a wildcard as "no subdomains".
- Treating absence from CT or passive DNS as non-existence.
- Writing [Confirmed] for something you only read in a writeup.

*Next: ch04.it03 asks what you may and may not conclude when two names turn out to share infrastructure.*
