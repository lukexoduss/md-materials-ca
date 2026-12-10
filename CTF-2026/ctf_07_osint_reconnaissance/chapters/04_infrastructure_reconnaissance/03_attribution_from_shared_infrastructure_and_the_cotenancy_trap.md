## Attribution from shared infrastructure, and the co-tenancy trap

### Advance Organizer

**Where this fits.** Chapter 4 teaches you to learn about a target from its infrastructure without touching it. Registration records (ch04.it01) and certificate transparency plus passive DNS (ch04.it02) gave you names and history. This unit adds the layer underneath: the numbered network address a name resolves to, and who runs the network around it.

**The problem it solves.** CTF questions often ask "who runs this site?" or "are these two sites related?" The tempting shortcut is "same IP, same owner." That shortcut is wrong often enough to cost you a flag and a false claim in a real report.

**Refresher (ch04.it02):** certificate transparency logs and passive DNS history let you find names and past resolutions without contacting the target. Both are evidence about *names*. This unit is about *addresses*.

**Three terms, defined once:**

- **IP address:** the numbered address a DNS answer gives you, such as `216.90.108.31`.
- **ASN (Autonomous System Number) and BGP prefix:** an ASN is the ID of one organisation's network as seen by the internet's routing system. A BGP prefix is a block of addresses, written like `216.90.108.0/24`, that the ASN announces as "reach these through me." The `/24` is CIDR notation for the block's size.
- **Co-tenancy:** many unrelated customers served from the same address or the same machine.

> [!warning] Provenance and what was not run  
> I could not reach a retired CTF archive I could verify for this topic. This unit therefore uses publicly published vendor reference data (Team Cymru's documentation example and Cloudflare's published IP ranges) and public lookup pages. The `whois`/`dig` commands below are the ones you run yourself. Their "observed output" is either quoted from the vendor's own documentation or from the offline Python check I ran (Ubuntu 24.04, Python 3.12.3). Where I did not observe output, the block says "your transcript". Do not paste someone else's output into your ledger as if you collected it. Capture your own.

> [!question] Entry Prediction  
> Two hostnames each resolve to an address inside AS13335, which belongs to Cloudflare. Before reading on, write down (a) whether that supports "the same person runs both sites," and (b) what the address would have to be for it to support that claim.
>
> > [!check]- Answer & Why  
> > (a) It does not support common ownership. The address belongs to Cloudflare's network, and Cloudflare fronts a huge number of unrelated customers. The IP tells you who runs the *network path*, not who runs the *site*. (b) You would need the address to sit in space that a single organisation runs and uses only for itself, plus other evidence (registration, certificates, content) that does not come from the IP at all. Even then, the IP only supports "this organisation runs this network," not "this person wrote this site."

### Intuition to Formalism (Concreteness Fading)

**Concrete.** An IP address is a street address. A single-owner house has one household at its address. A hosting provider is an apartment tower with hundreds of tenants at one street number. A content delivery network (CDN, a company that sits in front of websites and relays their traffic) is a giant postal sorting depot. Mail for thousands of unrelated businesses is handed to you at the depot's door, and the depot knows where each business really lives. You do not.

Learning that two businesses use "the same address" tells you almost nothing when the address is a tower or a depot.

**Representational.** Here is how an address maps up to a network owner, and where the trail stops:

```mermaid
flowchart LR
  H[Hostname] -->|DNS A record| IP[IP address]
  IP -->|longest matching prefix| P[BGP prefix]
  P -->|announced by| A[ASN and org name]
  A -->|runs the network| N{What kind of network?}
  N -->|self-operated| O1[Weak hint about the operator of the IP]
  N -->|hosting provider| O2[Many unrelated tenants]
  N -->|CDN edge| O3[Origin server hidden behind it]
  O2 --> X[STOP: ownership of the site is not shown by the IP]
  O3 --> X
```

Both unattributable branches end at the same stop. The IP to ASN step is a lookup, not a conclusion.

**Abstract invariant.** An IP address supports a claim about *whoever runs the network that address sits in*. It supports a claim about *whoever operates a particular site* only when diagnostic evidence from outside the IP (evidence that separates "same operator" from "same landlord") agrees.

**Infrastructure pivot vs attribution.** A *pivot* is using one infrastructure fact (an IP) to find other things connected to it, such as other hostnames. Pivoting produces *leads*. *Attribution* is a claim about who is responsible. A pivot result is never an attribution by itself.

### Worked Example: Reading an address that points at a CDN

**Question (answerable form):** "Do the hostnames on these two bgp.he.net records plausibly share an operator, yes or no, with a status label?" **Timebox:** 15 minutes for a novice. **Stop and re-triage if** any single step passes 6 minutes, or if step 3 shows a CDN range (then the IP route is closed and you switch to diagnostic evidence from step 5).

**Artifacts (public records, read-only; hostnames omitted because they add nothing and these are not CTF targets):**

- Record 1 (bgp.he.net DNS page): addresses `104.26.8.18`, `104.26.9.18` and `172.67.70.179`, with `104.26.8.18` mapped to prefix `104.26.0.0/20`, origin AS13335 Cloudflare, Inc.
- Record 2 (bgp.he.net DNS page): addresses `104.21.12.32` and `172.67.131.237`, mapped to AS13335 Cloudflare, Inc.

**Step 1. Resolve and record the address.** Alternative rejected: guessing from the page's look. A site's appearance is not infrastructure evidence.

**Step 2. Map each address to prefix and ASN.** Run it yourself in a disposable container:

```bash
# Base image: debian:bookworm (or kali-rolling), run as: docker run --rm -it debian:bookworm bash
apt-get update && apt-get install -y whois bind9-dnsutils python3
dpkg-query -W whois bind9-dnsutils python3     # record the versions you got in your ledger
whois -h whois.cymru.com " -v 216.90.108.31"   # Team Cymru's own documented example IP
```

**Observed output (quoted from Team Cymru's published documentation, not collected by me):**

```
AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name
23028 | 216.90.108.31 | 216.90.108.0/24 | US | arin | 1998-09-25 | TEAM-CYMRU - Team Cymru Inc., US
```

**Your transcript:** run the same command on `104.26.8.18` and paste your output. The leading space inside the quotes stops your local `whois` client from swallowing the flags. Needs outbound TCP 43 to `whois.cymru.com`. If your network blocks it, the same service answers over DNS: `dig +short 18.8.26.104.origin.asn.cymru.com TXT` (octets reversed, per the vendor's documented form). Free tools only, no licence needed.

**Step 3. Test the range against what the network owner publishes.** Alternative rejected: trusting an ASN *name* alone. An ASN lookup answers "who announces this," but Cloudflare publishes its own address list, which is stronger. I took the ranges from cloudflare.com/ips (page marked "Last updated: Sep 28, 2023"; [Unverified] whether it has changed since, so re-fetch it for any real use) and ran an offline membership check:

```bash
# Base: any Debian/Kali container with python3 (author ran on Ubuntu 24.04, Python 3.12.3; stdlib only, same result elsewhere)
python3 /tmp/cf_check.py
```

**Observed output:**

```
104.26.8.18     in_published_cloudflare_range=True 104.24.0.0/14
104.21.12.32    in_published_cloudflare_range=True 104.16.0.0/13
172.67.70.179   in_published_cloudflare_range=True 172.64.0.0/13
172.67.131.237  in_published_cloudflare_range=True 172.64.0.0/13
216.90.108.31   in_published_cloudflare_range=False
```

The script is just `ipaddress.ip_address(a) in ipaddress.ip_network(cidr)` over the 15 published IPv4 ranges. All four addresses from the two records sit in Cloudflare edge space, so these are Cloudflare's addresses, not the sites' own. The `216.90.108.31` row is your control: it correctly fails.

**Step 4. Name the competing hypotheses.**

- **H1:** one operator runs both sites.
- **H2:** two unrelated Cloudflare customers.
- **H3:** related sites using the same CDN by habit.

The IP evidence fits all three equally, so it is not diagnostic.

**Step 5. Seek diagnostic evidence, not more IPs.** These come from a different path than the address itself:

- the registrant data in RDAP, if not redacted (ch04.it01);
- certificate names in CT logs (ch04.it02);
- content and contact strings you can capture and hash.

**Caution on certificates:** historically, Cloudflare's shared certificates listed many unrelated customers' hostnames in one certificate. A shared certificate is only diagnostic if you check it was not a pooled CDN certificate. [Inference, from long-standing CDN practice; verify the certificate's issuer and subject in your own capture.]

**The failed path.** The wrong hypothesis was: "both resolve into AS13335, so they are one operator." The evidence that kills it is step 3: the addresses are in the CDN's own published ranges, so the match reflects the CDN's customer base, not the sites' ownership. It corrects the misconception "same IP, same owner."

**Status for this question:** same operator = **Unverified** (no diagnostic evidence collected). Overturn condition: a certificate or registration record that names the same non-CDN party for both.

### First-Principles Mechanism & Misconceptions

**Why it works this way.** DNS answers are cheap to point anywhere. One IP can serve many hostnames because the web server reads the requested name from the HTTP request (the `Host` header) or the TLS handshake (the name the client asks for) and picks the right site. That is the mechanism of shared hosting and CDNs. The address says "this machine or network"; the name says "which site." One address, many names, many owners.

**A second wrinkle: ASN data can disagree with itself.** The same bgp.he.net record for `172.67.70.179` shows prefix `172.67.64.0/20` under AS13335 *and* the broader `172.67.0.0/16` under a different AS (AS52925). [Inference] Routing uses the most specific matching prefix, so the narrower one wins. Both answers appear in data sources, so always record which prefix you used.

> [!question] Misconception 1: Predict  
> Someone says: "Reverse-IP lookup (a service that lists every hostname seen on an IP) returned 40 domains for this address, so all 40 are run by our target." Predict what is wrong.
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** the list proves only that those names were seen resolving to that address. On shared hosting or a CDN, the 40 can be 40 customers. **Repair:** first check the prefix and ASN to learn what kind of network it is. If it is a CDN range or a hosting provider, treat the list as a set of *leads* and demand diagnostic evidence per name.

> [!question] Misconception 2: Predict  
> "The site is behind a CDN, but the CDN address tells us the server is in the country the CDN's address maps to." Predict what is wrong.
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** a CDN address is the *edge* (the relay that answers visitors). The *origin server* behind it can be anywhere, and the CDN exists to hide it. **Repair:** do not place or attribute the origin from an edge address. Look for the origin from non-edge evidence (historic DNS, certificates), and label any such finding **Inference** until corroborated.

**Boundary conditions.** The IP-to-ASN lookup is solid for "who announces this block." It is weak for "who runs the site." It fails entirely against a CDN edge for origin discovery.

**Philippine boundary and the Data Privacy Act.** Philippine address space is allocated through APNIC (the regional registry for Asia-Pacific), so expect `apnic` in the registry column rather than `arin`. A residential subscriber's IP can count as personal information under RA 10173 when it can be tied to an identifiable person. Mapping an address to an ISP's ASN is a lawful, proportionate step for a stated purpose. Trying to resolve an address to an individual subscriber is not something an open-source method can or should do. Only the ISP holds that, and it is released through lawful process. In this course, work only with retired challenges and fictional or consenting personas, and stop at the network owner.

### Contrasting Cases

| Case | Artifact | What the IP supports | What it does not |
| --- | --- | --- | --- |
| **Self-operated network** (real) | `216.90.108.31` → AS23028, prefix `216.90.108.0/24`, TEAM-CYMRU, allocated 1998-09-25 (Team Cymru's documented example) | The organisation named announces this block; a weak hint that it runs hosts here | That any given site on it is theirs if they lease space |
| **CDN edge** (real) | `104.26.8.18`, `104.21.12.32` → Cloudflare's published ranges (offline check above) | The address is a Cloudflare edge | Anything about the origin or the site's operator |
| **Shared hosting provider** (pattern, no specific data) | One address, a hosting provider's ASN, many hostnames in a reverse-IP list | That all those names were served from this provider | Common ownership of the names |
| **Non-example** | Reverse-IP list used as a roster of "the target's sites" | Nothing: this is a lead list | Attribution |

**What varies:** who owns the address block and what the block is used for. **What stays fixed:** the IP never names the site's operator. Only evidence that does not come from the IP can.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, explain why two unrelated sites can legitimately resolve to the same IP, and name the two request-level fields a server uses to tell them apart.
>
> > [!check]- Answer & Why  
> > A server (or CDN edge) can host many sites on one address and choose which to serve using the name in the HTTP `Host` header and the name in the TLS handshake. The address names the machine or network, not the site. Without that selection step, shared hosting and CDNs could not exist.

> [!question] 2. Discrimination  
> You get these two findings. Which supports common ownership of two sites, and which only supports "same landlord"? (a) Both hostnames resolve into the same hosting provider's `/24`. (b) Both hostnames appear in one non-pooled certificate requested by one organisation, and an unredacted registration record names that organisation for both.
>
> > [!check]- Answer & Why  
> > (a) is only "same landlord": a hosting provider's block holds many tenants. (b) is diagnostic evidence from paths other than the IP, and it supports common control, though you should still verify the certificate was not a pooled CDN one. The difference is whether the evidence could look different if the sites had different owners.

> [!question] 3. Novel transfer  
> A Philippine ISP's customer address maps to `apnic`, an ASN, and a /22 block. A teammate proposes "find who the subscriber is." State what you can claim, what you cannot, and the Data Privacy Act reason.
>
> > [!check]- Answer & Why  
> > You can claim the address sits in a named ISP's network (**Confirmed** at the ASN level, via the prefix you recorded). You cannot claim anything about an individual: the ISP alone holds subscriber records, released through lawful process. Pursuing it would be collection beyond a lawful, proportionate, purpose-bound need and risks processing personal information of a real person. In a CTF, use only fictional or consenting personas.

> [!question] 4. Spiral link (ch01.it02, ch04.it01, ch04.it02)  
> Write the competing hypotheses and one overturn condition for "Site A and Site B are run by the same person," given both sit behind the same CDN. Name which earlier chapter-4 evidence would be diagnostic.
>
> > [!check]- Answer & Why  
> > H1: same operator. H2: unrelated customers of the same CDN. H3: related by habit but different operators. Overturn: an unredacted RDAP registrant, or a non-pooled certificate, naming different organisations for the two. RDAP (ch04.it01) and certificate transparency (ch04.it02) are diagnostic because they come from a different collection path than the address.

### Retention Anchors

- **Primitives:** IP → prefix → ASN → network owner. Each hop is a lookup; none is a verdict.
- **Causal edge:** one address serves many names (via `Host` and TLS name), so the address cannot identify the site's operator.
- **Edge ≠ origin:** a CDN address is the relay; the origin is hidden by design.
- **Pivot ≠ attribution:** a reverse-IP list is a set of leads.
- **Refuted:** "same IP means same owner" and "a CDN address reveals the origin."
- **Control habit:** always run a known non-match through the same check (here `216.90.108.31` correctly returns `False`).
- **Ledger row to write:** claim, source URL, retrieval time, capture artifact (transcript, hash), status label. Record the prefix you used and the published-range page date.
- **Stop and re-triage:** any step beyond 6 minutes, or a CDN/hosting range at step 3.
