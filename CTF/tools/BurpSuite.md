# Comprehensive Guide to Burp Suite

Burp Suite is an integrated platform for web application security testing, developed by PortSwigger. It works as an intercepting proxy, sitting between your browser and the target application, letting you inspect, modify, and replay HTTP/S traffic. It's the de facto standard tool for manual web app pentesting and bug bounty work.

## Table of Contents
1. [Editions](#editions)
2. [Installation & Setup](#installation--setup)
3. [Proxy Configuration](#proxy-configuration)
4. [Core Tools Overview](#core-tools-overview)
5. [Target & Scope](#target--scope)
6. [Proxy (Intercept)](#proxy-intercept)
7. [Repeater](#repeater)
8. [Intruder](#intruder)
9. [Decoder](#decoder)
10. [Comparer](#comparer)
11. [Sequencer](#sequencer)
12. [Extender & BApp Store](#extender--bapp-store)
13. [Typical Workflow](#typical-workflow)
14. [Common Gotchas](#common-gotchas)
15. [Legal & Ethical Notes](#legal--ethical-notes)

---

## Editions

| Feature | Community (Free) | Professional | Enterprise |
|---|---|---|---|
| Proxy, Repeater, Decoder, Comparer | ✅ | ✅ | N/A (CI/CD scanner) |
| Intruder | ✅ (heavily rate-limited) | ✅ (full speed) | ✅ |
| Automated Scanner | ❌ | ✅ | ✅ |
| Sequencer | ❌ | ✅ | — |
| Save/restore projects | ❌ | ✅ | — |
| Collaborator (out-of-band testing) | Limited/public server | ✅ | ✅ |
| Extensions (BApp Store) | ✅ | ✅ | — |

Community edition is genuinely useful for learning and manual testing but the artificial throttling on Intruder makes it painful for real Intruder work — Pro removes that.

## Installation & Setup

- Download from portswigger.net (Community is free; Pro requires a license).
- Available for Windows, macOS, and Linux; also ships pre-installed on Kali Linux.
- Requires Java (bundled with the installer in modern releases, so you usually don't need to install it separately).
- On first launch, choose "Temporary project" for quick testing or "New project on disk" (Pro) to persist your work.

## Proxy Configuration

This is the foundational step — Burp is useless until traffic actually flows through it.

### 1. Set Burp's listener
By default, Burp listens on `127.0.0.1:8080`. You can check/change this under **Proxy → Options → Proxy Listeners**.

### 2. Configure your browser
Point your browser's HTTP/HTTPS proxy to `127.0.0.1:8080`. Easiest approaches:
- Use **FoxyProxy** (Firefox/Chrome extension) to toggle the proxy on/off quickly.
- Or manually set it in browser/OS network settings.
- For a clean setup, many testers use a dedicated Firefox profile just for Burp traffic.

### 3. Install Burp's CA certificate
To intercept HTTPS traffic without constant certificate warnings, install Burp's CA cert:
1. With the proxy active, visit `http://burp` (or `http://burpsuite`) in your browser.
2. Download the CA certificate.
3. Import it into your browser's trust store (Firefox has its own; Chrome/Edge use the OS store).
4. On Firefox specifically: **Settings → Privacy & Security → Certificates → View Certificates → Import**, and trust it for identifying websites.

Without this step, every HTTPS site will throw certificate errors when proxied through Burp.

### 4. Verify
Browse to any HTTPS site. If it loads cleanly and you see traffic appearing in **Proxy → HTTP History**, you're set up correctly.

## Core Tools Overview

Burp is organized as a set of tabs, each a specialized tool that shares the same underlying traffic data:

| Tool | Purpose |
|---|---|
| **Target** | Site map and scope definition |
| **Proxy** | Intercept and modify live traffic |
| **Intruder** | Automated, customizable payload attacks |
| **Repeater** | Manually re-send and tweak individual requests |
| **Sequencer** | Analyze randomness/entropy of tokens (session IDs, CSRF tokens) |
| **Decoder** | Encode/decode/hash data (Base64, URL, hex, etc.) |
| **Comparer** | Diff two pieces of data (requests, responses, anything) |
| **Extender** | Install and manage extensions (BApp Store) |
| **Logger** | Full traffic log across all tools (Pro) |

## Target & Scope

Before testing, define your scope so Burp doesn't try to process every request from every tab you have open.

- **Target → Site map** builds automatically as you browse through the proxy.
- Right-click a domain → **Add to scope**.
- Under **Target → Scope**, you can also explicitly exclude subdomains/paths.
- Go to **Proxy → Options** and enable "Show only in-scope items" — this dramatically cleans up noise in HTTP History and other tools, and prevents you from accidentally attacking things outside your authorization.

## Proxy (Intercept)

This is Burp's core mechanism.

- **Intercept is on** by default, meaning every request pauses in Burp before reaching the server, letting you edit it live.
- **Forward** sends the request through; **Drop** discards it.
- For general browsing, most testers turn intercept **off** and just rely on **HTTP History** to passively log everything, then selectively send interesting requests to other tools.
- Right-click any request → **Send to Repeater** / **Send to Intruder** is the primary way you move traffic into the analysis tools.

Match and Replace (under **Proxy → Options**) lets you set rules to automatically rewrite requests/responses matching a pattern — useful for things like stripping a security header or auto-injecting a token on every request.

## Repeater

Repeater is where you manually craft and re-send individual HTTP requests, tweaking parameters and observing responses. It's the tool you'll use constantly.

- Send a request here (from Proxy, right-click → Send to Repeater, or `Ctrl+R`).
- Edit any part of the request — headers, body, method, URL — in the request pane.
- Click **Send** and view the response alongside it.
- Multiple tabs let you keep several requests open for comparison.
- Great for: testing for SQLi/XSS payloads one at a time, probing auth logic, checking how the app responds to malformed input, IDOR testing (changing an ID parameter and seeing what comes back).

Repeater has no automation — it's deliberately manual, which is exactly the point when you need to reason carefully about each response rather than blast payloads.

## Intruder

Intruder automates sending many variations of a request, substituting different payloads into marked positions. This is where Burp becomes genuinely powerful for tasks like brute-forcing, fuzzing, and parameter enumeration.

### Setting positions
Payload positions are marked with `§` symbols around the value, e.g.:
```

GET /login?user=§admin§&pass=§123§ HTTP/1.1

```
Burp auto-suggests positions, but you should manually curate them — auto-suggest often marks too much or too little.

### Attack types

| Type | Behavior | Use case |
|---|---|---|
| **Sniper** | One payload set, cycles through each position individually while keeping others static | Fuzzing a single parameter, or testing multiple parameters one at a time |
| **Battering ram** | One payload set, same payload inserted into *all* positions simultaneously | When the same value needs to go in multiple places at once (e.g. testing a value used in both a URL and a header) |
| **Pitchfork** | Multiple payload sets, iterated in parallel (position 1 gets payload set 1's item N, position 2 gets payload set 2's item N) | Testing paired/related values, e.g. username + matching password from two lists |
| **Cluster bomb** | Multiple payload sets, all combinations tried | Classic brute force — every username against every password |

### Payload types
Under the **Payloads** tab: Simple list, Numbers, Dates, Brute forcer (character sets), Case modification, Illegal Unicode, and more. You can also load custom wordlists (SecLists is the standard companion here).

### Reading results
The results grid shows status code, response length, and time for each request. Sort by length or status to spot anomalies — a differently-sized response or an unexpected 200 among a sea of 403s is often the signal you're looking for. Grep-match and grep-extract options let you flag responses containing specific strings.

## Decoder

A simple but constantly-used utility for encoding/decoding data:
- Supports Base64, URL encoding, HTML entities, hex, Octal, ASCII hex, Gzip.
- Also computes hashes (MD5, SHA-1, SHA-256, etc.).
- Has a "smart decode" mode that recursively tries decoding until it stabilizes.
- Common use: decoding a JWT payload, decoding a Base64 cookie value, or hashing a candidate password to compare against a leaked hash.

## Comparer

Diffs two pieces of data side by side (word-level or byte-level).
- Send two responses (or requests) to Comparer and it highlights differences.
- Extremely useful for spotting subtle behavioral differences — e.g. comparing the response for a valid vs. invalid username to detect username enumeration, or comparing responses before/after a payload to confirm an injection actually changed behavior.

## Sequencer

*(Pro only)*

Analyzes the randomness/predictability of tokens — session IDs, CSRF tokens, password reset tokens, etc.
- Point it at a request that returns a token, let it capture hundreds/thousands of samples.
- It runs statistical tests (character-level and bit-level analysis) and gives an overall entropy verdict.
- Relevant for assessing whether session tokens could be predicted/brute-forced.

## Extender & BApp Store

Burp supports extensions written in Java, Python (via Jython), or Ruby (via JRuby), though most modern extensions are Java or use the newer Montoya API.

Notable BApp Store extensions:
- **Logger++** — enhanced logging with filtering/search across all tools
- **Autorize** — automated authorization testing (detects broken access control by replaying requests with lower-privilege sessions)
- **Turbo Intruder** — for high-speed, scriptable attacks beyond what standard Intruder handles well (race conditions, large-scale fuzzing)
- **Param Miner** — discovers hidden/unlinked parameters
- **JSON Web Tokens** — JWT-specific manipulation and attack helpers
- **Active Scan++** — extends Pro's scanner with additional checks

## Typical Workflow

A common manual testing loop looks like:

1. **Configure proxy**, browse the target app normally to populate the site map.
2. **Add to scope**, filter noise.
3. Walk through app functionality with intercept passively logging (HTTP History).
4. For interesting endpoints (login, search, file upload, ID-based lookups), **send to Repeater** and manually probe — try injection payloads, tamper with parameters, check for IDOR by swapping IDs.
5. For anything requiring many attempts (brute force, fuzzing a parameter against a wordlist, testing many IDs), **send to Intruder**.
6. Use **Decoder** to inspect encoded values you find along the way (tokens, cookies).
7. Use **Comparer** when you need to confirm a subtle behavioral difference.
8. If Pro: run the **automated scanner** as a supplement to manual testing, never as a replacement.

## Common Gotchas

- **HTTPS not intercepting** → almost always a CA cert issue. Re-check the cert is imported and trusted.
- **Browser has its own cert store** (Firefox) separate from the OS — a cert trusted at the OS level won't automatically be trusted by Firefox.
- **Community Intruder feels broken** → it's not broken, it's intentionally throttled between requests. This is a licensing limitation, not a bug.
- **Site map cluttered with junk** (analytics, CDNs, ad trackers) → tighten scope and enable "show only in-scope items" everywhere.
- **Mobile app / API testing** → often needs certificate pinning bypassed on the client (e.g. via Frida) since the app won't trust Burp's CA the way a browser will.
- **Modern SPAs** → a lot of interesting logic runs client-side and calls a backend API directly; make sure you're capturing the actual API calls (often JSON over XHR/fetch), not just the initial page load.

## Legal & Ethical Notes

Burp Suite is a legitimate, widely-used professional tool, but actively probing a web application (Intruder attacks, injection testing, auth bypass attempts) against systems you don't own or don't have explicit written authorization to test is illegal in most jurisdictions, regardless of intent. Standard safe practice:

- Only test applications you own, or where you have explicit written scope/authorization (e.g. a bug bounty program's published scope, or a signed pentest engagement letter).
- For learning, use deliberately vulnerable practice environments: **PortSwigger's own Web Security Academy** (free, and pairs directly with Burp), **OWASP Juice Shop**, **DVWA**, or **Hack The Box** / **TryHackMe** labs.