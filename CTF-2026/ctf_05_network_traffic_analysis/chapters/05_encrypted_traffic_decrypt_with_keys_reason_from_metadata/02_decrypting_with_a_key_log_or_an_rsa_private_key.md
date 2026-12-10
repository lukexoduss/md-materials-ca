## Decrypting with a key log or an RSA private key

> [!warning] Authoring status: [Unverified]  
> I could not run a lab while writing this. `tshark` and Wireshark were not installed in my sandbox, and it had no network. **No command output below was observed**, so every "expected" result is labeled. I did read the Wireshark TLS wiki and several archived mailing-list and Q&A threads, and I cite them where I use them. Before this unit ships, a lab pass must fill each `observed:` slot and record the SHA-256 of each sample file. Until then, treat the whole unit as [Unverified].

### Advance Organizer

**Goal.** Given a capture where `tls` dominates, pick the right secret (a key log or an RSA private key) from what the server negotiated, decrypt it, and prove it worked.

**One-sentence refreshers.**

- ch05.it01: a TLS handshake leaves the ClientHello and ServerHello readable, including the TLS version and the cipher suite the server picked.
- ch02.it03: you can count rare values with `sort | uniq -c`. Here we apply it to the suite names in ServerHello frames.

**Use this when** you hold a capture plus *either* a server key file *or* a key log. **Don't use it when** you hold neither; that is the next unit (metadata-only analysis).

**Timebox (novice): 25 min.** Hash and triage 5, read the suite and decide 5, configure and verify 8, slack 7.

**Tooling label.** Decrypting needs the Wireshark GUI (free, GPL; Debian/Kali package `wireshark`). It is not part of the minimal capture lab. This unit stays in the GUI, and a scripted route comes later.

> [!question] Entry Prediction  
> You hold `server.key`, a web server's private key, and a capture of someone browsing to that server over HTTPS. (a) If you load the key into Wireshark, will you always see the pages? (b) If it fails, what appears on screen: garbled text, an error pop-up, or something else? Write both answers down.
>
> > [!check]- Answer & Why  
> > (a) **No.** The key only helps when the browser encrypted its secret *to that key*. Many modern suites never do that (see the table below).  
> > (b) **Usually "something else": nothing happens.** The records stay labeled "Application Data" and no HTTP rows appear. In an archived 2012 thread, a user who could not decrypt the sample reported that the Follow Stream window was always empty (Follow SSL Stream gave empty content). Wireshark does not invent plaintext when it lacks a working key, so garbage is the rare outcome. [Inference] The mechanism is my reading of that behavior, not something I observed. [wireshark](https://lists.wireshark.org/archives/wireshark-users/201209/msg00027.html)

### Conceptual Why + Worked Example

#### Three words, then two ways to agree on a secret

| Word | Plain meaning |
| --- | --- |
| **Pre-master secret** | The raw shared secret both ends hold after the key exchange |
| **Master secret** | One per session, derived from the pre-master secret and both sides' random values |
| **Session keys** | Derived from the master secret; these actually encrypt each record |

Decrypting means recomputing the session keys, so you need the master secret, or something it can be derived from.

**Concrete picture.**

- *RSA key exchange:* the client invents a secret, seals it in a box only the server's long-term private key can open, and sends the box. Anyone who recorded the box can open it later if they obtain the key.
- *(EC)DHE exchange:* each side picks a throwaway number, they swap public halves and combine them. The throwaway numbers are never sent and are discarded. The long-term key only *signs* to prove identity, so stealing it later opens nothing. That property is **forward secrecy** (PFS).

**Representational.**

| ServerHello suite | Can the RSA key file decrypt? | Can a key log? |
| --- | --- | --- |
| `TLS_RSA_WITH_…` (TLS ≤1.2, full handshake) | Yes | Yes |
| `TLS_ECDHE_…` or `TLS_DHE_…` | **No** | Yes |
| TLS 1.3 (`TLS_AES_…`) | **No** | Yes |

The wiki states the rule. The RSA key works only if the suite is not (EC)DHE, the version is SSLv3 through TLS 1.2, the key matches the *server* certificate, and the session was not resumed (a ClientKeyExchange must be present). A key log file works universally, even with Diffie-Hellman. [wireshark](https://wiki.wireshark.org/TLS)[wireshark](https://wiki.wireshark.org/TLS)

**Abstract rule.** The key log hands Wireshark the *result*. The RSA key lets Wireshark *recompute* the result, and only when the pre-master secret travelled on the wire.

```mermaid
flowchart TD
  A["Read ServerHello: version and cipher suite"] --> B{"TLS 1.3?"}
  B -- yes --> K["Need a key log"]
  B -- no --> C{"Suite uses ECDHE or DHE?"}
  C -- yes --> K
  C -- no --> D{"ClientKeyExchange present and key matches server cert?"}
  D -- no --> K
  D -- yes --> R["RSA key file can work"]
  R --> V["Verify: readable decrypted data"]
  K --> V
```

#### Worked Example A: RSA key on `rsasnakeoil2.cap`

**Artifact.** The Wireshark wiki sample `snakeoil2_070531.tgz`, which contains `rsasnakeoil2.cap` and `rsasnakeoil2.key`. The archived thread names this file, and its debug log shows the key loaded with no password and TCP port 443 associated with HTTP (2012 mailing-list debug log). [Unverified] The current SampleCaptures page still lists it under that name; I could not read that section. [seclists](https://seclists.org/wireshark/2012/Sep/79)

**Step 1: hash, then make it read-only.**

```bash
# base image : Kali (pinned lab image; record tag/digest)
# package    : coreutils sha256sum, tar; record version from `sha256sum --version`
# observed   : NOT OBSERVED. Paste your hashes below and pin them on first download.
mkdir -p ~/lab/ch05 && cd ~/lab/ch05 && tar xzf snakeoil2_070531.tgz
cd snakeoil2_070531      # [Inference] directory name taken from a path in an archived Q&A post
sha256sum rsasnakeoil2.cap rsasnakeoil2.key
chmod a-w rsasnakeoil2.cap rsasnakeoil2.key
```

*Why:* evidence is hashed before analysis, and a key file is evidence too.

**Step 2: read the server's choice (the trigger).**

```bash
# base image : Kali (pinned lab image)
# package    : tshark; record version from `tshark --version | head -1`
# observed   : NOT OBSERVED. Record your output here.
tshark -r rsasnakeoil2.cap -Y 'tls.handshake.type == 2' -V | grep -E 'Version:|Cipher Suite:|Supported Version'
tshark -r rsasnakeoil2.cap -Y 'tls.handshake.type == 16' | wc -l
```

Type 2 is ServerHello and type 16 is ClientKeyExchange. The archived log shows type 16 carrying a 128-byte encrypted pre-master secret (handshake type 16, pre master encrypted[128]). [seclists](https://seclists.org/wireshark/2012/Sep/79)

*Decision rule:* a `TLS_RSA_` suite plus at least one type-16 frame means the RSA key is eligible. [Inference] This capture should pass, because the same log shows Wireshark RSA-decrypting a pre-master secret. [Unverified] I did not see the suite name itself.

*Rejected:*

- *Key log:* none exists for this sample.
- *Guessing:* a wrong tool costs minutes, and reading one line costs seconds.

**Step 3: baseline, then configure (GUI).**

1. Open `rsasnakeoil2.cap`. Apply display filter `http` and note the hit count. [Inference] It should be 0, because Wireshark only sees encrypted TLS records.
2. Go to *Edit → Preferences → RSA Keys → Add new keyfile…* and choose `rsasnakeoil2.key`. Since Wireshark 3.0 this dialog is where RSA keys go, and a password is requested only if the key needs one. [wireshark](https://wiki.wireshark.org/TLS)
3. Click OK.

**Step 4: verify with three independent signals.**

1. `tls and (http or http2)` now has hits. This is the wiki's own check. [wireshark](https://wiki.wireshark.org/TLS)
2. *Analyze → Follow → TLS Stream* shows readable `GET …` and `HTTP/…` text. If you see noise, you did **not** succeed.
3. [Unverified] A "Decrypted TLS" tab appears in the packet-bytes pane. I have not confirmed the exact label in your pinned version.

#### Worked Example B: key log on `dump.pcapng`

**Artifact.** `dump.pcapng` plus `premaster.txt`, both attachments linked from the wiki's TLS page (<https://bugs.wireshark.org/bugzilla/attachment.cgi?id=11612> and `…id=11616`). The wiki describes it as a TLSv1.2 capture with 73 cipher suites that needs `premaster.txt`. Seventy-three suites means many are ephemeral, which is exactly where an RSA key would fail. [wireshark](https://wiki.wireshark.org/TLS)

1. Hash both files, then `chmod a-w` them.
2. Peek at the key file's shape: `head -c 300 premaster.txt`. [Unverified] I don't know this file's line format. Modern key logs start lines with labels like `CLIENT_RANDOM`. Write down the first word you see.
3. Count the suites (stack counting, applied to `-V` output):

```bash
# base image : Kali (pinned lab image) | package: tshark (record version)
# observed   : NOT OBSERVED. Record your output here.
tshark -r dump.pcapng -Y 'tls.handshake.type == 2' -V | grep 'Cipher Suite:' | sort | uniq -c | sort -rn
```

4. GUI: *Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename* → path to `premaster.txt`. That preference is `tls.keylog_file`. Reload the file. [wireshark](https://wiki.wireshark.org/TLS)
5. Verify with signals 2 and 3 from Example A. [Unverified] I don't know whether this capture's payload is HTTP, so a zero hit count on `http` alone does not prove failure.

*Why a key log here, and what you rejected:* the ephemeral suites make the RSA key useless, and you don't hold the servers' keys anyway.

> [!failure] Failed path: "the server's private key decrypts any TLS capture"  
> **Evidence that kills it:**
>
> 1. The wiki's four conditions above.
> 2. An archived Q&A thread where the user had an RSA key loaded. Wireshark's debug log reported that the session used a Diffie-Hellman exchange and therefore could not be decrypted (ask.wireshark.org thread "ssl decrypt does not work").
> 3. Hands-on: after Example B, load `rsasnakeoil2.key` into `dump.pcapng` with the key log preference cleared. [Inference] Nothing decrypts, because that key belongs to a different server. This kills misconception 2 ("wrong key means garbled output"): you get silence. [wireshark](https://osqa-ask.wireshark.org/questions/37652/ssl-decrypt-does-not-work)

### Faded Example

**Artifact.** The archived Q&A thread above (an RSA key loaded, a DH-exchange session in the capture). Fill in steps 2 to 4 before opening the answer.

1. *Read the log:* the debug log says the session used a DH key exchange. ✅ *(given)*
2. Was the loaded RSA key file at fault? Why or why not?
3. What do you ask the capture's owner for?
4. After loading it, which preference do you set, and what proves success?
5. *Stop-and-re-triage trigger:* after two failed attempts, re-check suite, key log format, and TLS version. ✅ *(given)*

> [!question] Fill in steps 2 to 4  
> Write your answers first.
>
> > [!check]- Answer & Why  
> > 2. **No, the key was fine.** An ephemeral exchange never encrypts a secret to the server's long-term key, so no RSA key can recover it. Swapping keys wastes time.  
> > 3. **A key log** from the client application (the `SSLKEYLOGFILE` mechanism). Browsers such as Firefox and Chrome write it when that environment variable is set. Ask for the file *for that capture*.  
> > 4. Set `(Pre)-Master-Secret log filename` (`tls.keylog_file`). Success means readable text in *Follow TLS Stream*, not merely that the preference saved. [wireshark](https://wiki.wireshark.org/TLS)

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | First check |
| --- | --- | --- |
| RSA key loaded, nothing decrypts | Ephemeral suite or TLS 1.3 | Step 2 grep. In TLS 1.3 the ServerHello may still say 1.2 in its `Version:` line, so look for the supported-versions line. [Unverified] I haven't confirmed the label text. |
| RSA key fails on a resumed session | No ClientKeyExchange to unwrap | Count type-16 frames |
| Key loaded, still nothing | Key not for the *server* certificate (client, CA, or another server) | An experienced Wireshark developer said this usually means the key does not match the certificate |
| Key log set, nothing decrypts | Secrets for *other* sessions, or capture missing the handshake start | Does the capture include the ClientHello? |
| Intermittent failures | TCP reassembly settings | Reassembly of TCP streams must be on, and reassembling out-of-order segments is off by default since 3.0 (ch03.it02) |
| Unexplained failure | Need a trace | Set the *TLS debug file* preference (`tls.debug_logfile`) and read it [seclists](https://seclists.org/wireshark/2012/Sep/80)[wireshark](https://wiki.wireshark.org/TLS) |

A key log gives plaintext for every session it covers, so treat it as sensitive evidence. A user who hit failures with the sample on an old Linux build was asked to file a bug (2012 thread), which is a reminder that older versions behaved differently. [Unverified] Debug-log wording has changed over time, so don't search for exact old strings. [seclists](https://seclists.org/wireshark/2012/Sep/80)

**Stop and re-triage if:** two attempts yield no decrypted data. Check, in order: (1) cipher suite, (2) key log format or key file match, (3) TLS version. Then read the debug log. Do not try a third key blindly.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (5 minutes, timed, notes closed)  
> From memory, for `dump.pcapng` and `premaster.txt`, write: (a) the command that counts distinct ServerHello suites, (b) the preference you set, (c) what you accept as proof of success, (d) your stop-and-re-triage trigger.
>
> > [!check]- Answer & Why  
> > (a) `tshark -r dump.pcapng -Y 'tls.handshake.type == 2' -V | grep 'Cipher Suite:' | sort | uniq -c | sort -rn`  
> > (b) *Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename* = path to `premaster.txt`.  
> > (c) Readable text in *Follow TLS Stream*, plus a hit count above zero on `tls and (http or http2)` if the payload is HTTP. Saving a preference proves nothing.  
> > (d) Two failed attempts, then check suite, key log format, and TLS version.  
> > *Why:* (a) turns "what is this?" into a counted fact, (b) is the only setting that covers ephemeral suites, and (c) rejects false success.

> [!question] Transfer: no preference set at all  
> Open `tls12-dsb.pcapng` from the Wireshark source tree with the key log preference empty and no RSA keys. Decrypted data appears anyway. What explains it, and how do you confirm?
>
> > [!check]- Answer & Why  
> > The wiki describes this file as a TLS 1.2 trace with decryption keys embedded. The secrets travel inside the file, so Wireshark needs no external key log. To confirm, clear every key preference, reopen the file, and see whether the same data still decrypts. [Unverified] I did not open this file. The explanation rests on the wiki's description only. *Why this matters:* a key log can be **embedded**, so "no preference set" does not mean "no key was used". [wireshark](https://wiki.wireshark.org/TLS)

### Retention Anchors

**Decision triggers**

- ServerHello says `TLS_RSA_…`, TLS ≤1.2, and a type-16 frame exists → the RSA key is eligible.
- ECDHE, DHE, or TLS 1.3 → you need a key log.
- No secret in hand → stop; that is the next unit.

**Invariants**

- The RSA key recovers the pre-master secret only if it travelled on the wire, which means no forward secrecy.
- A key log gives you the answer directly, so it works whatever the exchange.
- Success is *readable decrypted data*. A saved preference is not success.

**Error traps**

- Loading a key and calling it done without a before/after hit count.
- Using the wrong key (client, CA, another server) and expecting garbled output; you get silence.
- Blind-retrying a third time instead of reading the suite line.

**Timed drill (end of chapter):** write the suite-count command and the verification from memory in under 5 minutes.
