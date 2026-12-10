## Signature-to-technique decision table

This unit gives you the empty table and the ordering rule. You fill the table from your own triage logs from chapters 1 to 6. Quick refresher on the three drills this builds on: ch04.it04 had you export, carve and verify an object, ch05.it04 had you decrypt and extract, and ch06.it05 had you spot a hidden channel and decode it.

**Authoring note:** commands below were not executed while this unit was written, so no tool output is shown. Where an "observed output" belongs, you paste your own from the Debian/Kali capture lab. A pasted number is evidence; a number I wrote would only be a guess.

### Advance Organizer

You now own five groups of tools: triage tables (ch01 to 03), object export (ch04), TLS handling (ch05), covert-channel decoding (ch06), and scripting (ch07). In a timed capture, the question is not "do I know the tools?" but "which tool do I run first?" A **signature** is a short, observable fact about a capture, such as "the protocol table lists HTTP" or "the capture contains almost only TLS". A **technique** is the procedure you run when you see it.

This unit teaches three things:

- **Artifact signature to technique mapping:** each signature points to one first test.
- **Cheapest-test-first ordering:** run the test that is fastest and rules out the most branches.
- **Branch exits to other chapters:** each test result sends you to a chapter or keeps you in triage.

> [!question] Entry Prediction  
> A capture's protocol hierarchy (`-z io,phs`) lists `eth`, `ip`, `udp`, `data` and nothing else. You have techniques for HTTP export, TLS decryption, ICMP payloads and DNS tunnels. Which do you try first, and why would "go in chapter order" waste time here?
>
> > [!check]- Answer & Why  
> > None of the four yet. The table shows no HTTP, TLS, ICMP or DNS, so three of the four techniques have nothing to act on. The signature "raw UDP carrying unlabelled `data`" points to ch06 header or payload channels. The next test is cheap: a count of source ports and payload lengths. Chapter order would have you run HTTP export (zero objects) and TLS handling (zero handshakes) first. Both fail instantly, but you pay the time to set them up and read the empty results.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** You are handed an unseen file. Three seconds of work gives you the protocol table. Compare two captures:

- Capture X lists `http` with several hundred frames.
- Capture Y lists `tls` and almost nothing readable.

You would not treat them the same. X has readable requests, so you look for files. Y hides content, so you look at who talked to whom and how big the exchanges were. The protocol table already decided your next step.

**Representational stage.** This is the skeleton you fill in from your own ch01 to ch06 logs. The right-hand columns are blank on purpose.

| Signature (seen in triage) | First test (cheapest that discriminates) | Result A → go to | Result B → go to |
| --- | --- | --- | --- |
| Cleartext app protocol (HTTP, FTP, SMTP, Telnet) | Count objects: `tshark -r F -q --export-objects http,/tmp/o` then `ls /tmp/o` | Files appear → ch04 carve and verify | Zero files → look at control-channel text (ch04 FTP/Telnet), else re-triage |
| TLS only, no readable app data | Is a key available (keylog file or RSA key)? Check the challenge files first | Key present → ch05 decrypt, then re-run triage on the plaintext | No key → ch05 metadata-only: sizes, timing, SNI |
| Odd UDP or ICMP (rare protocol, odd lengths) | Look at the field that varies: `data.len`, `udp.srcport`, `ip.ttl` | Payload varies → ch06 payload decode | Header value varies → ch06 header-field channel |
| High-count DNS | Query-name lengths and unique subdomains per parent domain | Long, unique, one parent → ch06 DNS decode | Short, repetitive names → ordinary traffic; return to conversation table |
| None of the above | Re-run the three-table triage (ch01.it03) and check the rare conversation | A rare stream shows up → follow that stream (ch03) | Still nothing → timebox exit, see below |

Fill your own "result" cells with the actual counts you saw on your practice captures. Rebuilding the table from your logs is what makes it stick; re-reading mine does not.

**Abstract invariant.** Cost of a test is its time plus the effort to read the result. Value of a test is how many branches it eliminates. Run the test with the best value per unit cost first. A test that is cheap but eliminates nothing, such as scrolling the packet list, loses to a slightly dearer test that eliminates three branches.

```mermaid
flowchart TD
  A[Protocol table -z io,phs] --> B{Dominant signature?}
  B -->|http / ftp / smtp / telnet| C[Export objects]
  B -->|tls only| D{Key available?}
  B -->|udp / icmp odd| E[Check varying field]
  B -->|dns high count| F[Check label length + uniqueness]
  B -->|nothing stands out| G[Conversation table, rare stream]
  C -->|files| C1[ch04 carve + verify]
  C -->|zero| G
  D -->|yes| D1[ch05 decrypt, re-triage]
  D -->|no| D2[ch05 metadata only]
  E -->|payload varies| E1[ch06 payload decode]
  E -->|header varies| E2[ch06 header channel]
  F -->|long unique labels| F1[ch06 DNS decode]
  F -->|short repeated| G
```

### First-Principles Mechanism & Misconceptions

**Why the first test works.** Every signature is a statement about what the capture contains. Protocol hierarchy, conversation counts and field existence tests (ch01 to 03) read that directly, in seconds and without scrolling. Each first test in the table checks one precondition of a technique. Export-objects needs HTTP bodies, decryption needs a key, a header channel needs a header value that varies, and a DNS tunnel needs unusual names. If the precondition is false, the technique cannot work, so the test saves you the whole attempt.

**Boundary conditions.** A signature suggests a technique; it does not prove one. HTTP present does not guarantee the flag is in an exported file. It may be in a header (ch06) or a cookie value. TLS present does not rule out cleartext elsewhere in the same capture. This is why "none of the above" stays in the table.

**Failed path (one wrong hypothesis).**

- **Hypothesis:** "The technique list is a checklist run top to bottom, so I run ch04, then ch05, then ch06."
- **Killing evidence:** On a capture with no HTTP, `--export-objects http` writes zero files. The retired picoCTF 2019 challenge *shark on wire 2* is the type of case where the answer sits in UDP header values rather than payloads. [Unverified: confirm the exact encoding against the archived challenge before relying on it.] Running ch04 and ch05 first would produce only empty results.
- **Repair:** Use the protocol table to skip branches. Zero hits in a cheap test means the branch is closed, not "try it harder".

> [!question] Predict → Refute → Repair  
> A classmate says: "I memorised the table, so I do not need to build it from my own logs." Predict what happens at minute three of a cold capture, then say what the memory-only table lacks.
>
> > [!check]- Answer & Why  
> > A table read once is stored but not retrievable under pressure. At minute three they see an unfamiliar protocol mix and cannot decide which row applies, because they never practised matching *their own* outputs to a row. Rebuilding the table from your own ch01 to ch06 logs forces you to produce the matching, which is what you need under the clock. Repair: rebuild it from blank, then compare it with your earlier version.

**Timebox and stop trigger.** Allow 20 minutes for the whole path, of which the decision itself takes about 5. Stop and re-triage if two branches both look plausible. Run the cheaper discriminating test between them first. For example, if you see both HTTP and odd UDP, count export objects (seconds) before reading UDP payloads (minutes).

### Contrasting Cases

| Case | Signature | First test | What the result sends you to |
| --- | --- | --- | --- |
| A. Wireshark sample capture with HTTP (for example `http.cap` from the Wireshark SampleCaptures wiki) | `http` in the protocol table | `--export-objects http` | Files exist → ch04 carve and verify |
| B. TLS sample with key (for example the "SSL with decryption keys" RSA snakeoil capture from the same wiki) | `tls` only | Is a key supplied? | Key supplied → ch05 decrypt, then re-triage |
| C. Odd UDP (retired picoCTF 2019 *shark on wire 1* / *2* are the usual examples) | Few protocols, unlabelled `data` | Check source ports, lengths | Varying field → ch06 channel |
| D. DNS tunnel sample (for example the DNS remote-shell capture on the wiki) | High DNS count, long names | Label length, unique subdomains | Long, unique, one parent → ch06 decode |
| **Non-example** | High DNS count from ordinary web browsing | Label length, unique subdomains | Names short and repeated → *not* a tunnel; return to the conversation table |

[Unverified: exact file names on the Wireshark wiki and the exact encodings in the picoCTF challenges. Confirm each before assigning them as drills.]

The non-example matters. "High DNS count" is a weak signature alone. Count plus long unique labels under one parent domain is the real one. That is why the DNS row's first test is label length, not "decode the queries".

**Commands for each first test (Debian/Kali, `tshark` from the Wireshark package, record your version with `tshark --version`):**

```bash
# Triage (seconds): protocol table
tshark -r F -q -z io,phs
# Cleartext: object count
mkdir -p /tmp/o && tshark -r F -q --export-objects http,/tmp/o && ls /tmp/o | wc -l
# TLS: server names seen (no key needed)
tshark -r F -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name | sort | uniq -c
# ICMP / odd payload sizes
tshark -r F -Y icmp -T fields -e data.len | sort | uniq -c
# DNS: label-length spread (longest first)
tshark -r F -Y dns.flags.response==0 -T fields -e dns.qry.name | awk '{print length($0)}' | sort -n | uniq -c | tail
```

Observed output: paste yours here, one per command. Expected shape: counts that show which branch is open, not a specific number.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the cheapest-test-first rule in one sentence, including what "cheap" and "valuable" mean.
>
> > [!check]- Answer & Why  
> > Run first the test with the lowest time-plus-reading cost that eliminates the most branches. Cost is the time to run it and understand the result; value is the number of branches it rules in or out. This is better than chapter order because one cheap test can close several chapters at once.

> [!question] Discrimination  
> A capture lists `tls` and `dns`. DNS count is high but the names are short and repeat. No key file came with it. Which signature row applies, and what is your next test?
>
> > [!check]- Answer & Why  
> > TLS only, with no key, is the row; the DNS count is the weak signature, and short repeated names are ordinary traffic, as in the non-example. The first test is whether a key exists (none, so ch05 metadata only). Next test: SNI names plus per-flow sizes and timing.

> [!question] Novel transfer  
> You see HTTP, but `--export-objects` returns zero files, and a few ICMP echo packets have varying payload sizes. Name your next two tests in order and your re-triage trigger.
>
> > [!check]- Answer & Why  
> > Zero exported files closes the "files in HTTP" branch (cheap, done). The next cheapest test is the ICMP `data.len` count, then the HTTP header fields. Trigger: two plausible branches (header carrier versus ICMP payload) → run the cheaper test, which is the length count, before reading payload bytes.

> [!question] Spiral link (ch01.it03)  
> Which of the three triage tables is your fallback for the "none of the above" row, and what are you looking for in it?
>
> > [!check]- Answer & Why  
> > The conversation table (with endpoints as a cross-check): you look for a rare stream by bytes, duration or direction asymmetry, then follow it. That is how an unfamiliar capture gets reclassified.

> [!question] Timed production (20 min)  
> From a blank page and without notes, write your own signature-to-technique table with a first test and two result branches per row. Then write, from memory, the single display filter or one-line pipeline that discriminates two rows of your choice. Check afterwards that your filter returns the hit count you expect on one of your practice captures.
>
> > [!check]- Answer & Why  
> > Compare against your logs, not against mine. The requirement is that each row has a *test*, not just a technique name, and that your filter's hit count matches the branch you claimed. A mismatch means the signature, not the tool, was misread.

### Retention Anchors

- **Primitives:** signature (observable fact) → first test (cheapest discriminating check) → exit (chapter or re-triage).
- **Causal edges:** a cheap test with zero hits closes a branch; two plausible branches mean run the cheaper test first; no signature means rerun the three triage tables.
- **Refuted misconceptions:** the technique list is a decision tree, not a top-to-bottom checklist; a table you only re-read is storage, and only one you rebuild from your own logs holds up under the clock.
