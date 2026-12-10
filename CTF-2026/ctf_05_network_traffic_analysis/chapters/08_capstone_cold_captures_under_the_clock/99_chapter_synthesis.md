## Chapter 8 Synthesis: Capstone: Cold Captures Under the Clock

This chapter taught one habit in four forms: **observe a signature, run the cheapest discriminating test, then exit to a chapter or re-triage**. The signature table, the stream drill, the encrypted/covert drill and the post-mortem all apply that loop. The post-mortem checks whether it survives when you rebuild it from a blank file.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Cold capture arrives"] --> B["Hash the pcap first"]
    B --> C["Run the three triage tables"]
    C --> D{"Signature observed?"}
    D -- "No signature" --> C
    D -- "Yes" --> E["Signature to technique decision table"]
    E --> F{"Two plausible branches?"}
    F -- "Yes" --> G["Run the cheaper test first"]
    F -- "No" --> H["Run the first test"]
    G --> I{"Zero hits?"}
    H --> I
    I -- "Zero hits" --> J["Branch closed"]
    J --> E
    I -- "Hits" --> K{"Which family?"}
    K -- "Asymmetric streams plus http" --> L["Drill A: export objects, verify bytes, hash"]
    K -- "Key file, long labels, odd port" --> M["Drill B: decrypt or decode, verify by hit count"]
    L --> N["Verdict sentence written before extraction"]
    M --> N
    N --> O{"Minute-15 checkpoint passed?"}
    O -- "No" --> C
    O -- "Yes" --> P["Validate: script hash equals manual hash"]
    P --> Q["Post-mortem log: hypothesis, killing evidence, correction"]
    Q --> R["Rebuild filter sheet from blank file"]
    R --> S{"More than 3 failed entries?"}
    S -- "Yes" --> T["Re-drill the owning units, do not patch"]
    S -- "No" --> U["Spaced re-run on a new capture"]
    Q -. "killing evidence becomes a stop trigger" .-> E
```

Read the map as a loop. The post-mortem feeds stop triggers back into the decision table, so the same wrong path costs less on the next capture.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **Decision tree vs. checklist** | A signature points to a branch, so you test that branch and exit or close it. | Never. The technique list is not a top-to-bottom checklist. | You burn the clock on techniques the signature never pointed to. |
| **`--export-objects http` vs. raw follow-stream** | Streams are asymmetric (tiny requests, large responses) and `http` is in the hierarchy. | Exporting yields nothing and you need to inspect bytes directly. | Raw follow misses `Content-Encoding` handling, so you chase corrupted bytes. |
| **Dissector label vs. bytes** | Never trust a label alone. | Confirm every label against a magic number or banner. | Missing or odd `Content-Type` makes the label under-report, and you discard a real artifact. |
| **Object count vs. distinct hash count** | Hash count answers "how many different things were sent?" | Object count only says how many transfers occurred (here: 9 vs. 8). | You report duplicates as separate artifacts. |
| **Magic check at offset 0 vs. at the true offset** | The format's signature starts at byte 0. | The signature lives later (for example offset 4). | A false negative makes you kill a correct hypothesis. |
| **Decrypt vs. decode** | A key file sits beside the pcap and the cipher suite and version allow it. | Long, high-entropy labels sit under one parent. | Decrypting a non-TLS channel or decoding an encrypted one gives zero hits. |
| **"Encrypted" vs. "no solution here"** | Encrypted traffic with a key file is a decryption task. | Encrypted traffic with no key material points you to metadata and re-triage. | "Encrypted means no solution" abandons a solvable capture. |
| **"Covert" vs. "DNS"** | Port 53 plus high-entropy labels suggests DNS-label decode. | A conversation on port 53, 23 or 80 needs a first-bytes check before you name it. | Assuming covert means DNS makes you mislabel a conversation on another protocol. |
| **Alphabet fingerprint vs. actual decode** | Use the alphabet as a hint for which decoder to try. | Decode a sample and confirm with a banner or magic number. | Lowercasing base64 corrupts it, and a fingerprint without a decode is a guess. |
| **Reading notes vs. rebuilding from memory** | Reading is fine for first exposure. | Rebuild the sheet from a blank file with notes closed. | Recognition without recall passes a notes check and fails under the clock. |
| **Killing evidence vs. a feeling** | Evidence is tool output: a hit count, a format parse, or a hash. | "It didn't look right" is not evidence. | The log gets no usable stop trigger. |
| **Patching vs. re-drilling** | 3 or fewer failed entries: fix them in the sheet. | More than 3 failed entries: re-drill the owning units. | Patching a broad knowledge gap leaves the gap in place. |

### Interleaved Practice Set

Treat every scenario as a cold capture. Write your verdict sentence before you check the answer.

> [!question]  
> **Problem 1: key file, but does it work?** A retired capture arrives with a `.key` file beside it. You have hashed the pcap. The handshake shows an ephemeral key-exchange cipher suite, and a static RSA private key is the only key material provided. A teammate says, "Key file means we decrypt and win." What is your first test, and how do you know whether decryption worked?

> [!check]- Answer & Why  
> Check the cipher suite and TLS version before you decrypt. The key file is only a signature that decryption might apply, not proof. With an ephemeral key exchange, a static RSA private key generally cannot decrypt the session, so the cheap test closes this branch. If that happens, return to the triage tables and look at metadata, other protocols and other streams instead of declaring "encrypted means no solution." If the suite does allow decryption, verify by a **hit count change**: the number of application-layer hits (for example `http` packets) should change after you apply the key. Do not judge by whether the packet list looks different.

> [!question]  
> **Problem 2: nine objects, one missing file.** A capture shows tiny requests and large responses, and `http` is in the hierarchy. `--export-objects http` yields 9 objects. Your script that checks for a file signature at offset 0 finds nothing for one object, and one response has no `Content-Type` and has `Content-Encoding` present. You must report how many distinct files exist and whether the odd object is real. What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Write the verdict sentence** (asymmetric streams plus http, so an HTTP transfer of files) before extracting.
> 2. **Hash each exported object** and count **distinct hashes**, not objects. The chapter's example gap is 9 objects vs. 8 distinct.
> 3. **Do not trust the missing label.** Missing `Content-Type` and present `Content-Encoding` mean the dissector under-reports, so confirm against bytes.
> 4. **Re-run the signature check at the right offset.** A zero hit at offset 0 only kills the hypothesis if the format's signature starts at offset 0. Some formats carry theirs at offset 4.
> 5. **Finish only when your script's hash matches your manual hash.** The manual extraction is not the finish line.
>
> A response you still cannot validate gets killed as a hypothesis, never submitted.

> [!question]  
> **Problem 3: long labels on port 53, or just port 53?** You see many queries to subdomains of one parent domain. The labels are long and high-entropy, and the alphabet looks like base64. A second stream on port 80 does not begin with an HTTP request line. Which two tests do you run, which is cheaper, and what are two traps to avoid?

> [!check]- Answer & Why  
> There are two plausible branches: DNS-label decode for the port 53 labels, and a first-bytes check for the odd port 80 stream. Run the **cheaper test first**, which is the first-bytes check: read the first bytes of the stream and look for a banner or magic number. Then decode a **sample** of the DNS labels and confirm the result by a magic number or a readable string. Traps:
>
> - **Trusting the alphabet fingerprint without decoding.** It tells you which decoder to try, nothing more.
> - **Lowercasing base64** before decoding, which corrupts the data.
>
> Also avoid "covert means DNS" and stopping at framing bytes. Keep going until you reach a banner or magic number. By minute 5 you should have a one-sentence verdict, and if there is no progress by minute 15, re-triage.

> [!question]  
> **Problem 4: reading your own post-mortem.** Your log has 5 entries. Entry 3 says: *hypothesis: exfil over DNS; killing evidence: "it didn't look right"; correction: moved on.* Entry 5 says you could not recall the command for exporting HTTP objects when you rebuilt your filter sheet from a blank file, though it was in your notes. What is wrong with each, and what do you do next?

> [!check]- Answer & Why
>
> - **Entry 3:** "It didn't look right" is a feeling, not killing evidence. Killing evidence must come from tool output, such as a hit count of zero, a failed format parse, or a hash mismatch. With no evidence there is no stop trigger, so the same wrong path will cost the same time again. Replace it with the actual tool output from your re-run.
> - **Entry 5:** You had recognition (it is in your notes) but not recall (you could not write it from a blank file). That is the weakness the rebuild is designed to expose. Treat the failure as information, not embarrassment.
> - **Next step:** if more than 3 entries failed in this log, **stop patching and re-drill the owning units**. If 3 or fewer, correct the entries and re-run the sheet on a new capture. Either way, only your own log supplies real values. Nothing here is a recorded result.

### Novel Transfer Challenge

> [!question]  
> **Scenario (retired capture, no active-competition material).** You are handed a pcap and a small text file labelled `keys.log` (no other documentation). You hash the pcap. A single long-lived TCP conversation runs on **port 23**. Its first bytes are not a telnet banner but look like the start of an encrypted session. After you decrypt it, you see an HTTP-style exchange: tiny requests, large responses, a missing `Content-Type`, `Content-Encoding` present, and **three** objects exported, of which two have identical hashes. A teammate says, "Port 23, so telnet, so plain text, so nothing to find."
>
> Write the sequence you would follow, state when each of your two time checkpoints falls, name three traps this scenario sets, and say how you would know you were done.

> [!check]- Answer & Why  
> **Sequence**
>
> 1. **Hash the pcap first**, then run the three triage tables.
> 2. **Check the port against the first bytes.** A conversation on port 53, 23 or 80 needs a first-bytes check before you name it, so port 23 does not mean telnet. Record the observed first bytes as your signature.
> 3. **Key file beside the pcap:** check the cipher suite and version, then try decrypting with `keys.log`. Verify by a **hit count change** (for example more `http` packets than before). If the hit count does not change, the branch closes and you re-triage.
> 4. **Write your verdict sentence by minute 5** (for example, "TLS-wrapped HTTP file transfer on a non-standard port").
> 5. **Minute-15 checkpoint:** if you have no confirmed artifact, re-triage rather than keep pushing one idea.
> 6. **After decryption**, treat it as Drill A. Asymmetric streams plus `http` means reach for `--export-objects http`. Missing `Content-Type` and present `Content-Encoding` mean labels will under-report, so script with the exporter instead of raw follow, and confirm each object against its magic number at the correct offset.
> 7. **Hash every exported object** and count **distinct hashes: 2, not 3**.
> 8. **Done** only when your script's hash matches your manual hash.
>
> **Traps in this scenario**
>
> - "Port 23, so telnet" (labelling by port instead of first bytes).
> - Reporting 3 artifacts instead of 2 distinct ones.
> - Trusting the missing or odd `Content-Type` label instead of confirming against bytes.
>
> **After the capture:** log a *hypothesis → killing evidence → correction* row for any path you abandoned, with tool output as the killing evidence. Then rebuild your filter sheet from a blank file with notes closed. Your next step is the spaced re-run of your sheet on a new capture. Record your own verdict time and results, because this scenario supplies none.
