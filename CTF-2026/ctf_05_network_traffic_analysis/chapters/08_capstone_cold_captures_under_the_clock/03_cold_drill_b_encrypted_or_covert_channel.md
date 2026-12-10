## Cold drill B: encrypted or covert channel

### Advance Organizer

**Goal.** On an unseen capture, decide within 5 minutes which of three exits applies: decrypt, report metadata only, or hunt a covert channel. Then extract the payload and script the extraction so it returns the same artifact and hash every run.

**Refreshers.**

- ch08.it01: a decision table maps what a capture shows (its signature) to a technique.
- ch07.it04: a repeatable extractor has defined inputs and outputs, and asserts its own assumptions.

**New in this unit (2 concepts).**

- *Channel-type decision*: pick the exit by running the cheapest test first.
- *Scripted recovery*: pcap in, artifact and SHA-256 out, with assertions that fire when a guess is wrong.

**When it applies.** Triage (protocol hierarchy, conversation table) has left you with a stream that is encrypted or odd.

| Phase | Novice timebox | Stop and re-triage if |
| --- | --- | --- |
| Verdict | 0–5 min | No one-sentence verdict at minute 5: commit to the cheapest untested exit |
| Extraction | 5–35 min | **Minute 15: no candidate channel.** Go back to field stack-counting and the protocol hierarchy |
| Script | 35–55 min | Hash does not match on a second run: fix ordering or dedup before adding features |

**Artifacts used (public and archived).**

| Exit | Artifact | What the public record says |
| --- | --- | --- |
| Decrypt (RSA key) | `snakeoil2_070531.tgz` on the Wireshark SampleCaptures wiki | Archive holding a README, a capture and a private key (`rsasnakeoil2.README/.cap/.key`). It is a 2006 SSL 3.0 example of RSA-key decryption. |
| Decrypt (key log) | `dump.pcapng` + `premaster.txt` on the Wireshark TLS wiki | A TLSv1.2 capture that needs the accompanying premaster file to decrypt. |
| Covert / odd stream | `dns-remoteshell.pcap`, Wireshark SampleCaptures | Used in a Honeynet coding exam as a DNS anomaly to detect. A 2025 SharkFest deck lists 131 frames and three conversations from 192.168.1.3 to 192.168.1.2, on ports 53, 23 and 80. |
| Covert (label decoding specimens) | Published query excerpts, not downloadable pcaps | dnscat2 queries with hex labels and dns2tcp queries with base64-style labels [Wireshark-users: Re: [Wireshark-users] Decrypt SSL Windows sample trace +6](https://lists.wireshark.org/archives/wireshark-users/200805/msg00107.html) |

**Provenance note.** The authoring sandbox had no network and no tshark. Anything marked *quoted* comes from the cited source. Anything marked *authoring sandbox* I ran myself (Python 3.12.3, Ubuntu 24.04, not your lab image). Anything marked `[Unverified]` is the shape you should expect, and you must record your own output in your lab log. The "Unseen Gym pcap" is the exam artifact; nothing below touches it.

> [!question] Entry Prediction  
> Triage shows the biggest stream is TLS on 443. A teammate says "encrypted, move on." Name three reasons the problem may still be solvable, and the first 60-second check for each.
>
> > [!check]- Answer & Why
> >
> > 1. **Key material is supplied.** Check: list the folder beside the pcap for a `.key`, `keys.log` or `premaster` file. This costs 5 seconds, so it goes first.
> > 2. **Encryption is not the channel.** The same capture may hold another protocol carrying hidden data. Check: stack-count fields and read the protocol hierarchy for rare protocols.
> > 3. **Metadata alone is the answer.** Check: read ClientHello/Certificate fields, sizes and timing. This gives a legitimate "cannot decrypt, here is what is visible" verdict.
> >
> > "Encrypted means no solution here" is wrong because encryption only blocks the *content* of one stream. It does not stop key files, covert channels, or metadata from being the intended solution.

### Conceptual Why + Worked Example

**Why this order.** The exits are tested cheapest first, because a wrong guess costs minutes, not seconds:

1. Is key material present, and can it work on this session? (`ls`, plus the server's cipher suite.)
2. Is there a protocol anomaly? (Stack counting, label alphabets, odd header or data fields.)
3. If neither, write the metadata-only report.

An RSA private key only works when the server chose a non-(EC)DHE cipher suite and the version is SSLv3 or TLS 1.0–1.2, never TLS 1.3. A key log works even with Diffie-Hellman. So a supplied key does not guarantee decryption. You test the suite before spending time on configuration. [wireshark](https://wiki.wireshark.org/TLS)

```mermaid
flowchart TD
  A["Triage done: top stream is TLS or looks odd"] --> B{"Key file or key log supplied?"}
  B -- yes --> C{"Key log, or RSA key plus non-ECDHE suite plus TLS 1.2 or older?"}
  C -- yes --> D["Decrypt, verify by hit count, export objects"]
  C -- no --> E["Key cannot help: metadata report, then hunt other protocols"]
  B -- no --> F{"Anomaly: odd labels, echo data, varying header value?"}
  F -- yes --> G["Covert hunt: fingerprint alphabet, decode, script"]
  F -- no --> H["Metadata-only report: SNI, cert subject, sizes, timing"]
```

**Worked example A: the key is supplied (`rsasnakeoil2`).**

*Step 1: unpack and hash first.* The capture is evidence, so hash it before touching it.

```bash
# Pinned Debian/Kali lab · tar, coreutils, file · versions: record yours · output: record yours
tar xzf snakeoil2_070531.tgz
sha256sum rsasnakeoil2.cap rsasnakeoil2.key | tee evidence.sha256
file rsasnakeoil2.*
```

*Quoted:* a 2008 Cygwin session reported the cap as a little-endian tcpdump file, version 2.4, Ethernet link type, snaplen 65535, and the key as ASCII text. Your `file` text may differ by version, so record yours. A `.key` beside the pcap is the signature that triggers exit 1. [wireshark](https://lists.wireshark.org/archives/wireshark-users/200805/msg00107.html)

*Step 2: confirm the key can work before configuring anything.*

```bash
# Pinned Debian/Kali lab · tshark · version: record `tshark --version` · output: record yours
tshark -r rsasnakeoil2.cap -q -z conv,tcp
tshark -r rsasnakeoil2.cap -Y 'tls.handshake.type == 2' \
       -T fields -e tls.handshake.version -e tls.handshake.ciphersuite
```

Read the suite name in the second command. `[Inference]` Because the sample is documented as RSA-key-decryptable, expect a suite whose name starts `TLS_RSA_`. Users of this sample configure the server as 127.0.0.1 on port 443, so expect that conversation in the table. [marwan](https://wireshark.marwan.ma/lists/wireshark-users/201209/msg00027.html)

*Step 3: decrypt and verify by hit count.*

```bash
# Pinned Debian/Kali lab · tshark ≥ 3.0 · output: record your two counts
tshark -r rsasnakeoil2.cap -Y http | wc -l      # before: expect 0
tshark -r rsasnakeoil2.cap -o 'uat:rsa_keys:"rsasnakeoil2.key",""' -Y http | wc -l   # after: expect > 0
```

The `uat:rsa_keys` option takes the key path and a password, empty here. Loading this capture with the key should reveal decrypted HTTP. Decryption is only proven if the count goes from zero to non-zero. A silent "no change" means it failed. [apnic](https://blog.apnic.net/2024/10/14/how-to-inspect-tls-encrypted-traffic/)[wireshark](https://ask.wireshark.org/questions/49141/how-to-show-ssl-decrypted-packet-content)

*Step 4: export and validate the artifact.*

```bash
# Pinned Debian/Kali lab · tshark, file, coreutils · output: record yours
mkdir -p out
tshark -r rsasnakeoil2.cap -o 'uat:rsa_keys:"rsasnakeoil2.key",""' -q --export-objects http,out
file out/* ; sha256sum out/*
```

**Alternatives rejected.** Metadata-only was rejected because a key was supplied. The covert hunt was rejected because the first-rank signature was the key file, and it costs more to test.

**Wrong hypothesis, killed.** *"Encrypted means no solution here."* The evidence that kills it is the `.key` file in the archive. The correction is that encrypted content plus supplied key material is an extraction task.

**Worked example B: no key, odd streams (`dns-remoteshell.pcap`).** Run triage as in ch08 and let the artifact choose the branch.

```bash
# Pinned Debian/Kali lab · tshark, capinfos · output: record yours (131 frames expected per the SharkFest deck)
sha256sum dns-remoteshell.pcap
capinfos dns-remoteshell.pcap
tshark -r dns-remoteshell.pcap -q -z io,phs
tshark -r dns-remoteshell.pcap -q -z conv,tcp
tshark -r dns-remoteshell.pcap -q -z conv,udp
```

Per the deck, expect three conversations, with server ports 53, 23 and 80. A port number is a claim, not evidence. `[Unverified]` I did not open this pcap, so decide from your own output, using the first-bytes check on each stream: [wireshark](https://sharkfest.wireshark.org/retrospective/sfeu/presentations25eu/15.pdf)

| What `phs` / `conv` / first bytes show | Verdict | Next |
| --- | --- | --- |
| UDP/53, DNS queries with long, high-entropy labels under one parent | DNS-label channel | Run `recover.py` below |
| TCP/53 with readable command text in `-z follow,tcp,ascii,N` | Shell on a DNS port, not DNS | Follow the stream; no decoding |
| TCP/23 | Telnet: plaintext keystrokes | Follow the stream |
| Something that matches none of these | Re-triage | Stack-count fields |

This table also refutes "covert channels are always in DNS": DNS is one fingerprint among several.

### Scripted recovery

The script below is the repeatable form of the DNS-label branch: pcap in, artifact and hash out.

```python
#!/usr/bin/env python3
"""recover.py  pcap in -> artifact + SHA-256 out   (DNS-label covert channel)
usage: recover.py CAPTURE.pcap --parent example.tld --out artifact.bin [--expect-sha256 HEX]
"""
import argparse, base64, hashlib, re, subprocess, sys

HEX = re.compile(r"^[0-9a-f]+$", re.I)
B32 = re.compile(r"^[a-z2-7]+=*$", re.I)
B64 = re.compile(r"^[A-Za-z0-9+/_-]+=*$")

def fingerprint(s):
    if len(s) % 2 == 0 and HEX.match(s): return "hex"
    if B32.match(s) and (s == s.lower() or s == s.upper()): return "base32"  # mixed case => not base32
    if B64.match(s):                     return "base64"
    return "unknown"

def decode(s, kind):
    if kind == "hex":    return bytes.fromhex(s)
    if kind == "base32": return base64.b32decode(s.upper() + "=" * (-len(s) % 8))
    if kind == "base64":
        s = s.replace("-", "+").replace("_", "/")
        return base64.b64decode(s + "=" * (-len(s) % 4))
    raise ValueError(f"no decoder for {kind!r}")

def strip_parent(qname, parent):
    q, p = qname.rstrip("."), parent.strip(".")
    assert q.lower().endswith("." + p.lower()), f"outside parent domain: {qname}"
    return q[: -(len(p) + 1)].replace(".", "")      # keep case: base64 is case-sensitive

def tshark_queries(pcap, parent):
    cmd = ["tshark", "-r", pcap, "-Y",
           f'dns.flags.response == 0 && dns.qry.name contains "{parent}"',
           "-T", "fields", "-e", "frame.number", "-e", "dns.qry.name", "-E", "separator=/t"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return [(int(n), q) for n, q in (l.split("\t") for l in out.splitlines() if l)]

def recover(rows, parent):
    chunks, last = [], None
    for _, q in rows:                  # capture order; DNS has no sequence field
        if q == last: continue         # drop immediate retransmission
        last = q
        chunks.append(strip_parent(q, parent))
    assert chunks, "no queries under that parent domain: wrong parent or wrong channel"
    blob = "".join(chunks)
    kind = fingerprint(blob)
    assert kind != "unknown", "alphabet fits no known encoding: re-triage"
    return kind, decode(blob, kind)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("--parent", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--expect-sha256")
    a = ap.parse_args()
    kind, data = recover(tshark_queries(a.pcap, a.parent), a.parent)
    open(a.out, "wb").write(data)
    h = hashlib.sha256(data).hexdigest()
    print(f"encoding={kind} bytes={len(data)} sha256={h}")
    if a.expect_sha256: sys.exit(0 if h == a.expect_sha256.lower() else 1)
```

**Authoring check (sandbox, decode core only).**

- Two published dnscat2 query names, with one duplicated to simulate a retransmission, produced `encoding=hex`, 34 bytes, sha256 `0c428d3afef59672e7fc70f64da169634c2dc947d2fa9a62f635aad08a61724e`. The decoded text inside includes `command session`.
- The decode of `bHMgLWxhCg==` printed `ls -la\n`. A published CTF writeup identifies that query as base64 for `ls -la`. [github](https://gist.github.com/jdelamare/82efd12003efdfdc2d81221f7fa6a1fa)
- A query outside the parent domain raised the intended assertion.
- **A real bug the first run exposed:** mixed-case, letters-only base64 also fits the base32 character set. The single-case rule in `fingerprint` fixes it. Treat fingerprints as hints and confirm by decoding.
- `tshark_queries` was *not* run, because the sandbox had no tshark. `[Unverified]` Run it on your lab image against two captures: one with the channel (hash matches your manual result) and one without (the "no queries" assertion must fire).

### Faded Example

Real specimen: a published DNS2TCP capture excerpt contains a query of this form: [infoblox](https://www.infoblox.com/blog/?p=3455)

`hn8AAAACCFNTSC0yLjAtT3BlblNTSF82LjYuMXAxIFVidW50dS0ydWJ1bnR1Mg0.K.dns2tcp.tunnel.srt.blox`

Fill in the blanks.

1. Parent domain: ______
2. Payload after joining the labels: ______ (how many characters?)
3. Alphabet fingerprint: ______
4. Decode it. Where do you stop, and why?

> [!question] Complete steps 1–4, then open the key.
>
> > [!check]- Answer & Why
> >
> > 1. `dns2tcp.tunnel.srt.blox`. Everything left of it is payload.
> > 2. Drop the dot and join: `hn8AAAACC…Mg0` plus `K`, which is 64 characters. DNS labels cap at 63 bytes, which is why the payload is split after 63 characters.
> > 3. Mixed upper and lower case with digits fits base64 only (base32 and hex are single-case). *Authoring sandbox:* `fingerprint` returned `base64`.
> > 4. The decode gave 7 bytes of tunnel framing, then `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2` and CR LF. Stop at a recognisable protocol banner. It shows the hidden channel is an SSH session carried in DNS TXT queries, so the next layer is not text to keep decoding.

### Boundary Conditions & Failure Modes

- **RSA key but ECDHE suite, or TLS 1.3.** The hit count stays 0. Ask for a key log, or switch to the metadata report. Do not keep editing options.
- **Key does not match the server certificate.** Maintainers note that a key that does not match the certificate is the usual reason decryption fails. Compare the key to the certificate before blaming the tool. [seclists](https://seclists.org/wireshark/2012/Sep/80)
- **Lowercasing base64.** It destroys the data, so `strip_parent` preserves case.
- **Dedup too aggressive.** The script drops only *consecutive* identical names. A tunnel that legitimately repeats a chunk will give a wrong hash, so check against the manual result.
- **Layers remain.** A correct decode may still be framing plus another protocol, as in the SSH banner above.
- **Port number as proof.** Check the first bytes before naming the protocol.
- **Metadata-only is a valid ending.** If both tests fail, write the report instead of burning the clock.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (timed)  
> With no notes, write in 5 minutes: (a) the three triage commands, (b) a display filter for DNS queries under `example.tld`, (c) the decrypt command and the before/after check for an RSA key. Then, with notes closed, rebuild `recover.py` in 20 minutes from a blank file and make it print a hash.
>
> > [!check]- Answer & Why  
> > (a) `capinfos FILE`, `tshark -r FILE -q -z io,phs`, `tshark -r FILE -q -z conv,tcp` (plus `conv,udp`). They give the container, the protocols and the biggest or oddest stream.  
> > (b) `dns.flags.response == 0 && dns.qry.name contains "example.tld"`. The `contains` operator works on an application field, which BPF cannot see.  
> > (c) `tshark -r FILE -o 'uat:rsa_keys:"KEY",""' -Y http | wc -l`, compared with the same command without `-o`. A non-zero jump is the proof. The script must contain a hash print and at least two assertions (parent domain present, alphabet known).

> [!question] Transfer  
> You get a capture and the server's RSA private key. The ServerHello says TLS 1.3. Which exit do you take?
>
> > [!check]- Answer & Why  
> > The key cannot decrypt this. The wiki says RSA-key decryption does not work with TLS 1.3. Ask for a key log, which works regardless of key exchange. If none exists, write the metadata-only report (SNI, certificate subject, sizes, timing) and run the covert-channel tests on the other protocols in the capture. [wireshark](https://wiki.wireshark.org/TLS)

### Retention Anchors

- **Decision triggers.** Key file beside the pcap → check the cipher suite and version, then decrypt. Long, high-entropy labels under one parent → DNS-label decode. A conversation on port 53, 23 or 80 → first-bytes check before naming it.
- **Invariants.** Hash the pcap first. Cheapest test first. A verdict sentence by minute 5. Minute-15 checkpoint or re-triage. Verify decryption by a hit count change.
- **Error traps.**
  - "Encrypted means no solution here."
  - "Covert means DNS."
  - Trusting an alphabet fingerprint without decoding.
  - Lowercasing base64.
  - Stopping at framing bytes instead of a banner or magic number.

**Spiral links.** This drill reuses ch05.it04 (decrypt and extract), ch06.it05 (spot the channel and decode it) and ch07.it05 (rebuild an extractor from a blank file).

**Next Steps.** Run the unassisted problem on a second public capture before the Gym pcap, and record your verdict time. The next unit is ch08.it04, the post-mortem unit in this capstone.
