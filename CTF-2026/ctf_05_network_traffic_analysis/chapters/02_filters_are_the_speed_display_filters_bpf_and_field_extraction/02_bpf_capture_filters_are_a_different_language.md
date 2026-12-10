## BPF capture filters are a different language

> **Lab record notice.** The authoring environment for this unit had no `tcpdump` and no network, so no tool output was typed from memory. Every `RECORD:` slot below must be pasted from the pinned Debian/Kali lab (ch00.it01) on the **same sample you used in ch02.it01** before this unit ships. The explanations stay true whatever the sample contains.

### Advance Organizer

**Where this fits.** In ch02.it01 you learned display-filter grammar: `field operator value`, joined with `&&`, `||`, `!`, as in `ip.src == 1.2.3.4`. Wireshark and `tshark` read that language. This unit covers the other filter language, used by `tcpdump`.

**The problem it solves.** In a CTF you sometimes get a capture too large to open comfortably. A fast, crude filter can shrink it before the careful tools run. That crude filter is called **BPF** (Berkeley Packet Filter). It looks similar to display filters, and mixing them up is the commonest way to lose five minutes.

**Three terms, defined now:**

- **BPF primitive:** a word in a BPF expression that tests one thing, such as `host`, `port`, or a protocol name like `tcp`.
- **Capture-time filtering:** packets are discarded as they arrive, before they are stored. You cannot get them back.
- **Display-time filtering:** every packet is stored and fully parsed. The filter only chooses which ones to show.

**Timebox:** 15 minutes for a novice. **Stop and re-triage if:** `tcpdump` prints a filter parse error. First check whether display-filter syntax slipped into a BPF expression.

---

> [!question] Entry Prediction  
> You type `tcpdump -nn -r "$SAMPLE" 'ip.src == 1.2.3.4'`, using exactly the display filter that worked in Wireshark. Predict what happens. Pick one: (a) it works identically, (b) it works but is slower, (c) it refuses to run.
>
> > [!check]- Answer & Why  
> > **(c).** `tcpdump` compiles its filter with libpcap's BPF grammar, which has no `ip.src` field name and no `==` operator in that form. The expression fails to parse, and `tcpdump` prints a syntax error without showing any packets. You will confirm this in the worked example. Any commitment you made to (a) or (b) is the misconception this unit targets.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a very large file and one question

Imagine a capture so big that every `tshark -Y` pass takes minutes. Your triage from ch01 already told you the interesting traffic is TCP to one port. You do not need the other 95% of packets. The cheapest move is to cut the file down first and run the expensive protocol-aware tools on the small copy.

#### Representational: same goal, two languages

| Task | Display filter (`tshark -Y`, Wireshark) | BPF (`tcpdump`, `tshark -f` when live) |
| --- | --- | --- |
| Packets from one address | `ip.src == 192.0.2.10` | `src host 192.0.2.10` |
| TCP on one port | `tcp.port == 80` | `tcp port 80` |
| Not DNS | `!dns` | `not port 53` |
| Only HTTP POST requests | `http.request.method == "POST"` | **no clean equivalent** |

`192.0.2.10` is a reserved documentation address, used here only to show syntax.

```mermaid
flowchart LR
    W[Wire / pcap file] --> B["BPF filter<br/>(tcpdump)<br/>sees: raw bytes at fixed offsets"]
    B --> S[Smaller file]
    S --> D["Dissector<br/>(tshark / Wireshark)<br/>builds named fields"]
    D --> F["Display filter<br/>(-Y)<br/>sees: http.request.method, dns.qry.name, ..."]
    F --> R[Result]
```

#### Abstract: the invariant

> A BPF expression can only test **bytes at fixed positions** in the packet and the **header facts** libpcap understands (addresses, ports, protocol). A display filter tests **named fields** produced by a dissector. If the answer needs the *meaning* of the payload, use a display filter.

---

### First-Principles Mechanism & Misconceptions

**Why the two languages differ.** BPF was designed to run *before* storage, inside the operating system's packet path, so it must be tiny and fast. libpcap compiles your expression into a short program of byte-compare instructions. You can see that program with `tcpdump -d 'tcp port 80'`, where `-d` dumps the compiled instructions and exits. It is a list of "load byte at offset N, compare" steps, not protocol logic.

A display filter runs *after* a **dissector** (a parser that turns bytes into named fields, such as the frame tree from ch01). Only then does `http.request.method` exist as something to compare.

**What BPF can see (primitives):**

- `host A`, `src host A`, `dst host A`
- `port N`, `src port N`, `dst port N`
- protocol words: `tcp`, `udp`, `icmp`, `ip`, `ip6`
- combinations: `and`, `or`, `not`, parentheses

The authoritative reference is `man pcap-filter` in the lab.

**Boundary condition: BPF can fake an application test.** You can write the following to match packets whose TCP payload starts with the bytes for `POST` (`50 4f 53 54`):

```
tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x504f5354
```

It reads the TCP header length from byte 12, jumps past the header, and compares four bytes. This does not refute the invariant, because it never parses HTTP. It will:

- match any protocol whose payload starts with those four bytes,
- miss a request whose first bytes arrive in a different packet,
- say nothing about TLS-encrypted traffic, where the bytes are ciphertext,
- fail for IPv6, since libpcap's `tcp[...]` byte indexing is documented for IPv4 only (see `man pcap-filter`).

Use it only as a last-resort prefilter, never as evidence.

#### Misconception 1: "The same filter string works in tcpdump and Wireshark"

- **Predict:** `ip.src == 1.2.3.4` is a valid filter, so it will work in both.
- **Refute:** run it (worked example, step 2). `tcpdump` rejects it with a syntax error. No packets are printed, and the failure is the evidence.
- **Repair:** the two tools share a *purpose* (select packets) but not a *grammar*. Check which language the tool reads before you type.

#### Misconception 2: "Filtering a file deletes the other packets"

- **Predict:** after `tcpdump -r in.pcap -w out.pcap 'tcp port 80'`, `in.pcap` has lost its non-HTTP packets.
- **Refute:** `-r` only reads. The filtered packets go to a *new* file named after `-w`. A hash of the original taken before and after is identical (step 5).
- **Repair:** filtering a file is a copy-and-select, never an edit. This is hash-then-analyse from ch00 applied to filters. Capture-time filtering on a *live* interface is different: discarded packets are never stored.

---

### Worked Example (every step with its reason)

**Environment:** pinned Debian/Kali capture lab (ch00.it01). Packages: `tcpdump` and `tshark`. Record each version with `tcpdump --version` and `tshark --version` and write it in the lab log. `SAMPLE` is the same file as ch02.it01. Work in `~/work/`; the evidence directory stays read-only.

**Decision before typing.** Your ch01 triage (`-z conv,tcp`) said the interesting TCP conversation uses port 80. You reject two alternatives:

- Running `tshark -Y` on the whole file: correct but slow on a large file.
- Opening everything in Wireshark: slow and invites scrolling instead of filtering.

So the plan is BPF prefilter, then display filter.

**Step 1: hash the evidence first.**

```bash
mkdir -p ~/work && sha256sum "$SAMPLE" | tee ~/work/sample.sha256
```

`RECORD: sha256 line for $SAMPLE`

*Why:* you will prove in step 5 that nothing touched the original.

**Step 2: show the failed path.**

```bash
tcpdump -nn -r "$SAMPLE'' 'ip.src == 1.2.3.4'; echo ''exit=$?"
```

`RECORD: exact error text and exit code`

*Expectation:* a syntax error, no packets, and a non-zero exit. `-nn` turns off name and port-name lookups so outputs are reproducible.

*Why this kills the hypothesis:* the string is valid display-filter grammar and invalid BPF grammar. **Re-triage trigger fired:** a parse error means you wrote the wrong language, so stop and translate instead of retrying.

**Step 3: translate to BPF.**

```bash
tcpdump -nn -r "$SAMPLE" -c 5 'src host 1.2.3.4'
```

`RECORD: first 5 lines, or empty if 1.2.3.4 is absent from the sample`

*Why:* `src host` is the BPF primitive pair for "source address". `-c 5` only caps how many lines print and is not a check on the filter.

**Step 4: prefilter into a new file, then go protocol-aware.**

```bash
tcpdump -r "$SAMPLE" -w ~/work/web.pcap 'tcp port 80'
tshark -r ~/work/web.pcap -Y 'http.request.method == "POST"'
```

`RECORD: tshark output (or empty)`

*Why two tools:* BPF narrowed by port, which it can see. The display filter selected `POST`, which only a dissector can see.

*Cost you accepted:* if the interesting HTTP ran on another port, `web.pcap` lacks it. If `tshark` returns nothing when triage said HTTP exists, suspect your port assumption and re-run triage rather than editing filters at random.

**Step 5: prove the original is untouched.**

```bash
sha256sum -c ~/work/sample.sha256
```

*Observed form:* one line of the shape `<path>: OK`. `RECORD: the actual line.`

---

### Faded Example: you do the translating

> [!question]  
> A teammate hands you the display filter `udp.port == 53 && ip.dst == 192.0.2.53` and asks for a `tcpdump` version for prefiltering a big file. (1) Write the BPF expression. (2) Say why you would not push `dns.qry.name contains "example"` into BPF.
>
> > [!check]- Answer & Why  
> > (1) `udp port 53 and dst host 192.0.2.53`. Each display-filter field maps to a BPF primitive: `udp.port == 53` becomes `udp port 53`, and `ip.dst == ...` becomes `dst host ...`. (2) `dns.qry.name` is a named field that exists only after DNS is dissected, and BPF sees bytes, not fields. DNS stores names as length-prefixed labels, so a plain byte match is fragile. Prefilter by port in BPF, then apply the name test with `tshark -Y`.

---

### Contrasting Cases

| Case | Goal | Right tool | Why |
| --- | --- | --- | --- |
| A. Huge file, known single port | Shrink before analysis | BPF `tcp port 80` → `-w` | Port is a header fact BPF sees; saves time later |
| B. Find every request with a specific cookie header | Select by application meaning | Display filter on HTTP fields | Needs a dissector; BPF has no header concept |
| C. Live interface, disk is small | Never store irrelevant packets | BPF at capture time | Only a capture-time filter avoids storing them. [Inference: practical in lab only if you capture live; this course uses stored files] |
| **Non-example** | `tcpdump ... 'http.request.method == "POST"'` | Neither works | It is display-filter grammar fed to BPF, so it parse-fails |

**Contrast to notice:** A and C use BPF for what it can see, addresses and ports. B needs meaning. The non-example is the trap: it names the right *idea* in the wrong *language*.

---

### Exit Check (Unassisted Production)

> [!question]  
> **Mechanism recall.** Without notes, explain in two sentences why a BPF expression cannot select "HTTP POST" cleanly.
>
> > [!check]- Answer & Why  
> > BPF compiles to byte comparisons at fixed offsets and knows only addresses, ports, and protocol headers. "POST" is the *meaning* of the first bytes of an HTTP payload, which only a dissector's `http.request.method` field exposes. The byte-offset hack can imitate it, but it can match non-HTTP data and miss split requests.

> [!question]  
> **Discrimination.** For each, answer BPF or display filter: (a) keep only traffic to port 443 while shrinking a file, (b) show frames where `http.response.code == 404`, (c) drop everything except host 192.0.2.7.
>
> > [!check]- Answer & Why  
> > (a) BPF, `tcp port 443`. (b) Display filter, because the status code is an application field. (c) BPF, `host 192.0.2.7`. Port and address are header facts BPF can see, while a status code needs HTTP parsing.

> [!question]  
> **Novel transfer.** Your first tcpdump attempt at `dns.qry.name contains "example"` returns a syntax error. Name the likely cause, the one-line repair strategy, and when you would stop and re-triage.
>
> > [!check]- Answer & Why  
> > Display-filter syntax was fed to BPF. Repair: prefilter with BPF primitives (`udp port 53`) into a new file, then use `tshark -Y 'dns.qry.name contains "example"'`. Re-triage if the BPF-filtered file is empty when triage says DNS exists, since your assumed port or transport may be wrong.

> [!question]  
> **Spiral link (ch00.it01 + ch02.it01).** Which of `capinfos`, `tcpdump`, `tshark` would you use for each of: a file's packet count and timespan; a BPF prefilter; a `-Y` display filter?
>
> > [!check]- Answer & Why  
> > `capinfos` for file facts; `tcpdump` for BPF; `tshark` for display filters. This follows the tool roles pinned in ch00.it01, and it shows why the grammar you must type depends on the tool you picked, which is the lesson of this unit.

---

### Retention Anchors

- **Primitives:** `host`, `port`, `tcp`/`udp`/`icmp`/`ip`/`ip6`, with `and`/`or`/`not`. These are the whole useful BPF vocabulary at novice level.
- **Causal edge 1:** BPF compiles to byte compares → it cannot know protocol meaning → application fields need a dissector.
- **Causal edge 2:** a display filter runs after dissection → every packet must be parsed first → slower, but protocol-aware.
- **Decision rule:** BPF to shrink a large file by address or port; display filter for anything protocol-aware.
- **Refuted misconception 1:** the same string does not work in both tools; `ip.src == 1.2.3.4` is a syntax error in `tcpdump`.
- **Refuted misconception 2:** filtering a *file* copies a subset to a new file; the original's hash does not change.
- **Stop-and-re-triage:** a parse error means wrong language; an empty prefilter means a wrong port or transport assumption.
