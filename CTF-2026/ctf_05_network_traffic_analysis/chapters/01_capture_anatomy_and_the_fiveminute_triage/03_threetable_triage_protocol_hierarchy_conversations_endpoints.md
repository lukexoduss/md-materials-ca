## Three-table triage: protocol hierarchy, conversations, endpoints

### Advance Organizer

**Goal.** Given a capture you have never seen, run three statistics commands and name the one conversation worth opening, with a stated reason. Budget: 5 minutes.

**You already have:**

- The frame dissection tree (Ethernet > IP > TCP/UDP > application) from ch01.it02, where one frame is nested header bytes.
- The rule to hash a pcap before analysing it and treat it as read-only.
- `capinfos` for file facts and `tshark` for packet-level work.

**New terms, defined before use:**

- **`-q`** ("quiet"): tells `tshark` not to print one line per packet, so only the table you ask for appears.
- **`-z`**: asks `tshark` to compute a statistics table over the whole file.
- **Conversation**: every packet exchanged between one pair of endpoints. For TCP, "endpoint" means `IP address:port`, so the same two hosts on two different ports are two conversations.
- **Endpoint** (in the third table): a single address, with its totals across all of its conversations.
- **Well-known port**: a low port number conventionally tied to a service (80 for HTTP, 443 for TLS web traffic, 53 for DNS).
- **Ephemeral port**: the high, throwaway port a client picks for its own side of a connection.

**When to use this procedure:** any unfamiliar capture, before anything else. **When to skip it:** you were already handed a stream number or a host.

**Why not scroll the packet list?** It does not scale. Past a couple hundred packets you are reading, not triaging. A conversation table has one row per pair of endpoints, not one row per packet, so it stays small.

**Artifact (retired, public).** The first infection in the October 2021 forensic contest pcap from malware-traffic-analysis.net. The site's zip files are password-protected, and the password is documented on the site's "about" page, so follow the site's own instructions. Pin the exact filename and SHA-256 at authoring. [malware-traffic-analysis](https://www.malware-traffic-analysis.net/2015/10/13/page2.html)

| Pin sheet (fill at authoring; the unit author did not run these) | Value |
| --- | --- |
| Pcap filename | `[pin at authoring]` |
| SHA-256 | `[pin at authoring]` |
| `tshark --version` in the pinned Kali image | `[pin at authoring]` |

---

> [!question] Entry Prediction  
> The capture comes from a small office network with a few dozen hosts. Before running anything, which conversation would you open first: the one with the most bytes, or something else? Name one case where "most bytes" gives the wrong answer.

> [!check]- Answer & Why  
> "Most bytes" is the natural first guess, and it fails in a predictable way. Bulk transfers such as updates, video and file shares dominate byte counts on healthy networks. A command channel, beacon, or small exfiltration can be a few kilobytes spread over a long time. Bytes measure volume. They do not measure oddness. This unit gives you three signals: **rare protocol**, **unusual port or destination**, and **odd bytes or duration**. Byte count is only one of them, and often the least useful.

---

### Conceptual Why + Worked Example

#### Why three tables, in this order

Each table answers a different question and costs a different amount of attention.

```mermaid
flowchart TD
  A["Hash + capinfos<br/>(what is this file?)"] --> B["Table 1: -z io,phs<br/>WHAT protocols are present?"]
  B --> C["Table 2: -z conv,tcp (or conv,udp)<br/>WHO talked to WHOM, how much, how long?"]
  C --> D["Table 3: -z endpoints,ip<br/>WHICH single hosts are the actors?"]
  D --> E["Verdict: one conversation + one reason"]
  B -. ">90% bytes in one TLS conversation,<br/>nothing else odd" .-> F["STOP: go to ch05"]
```

- **Table 1 (protocol hierarchy)** shows which protocols exist in the file. A protocol you did not expect is itself a lead.
- **Table 2 (conversations)** turns that into pairs of endpoints with frames, bytes and duration. This is where you name a candidate.
- **Table 3 (endpoints)** tells you which side is the internal client and which is a stranger.

**What these tables cannot do.** They show shape, not content. They will never show you a hostname, a URL, or a flag. They tell you where to look. Reading content comes later in the course.

#### Step 0: Hash and file facts (about 30 seconds)

```bash
# Base image: pinned Kali capture lab. Packages: wireshark-common (capinfos), tshark. Versions: [pin at authoring]
sha256sum CAPTURE.pcap
capinfos CAPTURE.pcap
```

**Observed output:** not captured by this unit's author. Record your own on the pin sheet.

**Rationale.** Hashing first proves you analysed the same bytes as everyone else. `capinfos` gives packet count, duration, and snaplen. The snaplen matters in the Boundary Conditions section.

#### Step 1: Protocol hierarchy (about 1 minute)

```bash
# Base image: pinned Kali capture lab. Package: tshark. Version: [pin at authoring]
tshark -r CAPTURE.pcap -q -z io,phs
```

**Observed output:** not captured by this unit's author. The shape you will see is an indented tree, one line per protocol, each ending in counts:

```
frame                 frames:<N> bytes:<N>
  eth                 frames:<N> bytes:<N>
    ip                frames:<N> bytes:<N>
      tcp             frames:<N> bytes:<N>
        <application> frames:<N> bytes:<N>
      udp             frames:<N> bytes:<N>
        <application> frames:<N> bytes:<N>
```

Each indented line is a subset of the line above it. This is the nesting from ch01.it02 turned sideways.

**What to read for.** Two things:

1. A protocol you would not expect on this kind of network.
2. A line named `data` under `tcp` or `udp`. That means the tool could not match the payload to a known application protocol. It is not proof of anything, but it is a lead.

#### Step 2: Conversations (about 2 minutes)

```bash
# Same image/package as above
tshark -r CAPTURE.pcap -q -z conv,tcp
tshark -r CAPTURE.pcap -q -z conv,udp
```

**Observed output:** not captured by this unit's author. The columns, left to right, are the two endpoints, then frames and bytes in total and in each direction, then **Relative Start** (seconds since the first packet) and **Duration**.

Relative Start and Duration come from the per-packet timestamps your pcap records. This is the same field family as in ch01.it01. Read down the **Bytes** and **Duration** columns by eye.

**Outlier heuristics, in the order to apply them:**

| Heuristic | What it looks like in the table | Why it matters |
| --- | --- | --- |
| **Rare protocol** | A protocol from Table 1 that has only one or two conversations | Normal traffic repeats. Odd traffic is often singular. |
| **Odd port or destination** | A non-well-known port on the server side, to a public address | Services have conventional ports. Custom tools often do not. |
| **Odd bytes or duration** | Very few bytes over a long duration, or a perfectly regular small exchange | Command channels are chatty-small, not bulk-large. |

#### Step 3: Endpoints (about 1 minute)

```bash
# Same image/package as above
tshark -r CAPTURE.pcap -q -z endpoints,ip
```

**Observed output:** not captured by this unit's author. One row per IP address with its total frames and bytes.

**Use.** Confirm which address in your candidate row is inside the network and which is outside. A private address range (such as `10.x.x.x`) is internal. Anything else is a stranger.

#### The decision, worked on the real artifact

Below is the published ground truth for the first infection in this capture. It is what your tables should lead you to, so use it to check your own verdict. These facts come from Brad Duncan's published answers:

| Fact | Published value |
| --- | --- |
| Domain | enemywatch.net, with a domain controller at 10.10.22.22 named ENEMYWATCH-DC |
| First infected host | Windows client 10.10.22.157, beginning at 14:34:56 UTC |
| Name lookup | The host asked DNS for kamuchehddhgfgf.ddns.net, which resolved to 37.0.10.22 |
| Follow-on traffic | TCP traffic to 37.0.10.22 over port 1187 [October 2021 Forensic Contest: Answers and Analysis +3](https://isc.sans.edu/diary/27998) |

**What to look for in Table 2** (derived from those facts, not copied tool output):

```
10.10.22.157:<ephemeral port>  <->  37.0.10.22:1187
```

**Reasoning, step by step:**

1. **Odd destination.** 37.0.10.22 is not in the internal `10.10.22.x` range, so it is outside the network.
2. **Odd port.** 1187 is not a well-known port. A normal client would not be sending an office workstation's traffic there.
3. **The client is a workstation.** Table 3 shows 10.10.22.157 is internal.

**Alternatives rejected:**

- Open the biggest conversation: rejected, because bytes do not measure oddness (see the Entry Prediction).
- Scroll all packets: rejected, because it does not scale.
- Open the domain controller's conversations: rejected, because an AD environment generates heavy routine traffic to the domain controller, so that proves nothing.

**What this triage cannot tell you.** The hostname `kamuchehddhgfgf.ddns.net` appears in none of the three tables. It lives inside DNS packet content. The tables point at an IP and a port. Content comes later.

**Verdict sentence (template).** "Candidate: `<internal host> <-> <external host>:<port>`, because `<heuristic>`; not yet known: `<what content will show>`."

> [!question] Wrong hypothesis to test yourself against  
> Suppose in your own run the `37.0.10.22:1187` row is *not* the largest by bytes. Does that make it uninteresting?

> [!check]- Answer & Why  
> No. Bytes only rank volume, and this row is picked for its odd destination and port. The unit's misconception is the claim "the largest conversation is the interesting one". Here is how to test it on your own capture:
>
> 1. Note the rank of the 1187 row by bytes in your run.
> 2. Note the rank of the largest row and what it is (a routine service or a known destination).
>
> **Author note:** the actual rank of the 1187 row was not observed by this unit's author. `[Unverified]` — pin it at authoring, because the claim "the payload hides in a smaller conversation" needs real numbers from the table.

---

### Faded Example

Same capture. Fill in the blanks, then check.

**Step 0.** Hash the file with `sha256sum`. *(done for you)*

**Step 1.** Run Table 1 with: `tshark -r CAPTURE.pcap -q -z io,____`. What are you scanning for?

**Step 2.** Run Table 2 with: `tshark -r CAPTURE.pcap -q -z ____,tcp`. For the row `10.10.22.157:<ephemeral> <-> 37.0.10.22:1187`, which of the three heuristics can you already confirm from the published facts, and which still need the table?

**Step 3.** Run Table 3 with: `tshark -r CAPTURE.pcap -q -z endpoints,____`. What question does this answer that Table 2 did not?

> [!question] Fill in the blanks  
> Complete Steps 1 to 3 and answer both questions before opening the key.

> [!check]- Answer & Why
>
> - **Step 1:** `io,phs`. You scan for a protocol you would not expect, or a `data` line under `tcp` or `udp`.
> - **Step 2:** `conv,tcp`. **Odd destination** is confirmed: 37.0.10.22 is outside the `10.10.22.x` range. **Odd port** is confirmed: 1187 is not a well-known port. **Odd bytes or duration** cannot be confirmed from the published facts, because neither the byte count nor the duration was published. You need the table for that, and you should not claim it without reading it.
> - **Step 3:** `endpoints,ip`. It tells you which single host is the actor: that 10.10.22.157 is an internal workstation and 37.0.10.22 is an outside address. Table 2 shows pairs, not roles.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| **One TLS conversation holds over 90% of the bytes and nothing else is odd** | Statistics show shape only, and encrypted payload shows nothing | **Stop and re-triage:** go to ch05. Do not stay here. |
| **The odd traffic uses a well-known port** (malware on 443 or 53) | "Odd port" fails. A port is a convention, not a protocol. | Rely on Table 1: does the protocol on that port match what the port claims? A `data` line where TLS or DNS should be is a lead. |
| **Truncated capture** (small snaplen) | Byte counts can understate real traffic. `[Inference]` which length the statistics sum depends on the tool version. | Check snaplen in `capinfos` first. Verify against its totals. |
| **Everything is one protocol** (all DNS, say) | Table 1 looks boring | Move to Table 2 and read volumes per pair, since an unusual use of a normal protocol still shows as an unusual pair. |
| **Hundreds of conversations** | Reading by eye is slow | Use the heuristics as a filter on your attention. Do not read every row. |

**Timebox.** A novice's realistic total is 5 minutes. If you are past 5 minutes with no candidate, write down what you have ruled out and re-triage rather than looking harder at the same table.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> From memory, with no notes: write the three `tshark` commands you would run on an unfamiliar `capture.pcap`, then write the verdict sentence for the October 2021 first infection using only what the tables can show. Time yourself against 5 minutes.

> [!check]- Answer & Why  
> **Commands:**
>
> 
>
```
tshark -r capture.pcap -q -z io,phs
tshark -r capture.pcap -q -z conv,tcp
tshark -r capture.pcap -q -z endpoints,ip
```
>
> (Add `conv,udp` if Table 1 shows UDP traffic you cannot account for.)
>
> **Verdict:** "Candidate: `10.10.22.157 <-> 37.0.10.22:1187`, because the destination is outside the internal `10.10.22.x` range and port 1187 is not a well-known service port; not yet known: the content of the exchange and the hostname behind that IP." Note what is *absent*: the hostname. If you wrote it, you used information the tables do not contain.

> [!question] Transfer  
> Take the 2024-07-30 exercise pcap from malware-traffic-analysis.net (about 10.75 MB zipped). Run the three tables and write a verdict sentence. Before you start, write down the one condition under which you would stop and go to ch05. [malware-traffic-analysis](https://malware-traffic-analysis.net/2024/07/30/index.html)

> [!check]- Answer & Why  
> **Re-triage condition:** more than 90% of bytes sit in one TLS conversation and nothing else looks odd. In that case the content is encrypted, and these tables cannot go further.
>
> **Verdict:** your sentence must contain a named conversation (`A <-> B:port`) and a heuristic from the table (rare protocol, odd port or destination, or odd bytes or duration). A sentence that says only "the biggest conversation" fails the unit's own test.
>
> **Author note:** this unit's author did not run this pcap, so no expected rows are given. `[Unverified]` — pin the expected candidate at authoring before using this as a graded item.

---

### Retention Anchors

**Decision triggers**

- Unfamiliar pcap → hash it, then run the three tables in order: protocol hierarchy, conversations, endpoints.
- A `data` line under `tcp` or `udp` in Table 1 → there is a payload the tool cannot name. Look for its conversation in Table 2.
- A non-well-known port to an outside address from an internal host → candidate conversation.
- More than 90% of bytes in one TLS conversation with nothing else odd → stop and go to ch05.

**Invariants**

- Statistics tables show shape, not content. A hostname, URL or flag never appears in them.
- A conversation is a pair of endpoints. For TCP, that includes the port.
- Each indented line in the hierarchy is a subset of the line above it.

**Common error traps**

- "The largest conversation is the interesting one." Bytes rank volume, not oddness.
- Claiming a hostname or content from a table. If you cannot point to the column it came from, you do not know it yet.
- Treating a port number as proof of protocol. It is only a convention.
- Staying past 5 minutes without a candidate instead of writing down what you ruled out.

**Next:** ch01.it04, a timed drill where you run this triage from memory.
