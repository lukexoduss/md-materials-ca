## Scapy parsing with layer guards

### Advance Organizer

**Goal:** Write a Python loop that reads a capture file packet by packet and pulls one field (here, the UDP source port) without crashing on packets that have no UDP layer.

**Prerequisites (refresher only):**

- *ch07.it01:* `tshark` can be wrapped as a stable shell pipeline. Its `-Y` filter and `-T fields -e` output give the same lines every run.
- *ch01.it02:* a frame is nested header bytes: Ethernet, then IP, then TCP or UDP, then application data. Each layer sits inside the one before it.

**When to use this:** The `tshark` pipeline gets you part of the way, but you need a decision `tshark` fields can't express, such as "if this layer is present, decode these bytes, otherwise skip." Python with Scapy lets you write that decision as code. Scapy is a Python library that turns raw packet bytes into objects, one object per layer.

**Timebox:** 30 minutes for a novice, including installing the package and running it on the ch06.it01 pcap.

**Stop and re-triage if:** the script raises `IndexError` on the third packet (or any early one). Don't debug anything else first. Add the guard from this unit.

**Where this was run, and what is and isn't verified:**

- I ran every command output below in a cloud sandbox: **Ubuntu 24.04**, Python 3.13, `scapy 2.8.0` installed with `pip install --break-system-packages scapy`.
- That is *not* your Debian/Kali lab. On your lab image, install `sudo apt install python3-scapy`, then run `apt-cache policy python3-scapy` and write the version into your lab notes. [Inference] The calls used here (`PcapReader`, `UDP in pkt`, `pkt[UDP]`) are long-standing Scapy basics, so they should behave the same on the Debian package, but confirm by running them.
- I do not have the ch06.it01 pcap. Every place below that says **record yours** is a result you must produce on that file, because I won't invent output for an artifact I haven't read.
- The worked example uses a **five-packet teaching fixture I built with Scapy** (`demo.pcap`). It is synthetic, not a retired challenge pcap, and is labelled that way wherever it appears. Its job is to guarantee a mix of UDP and non-UDP packets.

---

> [!question] Entry Prediction  
> The loop below is the obvious first draft. The file has five packets: a DNS query over UDP, an ARP request, an ICMP echo (ping) with data, a TCP SYN, and a second DNS query over UDP.
>
> 
>
```python
from scapy.all import PcapReader, UDP
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        print(i, pkt[UDP].sport)
```
>
> What gets printed, and at which packet does it stop?

> [!check]- Answer & Why  
> Packet 1 prints `1 40001`. Packet 2 (the ARP request) raises `IndexError: Layer [UDP] not found` and the script dies. Packets 3 to 5 never run, even though packet 5 is UDP.
>
> The reason is that `pkt[UDP]` is not a lookup that returns "nothing." It means "give me the UDP layer of this packet, and raise `IndexError` if there is none." ARP, ICMP and TCP packets have no UDP layer. The wrong hypothesis "every packet has a UDP layer" holds only for packets 1 and 5, so the script survives exactly until the first packet that breaks it.

---

### Conceptual Why + Worked Example

#### Why the steps work

Three ideas, in the order you need them.

**1. A packet is a stack of layer objects.** When Scapy reads a frame, it builds `Ether`, then `IP`, then `UDP` or `TCP` or `ICMP`, and so on, stopping where the bytes stop making sense. `pkt[UDP]` reaches into that stack for one layer. If the stack has no such layer, there is nothing to return.

**2. Test for presence, then access.** `UDP in pkt` asks "is there a UDP layer?" and answers `True` or `False`. It does not raise. So the pattern is: test, then use.

| Question | Syntax | If the layer is missing |
| --- | --- | --- |
| Is it there? | `UDP in pkt` | `False` |
| Is it there? (method form) | `pkt.haslayer(UDP)` | `0` (falsy) |
| Give it to me, quietly | `pkt.getlayer(UDP)` | `None` |
| Give it to me, strictly | `pkt[UDP]` | raises `IndexError` |

I observed all of those results: for the ARP packet, `haslayer` gave `0`, `in` gave `False`, and `getlayer` gave `None`.

**3. Streaming versus loading.** `rdpcap("file.pcap")` reads the *whole* file and builds a Python object for every packet before returning. I confirmed it returns a `PacketList`, a list of all packets held in memory at once. `PcapReader("file.pcap")` hands you one packet at a time as you loop, and drops each one when you move on. The decision: use `PcapReader` by default, because a capture you haven't opened yet could be any size. Use `rdpcap` only when you know the file is small *and* you need random access (`pkts[1]`) or several passes. I did not measure memory in this unit. The claim that a huge file can exhaust RAM follows from how `rdpcap` is built, not from a test I ran.

#### Why guard instead of `try/except` everywhere

You could wrap every access in `try: ... except Exception: pass`. I ran that version on the fixture and it prints the same two lines as the guarded loop. The difference is what it hides:

- A bare `except` catches *every* error, not only "layer missing." A typo like `pkt[UDP].sprot` would be silently skipped for every packet, and you would see an empty result that looks like "no UDP traffic."
- The guard states your intent in one line ("only handle packets that have UDP"). A reader can see which packets you chose to skip.

The rule: guard what you expect to be missing, and let anything else crash loudly. A crash is information. A swallowed error is missing data you won't know to look for.

#### Worked example: the guarded loop on the synthetic fixture

```mermaid
flowchart TD
    A[PcapReader yields next packet] --> B{UDP in pkt?}
    B -- no --> C[skip, move to next packet]
    B -- yes --> D[read pkt UDP .sport]
    D --> E[print packet number and port]
    C --> A
    E --> A
```

**Step 1: Open the file as a stream.** `with PcapReader("demo.pcap") as r:` opens it and closes it automatically when the block ends. Rationale: the `with` block releases the file even if your code crashes partway.

**Step 2: Count as you go.** `enumerate(r, 1)` gives packet numbers starting at 1, matching the Frame numbers Wireshark and `tshark` show. Rationale: the numbers let you cross-check against `tshark` later.

**Step 3: Guard before access.** `if UDP not in pkt: continue` skips non-UDP packets. Rationale: the access on the next line is now safe by construction.

**Step 4: Keep two counters.** `total` counts all packets, `udp` counts the ones you handled. Rationale: if `total` is much bigger than `udp`, you know how many packets you skipped. A guard that silently skips everything would otherwise look like success.

```python
# good.py  -- base: Ubuntu 24.04 sandbox, scapy 2.8.0 (pip). On Debian 12/Kali: python3-scapy, record your version.
from scapy.all import PcapReader, UDP
total = udp = 0
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        total += 1
        if UDP not in pkt:
            continue
        udp += 1
        print(i, pkt[UDP].sport)
print("total", total, "udp", udp)
```

**Observed output (synthetic fixture):**

```
1 40001
5 40002
total 5 udp 2
```

Packets 2, 3 and 4 (ARP, ICMP, TCP) were skipped, and the counters say so: 5 total, 2 handled.

**Alternatives rejected:**

| Alternative | Why rejected |
| --- | --- |
| `rdpcap` + `for pkt in pkts` | Loads everything first. Fine here (5 packets), but you can't know the size of an unseen capture. |
| `try/except IndexError` per packet | Works, but hides typos and states no intent. Acceptable only if you also count what you swallowed. |
| `try/except Exception: pass` | Silently hides real bugs. Rejected. |
| Only `tshark -Y udp -T fields -e udp.srcport` | Correct and fast for one field, but you can't branch into custom decoding. The next unit, ch07.it03, builds on having the packets as Python objects. |

**Your run on the real artifact:** repeat on the ch06.it01 pcap. Record `total`, `udp`, and the first three printed ports. For a cross-check, `tshark -r <file> -Y udp -T fields -e udp.srcport | wc -l` should equal your `udp` count. I did not run `tshark` in the sandbox (not installed), so that agreement is for you to confirm. If the counts differ, find out why before trusting either number.

---

### Faded Example

Same fixture, a slightly bigger job. Fill in the three blanks (`___`) so the loop prints the source port *and* destination port for each UDP packet, then reports how many packets it skipped.

```python
from scapy.all import PcapReader, UDP
skipped = 0
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        if ___ :              # blank 1: the guard
            skipped += 1
            ___               # blank 2: move on to the next packet
        print(i, pkt[UDP].sport, ___)   # blank 3: the destination port
print("skipped", skipped)
```

> [!question] Fill the blanks  
> What goes in each blank, and what should the fixture print?

> [!check]- Answer & Why
>
> - **Blank 1:** `UDP not in pkt`. The guard is written as the *negative* case so the skip branch comes first and the rest of the loop stays unindented.
> - **Blank 2:** `continue`. Without it, execution falls through to the `print` line, which raises the same `IndexError` you started with. The counter would increment and then the script would crash anyway. This is the most common slip.
> - **Blank 3:** `pkt[UDP].dport`. `sport` is the sender's port and `dport` the receiver's.
>
> On the fixture the loop handles packets 1 and 5 and skips three, so the last line is `skipped 3`. This follows from the observed `total 5 udp 2` above (5 minus 2). I did not run this exact variant, so check that your own output ends with `skipped 3`. If it doesn't, you have a bug in the guard or the counter placement.

---

### Boundary Conditions & Failure Modes

**1. The layer exists in the capture but not in Scapy's view of it (truncation).** Some captures cut each packet to a fixed number of bytes (the *snaplen*, so captured length is smaller than original length). I simulated this by cutting the bytes of fixture packet 1 (71 bytes, a UDP DNS query) at different lengths and re-parsing:

| Bytes kept | Layers Scapy built | `UDP in pkt` |
| --- | --- | --- |
| 71 (full) | Ether, IP, UDP, DNS | `True` |
| 40 | Ether, IP, Raw | `False` |
| 36 | Ether, IP, Raw | `False` |
| 30 | Ether, Raw | `False` |

At 40 bytes the UDP header (8 bytes) is only partly present, so Scapy gave up on UDP and treated the leftover as raw bytes. `pkt[UDP]` then raised `IndexError`, exactly like the ARP case. **Implication:** "no UDP layer" can mean "this is not a UDP packet" *or* "this is a UDP packet that was cut short." The `total`/`udp` counters won't tell you which. If the guard skips more than you expect, compare against `tshark` and check captured vs original length.

**2. A guarded layer can still have a missing deeper layer.** `UDP in pkt` being true does not mean `DNS in pkt` is true. Each deeper field needs its own guard (the 40-byte row shows UDP and DNS vanishing together). Guard at the level you access.

**3. `rdpcap` on an unseen big file.** Do not use it as the default. It builds every packet up front, so a large capture can make the script slow or kill it. Use `PcapReader`. (Not measured here; this follows from the design.)

**4. Counting only what you handled.** A loop with a guard and no skip counter can print nothing and look like "no UDP found." Always print `total` and the handled count.

**Stop and re-triage if:** the script raises `IndexError` on packet 2 or 3, or `udp` is 0 on a capture you believe has UDP. In your lab the trigger is the third packet. Add the guard first, then compare counts with `tshark -Y udp`.

---

### Exit Check (Unassisted Problem & Transfer)

Close this unit and work from memory. **Timebox: 5 minutes** for part 1, 5 for part 2.

> [!question] Part 1: Unassisted problem  
> On the ch06.it01 pcap, write a Python script from scratch that:
>
> 1. reads the file as a stream (not loading it all),
> 2. prints the packet number and UDP destination port for every UDP packet,
> 3. prints `total` and `udp` counts at the end,
> 4. does not raise `IndexError` on any packet.
>
> Run it and record your two counts.

> [!check]- Answer & Why
>
> 
>
```python
from scapy.all import PcapReader, UDP
total = udp = 0
with PcapReader("ch06_it01.pcap") as r:   # use your real file name
    for i, pkt in enumerate(r, 1):
        total += 1
        if UDP not in pkt:
            continue
        udp += 1
        print(i, pkt[UDP].dport)
print("total", total, "udp", udp)
```
>
> Check yourself on four points. It uses `PcapReader`, not `rdpcap`. The guard comes *before* the access. `continue` prevents the fall-through. Both counters are printed. If `udp` differs from the line count of `tshark -r <file> -Y udp | wc -l`, investigate the truncation case in the boundary section before trusting either number. Your counts are yours to record; I can't supply them without the file.

> [!question] Part 2: Transfer to a new case  
> A ping (ICMP echo) can carry data. Using the same pattern, write a loop that prints the packet number and raw payload bytes of every ICMP packet that has a payload, skipping everything else. Which two things must you check before you touch the payload? (Hint: import `ICMP` and `Raw` from `scapy.all`; `Raw` is the layer Scapy uses for leftover bytes.)

> [!check]- Answer & Why
>
> 
>
```python
from scapy.all import PcapReader, ICMP, Raw
with PcapReader("demo.pcap") as r:
    for i, pkt in enumerate(r, 1):
        if ICMP not in pkt or Raw not in pkt:
            continue
        print(i, bytes(pkt[Raw].load))
```
>
> You must check *both* layers: ICMP (is this a ping at all) and Raw (does it carry data). An ICMP packet with no payload has no `Raw` layer, so `pkt[Raw]` would raise `IndexError` there. This is the same failure with a different layer. [Inference] On the fixture this should print exactly one line, for packet 3, because the other packets are not ICMP. I built that packet with an 8-byte payload but did not run this exact loop, so confirm it prints one line. The principle carries to the DNS and header-field channels you saw earlier: guard each layer you will read.

---

### Retention Anchors

**Decision triggers**

- You see `IndexError: Layer [X] not found` → the packet has no layer X. Add `if X not in pkt: continue` *before* the access, and don't reach for `try/except`.
- A capture of unknown size → `PcapReader`. `rdpcap` is for small files you need to index or loop over repeatedly.
- Your guard skips more than expected → suspect truncated packets (captured length below original length) and compare with `tshark`.

**Invariants**

- `UDP in pkt` returns `True`/`False` and never raises. `pkt[UDP]` raises when the layer is missing.
- Every deeper layer needs its own guard. UDP present does not imply DNS present.
- Print `total` and the handled count. Two numbers catch a guard that silently skips everything.

**Common error traps**

- Writing the guard but forgetting `continue`, so the crash happens on the very next line.
- `except Exception: pass` hiding a typo as "no data."
- Trusting your own output without a second number from `tshark -Y ... | wc -l`.
- Treating the synthetic fixture's output as if it were your lab pcap's. Record your own.

**Next:** ch07.it03 takes these packet objects and reassembles a stream in code.
