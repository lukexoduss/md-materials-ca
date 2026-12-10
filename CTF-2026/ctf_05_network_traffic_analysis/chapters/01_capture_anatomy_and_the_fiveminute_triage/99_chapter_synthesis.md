## Chapter 1 Synthesis: Capture Anatomy and the Five-Minute Triage

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    subgraph U1["Unit 1: What the file records"]
        A["File format: pcap or pcapng"] --> B["Link type and snaplen - per file in pcap, per interface in pcapng"]
        B --> C["Per record: timestamp, caplen, origlen"]
        C --> D{"caplen smaller than origlen on most packets?"}
        D -- "yes" --> E["Payloads truncated: later reassembly breaks"]
        D -- "no" --> F["Payload bytes are complete"]
    end

    subgraph U2["Unit 2: One frame as nested headers"]
        G["Frame offset 0, link type confirmed Ethernet"] --> H["eth.type gives IP start"]
        H --> I["IHL gives TCP start"]
        I --> J["Data offset gives payload start"]
        J --> K["ip.len gives payload end"]
        L["VLAN tag, IP options, non-Ethernet link type"] -. "moves offsets" .-> H
    end

    subgraph U3U4["Units 3 and 4: Triage at scale and under a clock"]
        M["Hash the pcap, keep it read-only"] --> N["capinfos"]
        N --> O["Table 1: protocol hierarchy"]
        O --> P["Table 2: conversations - TCP and UDP"]
        P --> Q["Table 3: endpoints"]
        Q --> R["One sentence: address and port pair plus a falsifier"]
    end

    C --> N
    E --> S["Stop payload work, re-triage"]
    S --> N
    P --> T{"Which stream deserves a byte-level look?"}
    T --> G
    K --> V["Payload byte count - partial if caplen is under 14 plus ip.len"]
    E --> V
    L --> S
    R --> W["Falsifier tells you what byte-level check to run next"]
    W --> G
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you confuse them | Tell that you've mixed them up |
| --- | --- | --- | --- | --- |
| **pcap vs pcapng** | pcap: you need the simple layout of a 24-byte global header, then 16-byte record headers plus `caplen` bytes. One link type and one `snaplen` cover the whole file. | pcapng: the file has typed blocks, one interface block per interface, and comments. Link type and `snaplen` are per interface. | Treating them as interchangeable loses the comment with no error. Running a classic-pcap script on a pcapng fails the magic check. | The first four bytes are `0a0d0d0a`, not a pcap magic, whatever the filename says. |
| **`caplen` vs `origlen`** | `caplen`: how many bytes are actually in the file for this packet. This is what bounds payload work. | `origlen`: how long the packet was on the wire. It survives truncation, so sizes stay usable. | Assuming "every packet is full" and building payload conclusions on cut bytes. | `caplen < origlen` on most packets, or a 100-byte inferred limit against a 328-byte average. |
| **Protocol column vs bytes at offsets** | Protocol column: a quick first guess from the dissector. | Bytes at computed offsets: evidence. Use `-V` to find the field, `-x` to check the bytes, and a script to repeat it. | Trusting a label the dissector guessed. | You can't point to the byte range that supports the claim. |
| **Header-length fields vs fixed offsets** | IHL and TCP data offset: compute where each layer starts from the bytes. | Fixed offsets (14, 34, 54): only after you have confirmed Ethernet, no VLAN, and no IP options. | Reading payload from the wrong byte, silently. | Payload looks like garbage, or starts inside the TCP header. |
| **Protocol hierarchy vs conversations vs endpoints** | Hierarchy: the shape of the protocols, and where an unnamed `data` line sits under `tcp` or `udp`. | Conversations: who talked to whom (address plus port for TCP) and how much. Endpoints: which single hosts dominate or appear only once. | Looking for a hostname, URL or flag in a table. These tables show shape, not content. | You claim a fact and can't name the column it came from. |
| **Bytes ranking vs oddness** | Bytes ranking: finds the heavy conversations. | Oddness: finds the candidate. Look for a non-well-known port from an internal host to an outside address, or an unnamed `data` line. | Spending the five minutes on the biggest conversation. | One big TLS stream eats the clock while a small odd UDP flow goes unread. |
| **Port as convention vs protocol as fact** | Port: a hint about what to expect. | Bytes in the payload, or the hierarchy line: what is actually there. | Declaring "this is DNS" or "this is HTTP" from a port number. | No byte-level check backs the label. |
| **Stopping rule vs rabbit hole** | "More than 90% of bytes in one TLS conversation and nothing else odd" means go to ch05. | No candidate by minute 5 means write down what you ruled out. | Chasing one row past minute 3, or skipping the UDP table. | Minute 4 and you have no sentence yet. |

### Interleaved Practice Set

> [!question] **Problem 1: The clean-looking capture**  
> A classic pcap has `snaplen` 96 and a link type of Ethernet. `capinfos` shows an average packet size of about 90 bytes. Table 1 shows `eth > ip > tcp > http`, and your teammate asks you to run a regex for URLs across the payloads. Table 2 shows one internal host with a few thousand short connections to a single outside address. What do you do first, and what can you still trust?

> [!check]- Answer & Why  
> Check `caplen` against `origlen` before any payload work. A 96-byte `snaplen` leaves headers but very little payload: Ethernet plus IP plus TCP use about 54 bytes if there are no options, VLAN tag or IP options. Whatever sits past that is cut, and truncated payloads break later reassembly.
>
> If `caplen < origlen` on most packets, follow your trigger sentence: stop payload work and re-triage.
>
> The tables stay usable because headers survived and `origlen` is still stored. Conversations, endpoints and byte volumes are still sound. A URL regex is not: it would only find the first few dozen payload bytes, and "no match" would prove nothing.
>
> Also remember that the "http" label is the dissector's guess. A port or protocol label is not evidence of content.

> [!question] **Problem 2: Reading one frame at the byte level**  
> From a classic pcap, `tshark -r f -c 1 -V -x` shows `eth.type` = `0x0800`. The first IP byte is `0x46`. The byte at TCP offset 12 is `0x80`. `ip.len` = 300 and the record's `caplen` is 200. (a) Where does the TCP header start? (b) Where does the payload start and end? (c) How much payload is actually in the file? (d) Why might a script that hard-codes "payload starts at byte 54" give wrong output here?

> [!check]- Answer & Why  
> (a) `eth.type` says IPv4, so IP starts at frame offset 14. IHL is the low nibble of `0x46`, which is 6, so the IP header is 6 x 4 = 24 bytes (it has options). TCP starts at 14 + 24 = **38**.
>
> (b) Data offset is the high nibble of `0x80`, which is 8, so the TCP header is 8 x 4 = 32 bytes. The payload starts at 38 + 32 = **70**. It ends at 14 + `ip.len` = **314**, so the full payload is 244 bytes (300 - 24 - 32).
>
> (c) `caplen` is 200, which is less than 314. The capture holds only bytes 70 to 199, which is **130 of 244 payload bytes**. The `snaplen` cut the rest, so any payload byte count is partial.
>
> (d) Hard-coding 54 assumes a 20-byte IP header and a 20-byte TCP header. Here, IP options and TCP options move every later layer. The script would start reading inside the TCP header. Each layer's position depends on the previous layer's bytes, so compute from IHL and data offset, or stop and re-triage if the frame is unusual.

> [!question] **Problem 3: Triage under the clock**  
> You are given an unseen capture and have five minutes. Table 1 shows `eth > ip > tcp > tls` carrying 88% of bytes, plus a small `udp > data` line. Table 2 (TCP) shows one internal-to-outside TLS conversation as the clear byte leader. Table 2 (UDP) shows `10.20.0.15:51822 → 203.0.113.9:7777`, small but regular, with no name attached. It is minute 3. What is your next step, and what does a finished verdict look like?

> [!check]- Answer & Why  
> The `data` line under `udp` means there is a payload the tool cannot name, and the UDP conversation to a non-well-known port from an internal host to an outside address is the candidate. The big TLS conversation ranks volume, not oddness, and "more than 90% of bytes in one TLS conversation with nothing else odd" is the stop rule. Here something else is odd, so do not stop and hand it off to ch05.
>
> Do not chase one row past minute 3, and do not skip the UDP table, which is where this candidate appeared.
>
> A finished verdict names an address and port pair and a falsifier. For example: "`10.20.0.15:51822` to `203.0.113.9:7777` over UDP is the candidate. It would be ruled out if the payload bytes of a few frames show a known protocol or no repeated structure." A verdict with neither is not finished.
>
> Hash the file first and keep it read-only. The pcap is evidence.

> [!question] **Problem 4: The file that wouldn't parse**  
> A colleague sends `capture.pcap`. Your frame-offset script exits with a magic-number error. `xxd` shows the file starts with `0a0d0d0a`. They also say they added a comment to the file. What is going on, and what is the safe way to proceed?

> [!check]- Answer & Why  
> The filename is a hint, not evidence. `0a0d0d0a` is the pcapng block-type magic, so this is pcapng with typed blocks, not a renamed pcap. Your script handles classic pcap only, so the magic check failing is by design.
>
> Hash the original first and keep it read-only. Do not rename it. The triage tools (`capinfos`, the three tables) read both formats, so start there.
>
> Converting to classic pcap is possible but lossy: the comment is dropped with no error. If you need the byte-level view, work on a converted copy and keep the original as evidence. Remember that link type and `snaplen` are per interface in pcapng. A classic-pcap script assumes one for the whole file, so check each interface.

### Novel Transfer Challenge

> [!question] **A two-interface capture**  
> A laptop captured on two interfaces at once and saved one pcapng file. `capinfos` reports two interface blocks. Interface 0 is Ethernet with a large `snaplen`. Interface 1 is a different link type with a `snaplen` of 128. The file-level average packet size is 140 bytes, and your teammate says "the average is small, so these are all tiny control packets." Table 1 shows an unnamed `data` line under `udp`. You have five minutes. Plan your triage: what do you check, which of your tools and claims break, and what verdict would you write?

> [!check]- Answer & Why  
> **1. Do not trust the file-level average.** A mix of two interfaces hides two different stories. Check `caplen` against `origlen` per interface. A small average can come from a 128-byte `snaplen` on interface 1 cutting packets, not from packets being small. "Every packet is full" and "every packet is tiny" are both claims you cannot make from one number. Only `caplen < origlen` is honest evidence of truncation.
>
> **2. Know which tools break.** Link type is per interface in pcapng, so the offset script's "Ethernet, frame starts at 0, IP at 14" assumption holds only for interface 0, and the script fails the magic check anyway because it handles classic pcap only. A different link type on interface 1 moves offsets, so stop and re-triage rather than compute from IHL.
>
> **3. Triage as usual.** Hash the file and keep it read-only. Run `capinfos`, then protocol hierarchy, conversations (TCP and UDP) and endpoints. Headers and `origlen` survive truncation, so the tables remain usable for volume and shape. They still never show content such as hostnames or URLs.
>
> **4. Chase oddness, not size.** The `data` line under `udp` means the tool cannot name a payload. Find its conversation in the UDP table, looking for a non-well-known port from an internal host to an outside address.
>
> **5. Write a finished sentence.** Name the address and port pair and a falsifier, for example: "Candidate is `<internal>:<port>` to `<external>:<port>` over UDP, seen on interface 0. It would be ruled out if its payload shows a known protocol, and any claim about interface 1 payloads is withheld because `caplen < origlen` there."
>
> The trigger sentence still applies per interface: if `caplen < origlen` on most packets, stop payload work for that interface and re-triage.
