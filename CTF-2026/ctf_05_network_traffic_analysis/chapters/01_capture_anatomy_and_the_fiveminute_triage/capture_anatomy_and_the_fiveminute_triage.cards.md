---
deck: Tech::CA-CTF::ctf_05_network_traffic_analysis
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868349 -->
<!-- anki-hash: 949b521c69 -->
<!-- anki-id: 1796868349164 -->
<!-- status: approved -->
Q: [Ch01 / pcap vs pcapng] Without trusting the file extension, how do you tell a pcapng file from a classic pcap?  
A: Check the first four bytes. pcapng starts with `0a0d0d0a`, the magic of its first block, while pcap starts with its own global-header magic.  
Extra: A pcapng is a sequence of typed blocks, not a pcap with a new name, so a pcap-only parser fails the magic check by design.
---
<!-- anki-mod: 1796868349 -->
<!-- anki-hash: 73951d4edd -->
<!-- anki-id: 1796868349328 -->
<!-- status: approved -->
Q: [Ch01 / pcap vs pcapng] Why does converting a pcapng to a classic pcap risk losing analyst comments with no error message?  
A: Classic pcap has no block type for comments, so the converter drops them and nothing signals the loss.  
Extra: This is why "pcap and pcapng are interchangeable" is false: the formats store different information.
---
<!-- anki-mod: 1796868349 -->
<!-- anki-hash: a614adf4bc -->
<!-- anki-id: 1796868349476 -->
<!-- status: approved -->
Q: [Ch01 / pcap vs pcapng] Where do link type and snaplen live in pcap, and where in pcapng?  
A: In pcap they are set once in the global header, so they apply to the whole file. In pcapng they belong to each interface block.  
Extra: A multi-interface pcapng can mix link types, so check the interface before assuming the offsets from one packet apply to all.
---
<!-- anki-mod: 1796868349 -->
<!-- anki-hash: 4ee638c4ea -->
<!-- anki-id: 1796868349659 -->
<!-- status: approved -->
Q: [Ch01 / snaplen and truncation] Why is `caplen < origlen` the honest evidence that a packet was truncated?  
A: The capture records it per packet: `caplen` is the bytes saved and `origlen` is the bytes that were on the wire, so a gap is a direct record of cut bytes.  
Extra: The header snaplen only states a ceiling, not whether packets reached it.
---
<!-- anki-mod: 1796868349 -->
<!-- anki-hash: 4249acb71c -->
<!-- anki-id: 1796868349829 -->
<!-- status: approved -->
Q: [Ch01 / snaplen and truncation] How does snaplen truncation break later stream reassembly?  
A: Cut payload bytes are missing from the file, so a reassembler sees gaps in each TCP stream and cannot rebuild the application data.  
Extra: Reassembly cannot invent bytes that were never saved, so the damage is permanent for that file.
---
<!-- anki-mod: 1796868349 -->
<!-- anki-hash: 03eb52da71 -->
<!-- anki-id: 1796868349986 -->
<!-- status: approved -->
Q: [Ch01 / snaplen and truncation] Packets are truncated, so why can you still use their sizes for statistics?  
A: `origlen` is preserved in every record and reports the true wire size regardless of how much was saved.  
Extra: Volume and size-distribution work stays valid on a truncated capture. Only byte content is damaged.
---
<!-- anki-mod: 1796868350 -->
<!-- anki-hash: 43248c9c50 -->
<!-- anki-id: 1796868350126 -->
<!-- status: approved -->
Q: [Ch01 / snaplen and truncation] A capture's average packet is 328 bytes, but no `caplen` exceeds 100. What do you conclude and do?  
A: Infer a snaplen of about 100 that cut most packets, then stop payload work and re-triage using headers and sizes only.  
Extra: An average above the maximum stored length is only possible because `origlen` outruns `caplen`, so "every packet is full" is false.
---
<!-- anki-mod: 1796868350 -->
<!-- anki-hash: 4aa186edfb -->
<!-- anki-id: 1796868350283 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] Why can't you hardcode the TCP payload start at a fixed byte offset?  
A: Header lengths vary: the IP header's IHL and the TCP header's data offset each change where the next layer begins.  
Extra: Each layer's position depends on the previous layer's bytes, so you must read them in order.
---
<!-- anki-mod: 1796868350 -->
<!-- anki-hash: 16ec040e97 -->
<!-- anki-id: 1796868350454 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] Given a frame starting at offset 0 with Ethernet II and no VLAN, where does the TCP header start?  
A: At `14 + IHL×4`, where IHL is the low nibble of byte 14.  
Extra: IHL counts 32-bit words, so a value of 5 means 20 bytes. Larger values mean IP options are present.
---
<!-- anki-mod: 1796868350 -->
<!-- anki-hash: 9d2e40d9f9 -->
<!-- anki-id: 1796868350630 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] How do you find where the TCP payload begins?  
A: Take the TCP start (`14 + IHL×4`) and add `data offset × 4`, where data offset is the high nibble of TCP byte 12.  
Extra: Data offset also counts 32-bit words, and TCP options push the payload later.
---
<!-- anki-mod: 1796868350 -->
<!-- anki-hash: 23085e4ba0 -->
<!-- anki-id: 1796868350777 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] Why mark the payload end using `ip.len` instead of the frame length?  
A: The frame can carry bytes beyond the IP datagram, such as Ethernet padding, so the datagram ends at `14 + ip.len`.  
Extra: Counting padding as payload gives you wrong lengths and junk trailing bytes.
---
<!-- anki-mod: 1796868350 -->
<!-- anki-hash: df17f8aab3 -->
<!-- anki-id: 1796868350930 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] The IP total-length bytes are `01 48`. What is `ip.len`, and what mistake does the wrong byte order produce?  
A: `0x0148`, which is 328, because network fields are big-endian. Reading it little-endian gives `0x4801`, which is 18433.  
Extra: An absurdly large length is a clue that you decoded in the wrong byte order.
---
<!-- anki-mod: 1796868351 -->
<!-- anki-hash: 9ade6c81f3 -->
<!-- anki-id: 1796868351075 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] An IP header's first byte is `0x45`. What do the two nibbles tell you?  
A: The high nibble 4 is the IP version, and the low nibble 5 is the IHL, meaning a 20-byte header with no options.  
Extra: If the low nibble is above 5, your TCP offset shifts and your fixed-offset script is wrong.
---
<!-- anki-mod: 1796868351 -->
<!-- anki-hash: 7723216e66 -->
<!-- anki-id: 1796868351230 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] The Protocol column says HTTP, but you doubt it. What is your evidence hierarchy?  
A: The column is a dissector's guess, while bytes at computed offsets are evidence. Use `tshark -r f -c 1 -V -x` to find the field and check the raw bytes.  
Extra: Dissectors guess from ports and heuristics, so they can mislabel traffic on unusual ports.
---
<!-- anki-mod: 1796868351 -->
<!-- anki-hash: d5e1dd3395 -->
<!-- anki-id: 1796868351428 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] A frame carries an 802.1Q VLAN tag. How does that break a fixed-offset parser?  
A: The tag adds 4 bytes, so the Ethernet type moves and IP starts at offset 18 rather than 14, and every later offset shifts with it.  
Extra: A parser that assumes 14 bytes reads the tag as IP data. Any VLAN tag, IP option, or non-Ethernet link type means you stop and re-triage.
---
<!-- anki-mod: 1796868351 -->
<!-- anki-hash: 933d4062fb -->
<!-- anki-id: 1796868351605 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] How do you tell that a packet's payload byte count is only partial?  
A: If the captured length is less than `14 + ip.len`, the snaplen cut the payload.  
Extra: The headers are intact, so your offset math still works, but the payload is incomplete.
---
<!-- anki-mod: 1796868351 -->
<!-- anki-hash: 6223ce3fa4 -->
<!-- anki-id: 1796868351756 -->
<!-- status: approved -->
Q: [Ch01 / frame as nested headers] Why use `tshark -V -x` before writing a parser script?  
A: It shows the dissector's field names beside the raw hex, so you learn which byte range each field covers and have ground truth to test the script against.  
Extra: Use the tool to find the field, then write a script only when you need to repeat the work.
---
<!-- anki-mod: 1796868351 -->
<!-- anki-hash: 72641d11f8 -->
<!-- anki-id: 1796868351924 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] Why start with protocol hierarchy rather than jumping to the largest conversation?  
A: Hierarchy shows what protocols are present, including unnamed `data`, and tells you which conversations deserve a look. Byte counts only rank volume.  
Extra: "The largest conversation is the interesting one" is an error trap, because bytes rank volume, not oddness.
---
<!-- anki-mod: 1796868352 -->
<!-- anki-hash: 97d142a840 -->
<!-- anki-id: 1796868352078 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] A `data` line appears under `tcp` or `udp` in the protocol hierarchy. What does it mean and what do you do next?  
A: There is a payload the tool could not name, so find its conversation in the conversations table.  
Extra: Each indented line is a subset of the one above, so you can trace which transport carries the unnamed bytes.
---
<!-- anki-mod: 1796868352 -->
<!-- anki-hash: 8ff1be186e -->
<!-- anki-id: 1796868352242 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] A statistics table lists a server address and port. Why can't you claim the hostname from it?  
A: Statistics tables show shape, not content, and a hostname never appears in them.  
Extra: If you cannot name the column a claim came from, you do not know it yet.
---
<!-- anki-mod: 1796868352 -->
<!-- anki-hash: ad02519167 -->
<!-- anki-id: 1796868352418 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] What is the difference between an endpoint and a conversation, and why does the port matter for TCP?  
A: An endpoint is one address (and port), while a conversation is a pair of endpoints. A TCP conversation includes both ports, so the same two hosts can have many distinct conversations.  
Extra: Counting by address alone merges separate sessions into one.
---
<!-- anki-mod: 1796868352 -->
<!-- anki-hash: dbf713c0a1 -->
<!-- anki-id: 1796868352552 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] A conversation runs on port 443 from an internal host to an outside address. Is it TLS?  
A: Not proven, because a port number is only a convention and the Protocol column is only a guess.  
Extra: Confirm by checking the bytes, such as a TLS record header at the payload start.
---
<!-- anki-mod: 1796868352 -->
<!-- anki-hash: d267fdf25b -->
<!-- anki-id: 1796868352755 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] An internal host talks to an outside address on a non-well-known port. How should triage treat it?  
A: Mark it as a candidate conversation, then check its volume and its place in the hierarchy before spending byte-level time.  
Extra: This rule picks out a candidate, not a verdict. It is the first lead, not the conclusion.
---
<!-- anki-mod: 1796868352 -->
<!-- anki-hash: dcebd2de15 -->
<!-- anki-id: 1796868352910 -->
<!-- status: approved -->
Q: [Ch01 / three-table triage] Over 90% of bytes sit in one TLS conversation and nothing else looks odd. What do you do?  
A: Stop the triage and hand off to ch05.  
Extra: Payload bytes are encrypted, so byte-level triage has nothing more to give; the question moves to ch05.
---
<!-- anki-mod: 1796868353 -->
<!-- anki-hash: 2fdc761b67 -->
<!-- anki-id: 1796868353058 -->
<!-- status: approved -->
Q: [Ch01 / timed triage drill] Why run `capinfos` right after hashing, before the three tables?  
A: It reports file type, link type, packet count, duration, and packet-size limit, which tells you whether payload-level work is even viable.  
Extra: A small packet-size limit warns of truncation before you waste time reading payloads.
---
<!-- anki-mod: 1796868353 -->
<!-- anki-hash: b070682c9a -->
<!-- anki-id: 1796868353209 -->
<!-- status: approved -->
Q: [Ch01 / timed triage drill] Why hash the pcap before touching it, and keep it read-only?  
A: The pcap is evidence, and a hash taken first proves later that your analysis did not alter it.  
Extra: Hashing first means any later change to the file can be detected.
---
<!-- anki-mod: 1796868353 -->
<!-- anki-hash: 8cc8be9863 -->
<!-- anki-id: 1796868353352 -->
<!-- status: approved -->
Q: [Ch01 / timed triage drill] What must the one-line triage sentence contain to be finished?  
A: An address and port pair, plus a falsifier, meaning the observation that would show the verdict is wrong.  
Extra: A verdict without an address and port or a falsifier cannot be checked, so it is only a guess.
---
<!-- anki-mod: 1796868353 -->
<!-- anki-hash: 0472d1c5c4 -->
<!-- anki-id: 1796868353502 -->
<!-- status: approved -->
Q: [Ch01 / timed triage drill] What goes wrong if you run a tshark statistics command without `-q`?  
A: tshark also prints every packet line, which buries the statistics table.  
Extra: `-q` suppresses per-packet output, so only the table is printed.
---
<!-- anki-mod: 1796868353 -->
<!-- anki-hash: d5fe4b9962 -->
<!-- anki-id: 1796868353653 -->
<!-- status: approved -->
Q: [Ch01 / timed triage drill] You have been on one suspicious row since minute 3 with no candidate. What should you do?  
A: Stop chasing it, write down what you ruled out, and move on with the remaining tables.  
Extra: The drill is time-boxed to about 5 minutes, and an unlogged dead end leaves you with no sentence to hand over.
---
<!-- anki-mod: 1796868353 -->
<!-- anki-hash: 1078883104 -->
<!-- anki-id: 1796868353801 -->
<!-- status: approved -->
Q: [Ch01 / timed triage drill] Why is skipping the UDP conversations table a mistake?  
A: A TCP-only pass misses traffic carried over UDP, so a candidate conversation could be left unseen.  
Extra: Run both the TCP and UDP conversation tables before writing your sentence.
