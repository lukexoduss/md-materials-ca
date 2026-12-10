---
deck: Tech::CA-CTF::ctf_05_network_traffic_analysis
tags: [weave, ch06]
status: draft
---

<!-- anki-mod: 1796868372 -->
<!-- anki-hash: 77546bceeb -->
<!-- anki-id: 1796868372817 -->
<!-- status: approved -->
Q: [Ch06 / Header-field covert channels] Once a pcap's payload turns out to be a decoy, what is the next measurable step?  
A: Count distinct values per header field.  
Extra: Whichever field varies where the protocol normally keeps it constant becomes the candidate carrier.
---
<!-- anki-mod: 1796868372 -->
<!-- anki-hash: 07545073cd -->
<!-- anki-id: 1796868372940 -->
<!-- status: approved -->
Q: [Ch06 / Header-field covert channels] Why is "this field varies" only suspicious relative to a baseline?  
A: The anomaly is defined against what the protocol normally holds constant. Without that baseline, variation is just noise.  
Extra: This is why you count distinct values per field before choosing a carrier.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: 61acd2c2e4 -->
<!-- anki-id: 1796868373065 -->
<!-- status: approved -->
Q: [Ch06 / Header-field covert channels] Why must you order candidate values by `frame.number` before mapping them to ASCII?  
A: Capture order is the only message order a sender can control, so a different order scrambles the decoded text.  
Extra: Sort first, map second, then validate the format.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: 48eccc82f1 -->
<!-- anki-id: 1796868373187 -->
<!-- status: approved -->
Q: [Ch06 / Header-field covert channels] A varying field maps to non-printable bytes. What do you do?  
A: Treat the mapping as failed and move to another field.  
Extra: The mapping must be proven, not assumed. A candidate field is only a hypothesis until it yields printable output.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: 6f439ac907 -->
<!-- anki-id: 1796868373314 -->
<!-- status: approved -->
Q: [Ch06 / Header-field covert channels] A flow has identical payloads and constant TTL, but its source port takes many distinct values. What is your plan?  
A: Treat the source port as the candidate carrier. Order by `frame.number`, map to ASCII, and check the flag format.  
Extra: Only the source port was verified for this chapter's pcap. The `tshark` commands are [Unverified] until you run them in your lab.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: 3db3bfa079 -->
<!-- anki-id: 1796868373447 -->
<!-- status: approved -->
Q: [Ch06 / ICMP payload channels] Why does a varying echo-request payload signal a covert channel?  
A: A normal ping tool repeats one fixed pattern, so a varying payload means someone is writing the data field.  
Extra: The fixed tool pattern is your baseline, and stack counting (`sort | uniq -c`) exposes departures from it.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: a17941d312 -->
<!-- anki-id: 1796868373566 -->
<!-- status: approved -->
Q: [Ch06 / ICMP payload channels] Why extract the message from echo requests (type 8) only?  
A: Replies (type 0) mirror the requests, so including them duplicates every chunk.  
Extra: In this capture all 10,115 replies mirrored their requests. That figure is [capture-specific], so don't assume it elsewhere.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: 9160704186 -->
<!-- anki-id: 1796868373708 -->
<!-- status: approved -->
Q: [Ch06 / ICMP payload channels] What disproves "ICMP carries no data"?  
A: `data.data` in echo packets can hold attacker-chosen bytes.  
Extra: This capture had 9,201 distinct payloads, a [capture-specific] figure. Identifier and sequence fields were checked and were not the carrier here.
---
<!-- anki-mod: 1796868373 -->
<!-- anki-hash: ad9503f62f -->
<!-- anki-id: 1796868373846 -->
<!-- status: approved -->
Q: [Ch06 / ICMP payload channels] In this capture, why does each payload show a repeated 16-byte block?  
A: The sender fills 40 bytes from a short pattern, so the pattern repeats within each packet.  
Extra: The 16-byte size is specific to this capture, so re-measure `data.len` on any new pcap.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: fd62cc17fc -->
<!-- anki-id: 1796868374002 -->
<!-- status: approved -->
Q: [Ch06 / ICMP payload channels] ICMP payloads are identical across all packets. Where do you look next?  
A: Timing or packet sizes, so re-triage the channel.  
Extra: With no varying data, the payload can't carry the message. Count the distinct `data.len` values next.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: e1fa1787f1 -->
<!-- anki-id: 1796868374186 -->
<!-- status: approved -->
Q: [Ch06 / ICMP payload channels] Your payload slice won't parse into anything readable. What do you change first?  
A: The slice (offset or length), before the theory.  
Extra: A wrong extraction boundary looks identical to a wrong hypothesis, and it is cheaper to fix.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: 9e6105abe6 -->
<!-- anki-id: 1796868374330 -->
<!-- status: approved -->
Q: [Ch06 / DNS tunnelling] Why does DNS exfiltration produce many distinct subdomains under one parent domain?  
A: Resolvers cache answers, so each chunk needs a unique name to force a fresh query.  
Extra: Many distinct labels under one parent (the carrier domain) is the signature to count.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: c93ec7706b -->
<!-- anki-id: 1796868374474 -->
<!-- status: approved -->
Q: [Ch06 / DNS tunnelling] Why is "the host with the most queries is the channel" a failed heuristic?  
A: Volume alone doesn't separate tunnel traffic from busy legitimate traffic.  
Extra: Build a two-column table (queries vs. distinct labels per parent) to see the difference.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: 3001a4d5ef -->
<!-- anki-id: 1796868374622 -->
<!-- status: approved -->
Q: [Ch06 / DNS tunnelling] Why isolate by destination before decoding labels?  
A: Gibberish labels can sit under the carrier name too, so decoding everything mixes noise into the subset.  
Extra: Narrow to the destination (and rare record type), then decode that subset.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: f1425ae1ba -->
<!-- anki-id: 1796868374768 -->
<!-- status: approved -->
Q: [Ch06 / DNS tunnelling] Why does a rare record type such as TXT (16) or NULL (10) narrow the stream?  
A: A rare type stands out against baseline traffic, so it isolates candidate tunnel queries.  
Extra: Pair it with a rare destination to shrink the stream further.
---
<!-- anki-mod: 1796868374 -->
<!-- anki-hash: ecb8ca38e7 -->
<!-- anki-id: 1796868374898 -->
<!-- status: approved -->
Q: [Ch06 / DNS tunnelling] Why filter with `dns.flags.response == 0` when hunting exfiltration?  
A: It keeps only queries, which carry the outbound labels, and drops the replies.  
Extra: This matches the one-direction rule from ICMP: filter to one direction before reading the data.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: 9a12693147 -->
<!-- anki-id: 1796868375018 -->
<!-- status: approved -->
Q: [Ch06 / DNS tunnelling] A tool tunnel (e.g. iodine) yields labels that decode to junk. Does that rule out a channel?  
A: No. Tool tunnels may compress or authenticate their payload, so no readable plaintext is expected.  
Extra: Judge by the structure (unique labels, rare type, rare destination), not only by readability.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: fa3a0caee6 -->
<!-- anki-id: 1796868375143 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] Why classify a blob by alphabet and length before decoding?  
A: A decoder accepting input doesn't prove the input was that encoding. Classifying first makes the output check meaningful.  
Extra: Illegal characters (spaces, braces) rule out base64 immediately, at the cost of one `tr`.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: b4761bdda9 -->
<!-- anki-id: 1796868375289 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] A blob is capitals plus digits 2–7 with length a multiple of 8. Base32 or base64?  
A: Base32.  
Extra: Base64 is mixed case with `+`, `/`, and `=` padding, in multiples of 4. Hex is even length with hex digits only.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: dd52584319 -->
<!-- anki-id: 1796868375412 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] Why does applying ROT13 twice return the original text?  
A: Each pass shifts letters by 13, and two shifts total 26, a full alphabet cycle.  
Extra: Digits and punctuation are untouched. `Gur` becomes `The`, and `tr 'A-Za-z' 'N-ZA-Mn-za-m'` does it in the lab.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: 70f0e4e351 -->
<!-- anki-id: 1796868375540 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] ROT13 vs. base64: why can you still read a ROT13'd flag's structure?  
A: ROT13 preserves length, punctuation, and digits, so flag braces and underscores stay visible. Base64 rewrites everything into a new alphabet.  
Extra: Structure surviving in the ciphertext is a quick tell for a letter-shift cipher.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: b41f659d58 -->
<!-- anki-id: 1796868375660 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] Why can't you recognize single-byte XOR by alphabet the way you recognize base32 or base64?  
A: Output isn't confined to a text alphabet, and the length doesn't change, so neither test fingerprints it.  
Extra: Recognition has to come from scoring candidate keys against your goal instead.
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: 76d611517e -->
<!-- anki-id: 1796868375791 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] Why is "all output bytes printable" a weak score for single-byte XOR keys?  
A: Too many wrong keys pass it. In one test, 15 of 256 keys passed on a blob that wasn't XOR'd.  
Extra: Score for your goal (e.g. the flag format) instead. The 15-of-256 figure is [capture-specific].
---
<!-- anki-mod: 1796868375 -->
<!-- anki-hash: 6df9ea7f0f -->
<!-- anki-id: 1796868375920 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] After one decode succeeds, what is the loop for the next step?  
A: Classify the output again, then decode, and repeat until the result matches your goal.  
Extra: Layers stack. This chapter's real artifact had one ROT13 layer, and the nested-base64 example is a constructed drill.
---
<!-- anki-mod: 1796868376 -->
<!-- anki-hash: 00ddaca19e -->
<!-- anki-id: 1796868376039 -->
<!-- status: approved -->
Q: [Ch06 / Peeling encodings] You've peeled 3 layers and still have no printable output. What now?  
A: Re-triage. The blob may be encrypted, not encoded.  
Extra: Encodings are reversible without a secret, so repeated failure suggests there is a key you don't have.
---
<!-- anki-mod: 1796868376 -->
<!-- anki-hash: f69a893688 -->
<!-- anki-id: 1796868376164 -->
<!-- status: approved -->
Q: [Ch06 / Timed drill] A pcap is dominated by ICMP between two hosts. What two counts do you run first?  
A: The distinct `data.data` values and the distinct `ip.ttl` values.  
Extra: One protocol at ~100% means look inside it. A channel needs a value that varies, so count before decoding.
---
<!-- anki-mod: 1796868376 -->
<!-- anki-hash: 4d0674c8f7 -->
<!-- anki-id: 1796868376329 -->
<!-- status: approved -->
Q: [Ch06 / Timed drill] You see many unique subdomains under one parent domain. What is the sequence?  
A: Treat them as DNS labels, fingerprint the alphabet, then decode the isolated subset.  
Extra: Forgetting base32 padding and assuming a standard alphabet are the usual traps at the decode step.
---
<!-- anki-mod: 1796868376 -->
<!-- anki-hash: 4e8e4f41b1 -->
<!-- anki-id: 1796868376508 -->
<!-- status: approved -->
Q: [Ch06 / Timed drill] You're past minute 7 and haven't named an anomaly. What do you do?  
A: Stop decoding and re-triage by counting distinct values per field.  
Extra: The budget is about 5 minutes to find the stream and about 10 to decode, within a 15-minute timebox.
---
<!-- anki-mod: 1796868376 -->
<!-- anki-hash: 460b951d5e -->
<!-- anki-id: 1796868376656 -->
<!-- status: approved -->
Q: [Ch06 / Timed drill] Why validate output against the flag format before submitting?  
A: Decoders accept almost any input, so only a format match proves the pipeline worked.  
Extra: This is the same principle as proving the mapping rather than assuming it.
---
<!-- anki-mod: 1796868376 -->
<!-- anki-hash: 73fa760911 -->
<!-- anki-id: 1796868376796 -->
<!-- status: approved -->
Q: [Ch06 / Timed drill] Why hash the pcap first and keep it read-only?  
A: Hashing lets you show the evidence is unchanged, and read-only access stops an accidental edit from corrupting later runs.  
Extra: Every count and decode should be reproducible from the same hashed file.
