---
deck: Tech::CA-CTF::ctf_05_network_traffic_analysis
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868353 -->
<!-- anki-hash: 6c7859de3f -->
<!-- anki-id: 1796868353962 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Why) Why does `!(http.host == "X")` alone also match DNS and ARP packets?  
A: Those packets have no `http.host` field, so the comparison is false, and negating a false comparison gives true.  
Extra: An absent field makes every comparison false, so any negated test matches all packets without the field. This is why you bound it with `http.request and`.
---
<!-- anki-mod: 1796868354 -->
<!-- anki-hash: ea347fa606 -->
<!-- anki-id: 1796868354149 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Contrast) To exclude traffic involving host X, which is the safe form: `ip.addr != X` or `!(ip.addr == X)`?  
A: `!(ip.addr == X)`.  
Extra: `ip.addr` exists twice per packet (src and dst), so `!=` can pass on the *other* address and still let X's packets through. The negated `==` is a true exclusion.
---
<!-- anki-mod: 1796868354 -->
<!-- anki-hash: 5a4170ae8a -->
<!-- anki-id: 1796868354340 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Transfer) The task says "find requests that carry a cookie". Write the filter.  
A: `http.cookie` (a bare field name, or `http.request and http.cookie` to bound it to requests).  
Extra: A bare field name is an existence test and needs no value. `http.cookie != ""` is the wrong habit.
---
<!-- anki-mod: 1796868354 -->
<!-- anki-hash: d9229d42f2 -->
<!-- anki-id: 1796868354494 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Contrast) How do you search for the word "admin" in a field regardless of case?  
A: `matches "(?i)admin"`, because `contains` is case-sensitive.  
Extra: Using `contains "admin"` silently misses "Admin" and "ADMIN", and the result is a believable zero.
---
<!-- anki-mod: 1796868354 -->
<!-- anki-hash: 58c5353548 -->
<!-- anki-id: 1796868354653 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Boundary) Why is `frame contains "S"` a poor way to find *requests* containing S?  
A: It matches any frame containing S, so responses, and non-HTTP packets too, are hits.  
Extra: Restrict with `http.request and ...` or a request-specific field, and the filter then says what you mean.
---
<!-- anki-mod: 1796868354 -->
<!-- anki-hash: bb2cbd8f5c -->
<!-- anki-id: 1796868354785 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Causal) A filter and its negation, `F` and `!F`, are run on the same capture. Why must their hit counts sum to the total packet count?  
A: Every packet either satisfies F or does not, so the two sets partition the capture exactly.  
Extra: This is what makes `count(F) + count(!F) = count(all)` a free sanity check on your syntax.
---
<!-- anki-mod: 1796868354 -->
<!-- anki-hash: 6b2431c24d -->
<!-- anki-id: 1796868354918 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Causal) Why can `A and B` never return more packets than `A`?  
A: `and` only narrows. Every packet that matches both also matches A.  
Extra: If `A and B` returns more than `A`, suspect a typo, a missing parenthesis around an `or`, or a different file.
---
<!-- anki-mod: 1796868355 -->
<!-- anki-hash: f48ce7ba62 -->
<!-- anki-id: 1796868355081 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Transfer) Predict, before running it, the count for "HTTP requests to any host other than X containing S". Let R = `http.request and frame contains "S"`. How?  
A: `count(R) − count(R and http.host == "X")`.  
Extra: Because a filter and its negation partition the set, the negated filter must equal the remainder. If the actual run disagrees with the prediction, your syntax or field is wrong.
---
<!-- anki-mod: 1796868355 -->
<!-- anki-hash: 2432c2da66 -->
<!-- anki-id: 1796868355222 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Decision) A filter returns 0 hits twice in a row and you did not predict that. What's your next move?  
A: Stop editing and verify the field name: `tshark -G fields | awk -F'\t' '$3=="name"'`.  
Extra: Repeated unpredicted zeros usually mean a misspelled or nonexistent field, not an empty capture. Check syntax and field name before concluding there was no traffic.
---
<!-- anki-mod: 1796868355 -->
<!-- anki-hash: 748253ea6a -->
<!-- anki-id: 1796868355351 -->
<!-- status: approved -->
Q: [Ch02 / Display filter grammar] (Boundary) Why is "0 hits" not evidence of "no such traffic"?  
A: A zero can come from bad syntax, a wrong field name, a case mismatch, or a wrong assumption about the protocol.  
Extra: Only after the filter is shown to be valid (for example by a prediction that matched on a simpler variant) does a 0 carry information.
---
<!-- anki-mod: 1796868355 -->
<!-- anki-hash: cc703659db -->
<!-- anki-id: 1796868355570 -->
<!-- status: approved -->
Q: [Ch02 / BPF capture filters] (Contrast) You type `ip.src == 1.2.3.4` into tcpdump and get a syntax error. Why?  
A: That's display-filter syntax, and tcpdump takes BPF, a different language. The BPF equivalent is `host 1.2.3.4`.  
Extra: A parse error means you're in the wrong language, not that your logic is wrong.
---
<!-- anki-mod: 1796868355 -->
<!-- anki-hash: b19b6da8ab -->
<!-- anki-id: 1796868355717 -->
<!-- status: approved -->
Q: [Ch02 / BPF capture filters] (Causal) Why can't BPF express `http.host == "example.com"`?  
A: BPF compiles to byte-offset comparisons and has no notion of protocol meaning.  
Extra: Anything application-level needs a dissector, so use a display filter.
---
<!-- anki-mod: 1796868355 -->
<!-- anki-hash: e53f2f7b85 -->
<!-- anki-id: 1796868355857 -->
<!-- status: approved -->
Q: [Ch02 / BPF capture filters] (Causal) Why is a display filter slower than a BPF filter over a big file?  
A: A display filter runs after dissection, so every packet must be fully parsed first. BPF discards by raw bytes before that cost.  
Extra: The trade is speed for protocol awareness.
---
<!-- anki-mod: 1796868356 -->
<!-- anki-hash: 7d5485a0ee -->
<!-- anki-id: 1796868356016 -->
<!-- status: approved -->
Q: [Ch02 / BPF capture filters] (Decision) You have a multi-GB pcap and only care about one host on one port. BPF or display filter first?  
A: BPF, for example `host H and port P`, written to a smaller file.  
Extra: Shrink by address or port with BPF, then use display filters on the small file for protocol-aware work.
---
<!-- anki-mod: 1796868356 -->
<!-- anki-hash: db0d100cf1 -->
<!-- anki-id: 1796868356283 -->
<!-- status: approved -->
Q: [Ch02 / BPF capture filters] (Boundary) After you filter a pcap into a new file, what happens to the original's hash?  
A: It doesn't change, because filtering writes a subset to a new file and never edits the original.  
Extra: This is why you hash first and treat the original as read-only evidence.
---
<!-- anki-mod: 1796868356 -->
<!-- anki-hash: 7713c10174 -->
<!-- anki-id: 1796868356495 -->
<!-- status: approved -->
Q: [Ch02 / BPF capture filters] (Transfer) A BPF prefilter like `tcp and port 8080` returns an empty file. What do you re-triage?  
A: The assumed port or transport. The service may be on another port or on UDP.  
Extra: An empty prefilter means the assumption was wrong, not that the capture is empty. Widen first, for example to `host H`.
---
<!-- anki-mod: 1796868356 -->
<!-- anki-hash: faeb110e90 -->
<!-- anki-id: 1796868356616 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Decision) You face a lot of one protocol and no single stream stands out. What technique?  
A: Stack-count a low-cardinality field: extract it with `-T fields -e`, then `sort | uniq -c | sort -n`.  
Extra: The rare values at the end of the distribution are often the planted or anomalous ones.
---
<!-- anki-mod: 1796868356 -->
<!-- anki-hash: 8d9efa57d7 -->
<!-- anki-id: 1796868356743 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Causal) Why must you `sort` before `uniq -c`?  
A: `uniq` only collapses *adjacent* duplicates, so unsorted input gives fragmented, wrong counts.  
Extra: The full pipeline is `tshark -n -r F -Y 'field' -T fields -e field | sort | uniq -c | sort -n | head`.
---
<!-- anki-mod: 1796868356 -->
<!-- anki-hash: 89e872d47f -->
<!-- anki-id: 1796868356880 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Contrast) In the output of `sort -n`, where do the rare values appear, and which command shows them?  
A: At the top of the output, so use `head`, not `tail`.  
Extra: "Tail of the distribution" is statistical language, not the `tail` command. Ascending numeric sort puts the smallest counts first.
---
<!-- anki-mod: 1796868357 -->
<!-- anki-hash: 3d057d3aae -->
<!-- anki-id: 1796868357051 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Causal) Why do you decode a suspicious value from the unsorted copy, not from the counted output?  
A: Counting and sorting destroy packet order, and order often matters for reassembling a payload.  
Extra: Use the counts to find *which* value is odd, then go back to the original file in capture order.
---
<!-- anki-mod: 1796868357 -->
<!-- anki-hash: cfae549037 -->
<!-- anki-id: 1796868357232 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Error trap) Your stack count has a large blank bucket at the top. What caused it and what's the fix?  
A: You used `-e field` without a `-Y` existence test, so packets lacking the field emit empty lines. Add `-Y 'field'`.  
Extra: Every packet is printed by default, and a missing field prints as blank.
---
<!-- anki-mod: 1796868357 -->
<!-- anki-hash: 09ee610403 -->
<!-- anki-id: 1796868357400 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Boundary) Why is "the most common value is the interesting one" a trap in stack counting?  
A: Common values are usually normal baseline, and the anomaly is typically rare.  
Extra: This is the frequency assumption. Look at the low end of the sorted counts as well as the top.
---
<!-- anki-mod: 1796868357 -->
<!-- anki-hash: 51420920bd -->
<!-- anki-id: 1796868357549 -->
<!-- status: approved -->
Q: [Ch02 / Stack-counting pipelines] (Decision) Stack counts come back flat after 20 minutes. What now?  
A: Re-triage: pick a different field, protocol, or hypothesis rather than keep tuning this one.  
Extra: Flat counts mean no field here separates signal from noise, so a timebox keeps you from sinking time.
---
<!-- anki-mod: 1796868357 -->
<!-- anki-hash: b0b16d3f8e -->
<!-- anki-id: 1796868357740 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Decision) A small pcap has unknown content. What's your first filter and how do you widen it?  
A: Count all packets first, then widen with `tcp.len > 0` to see only packets that carry payload.  
Extra: This strips handshakes and ACKs, which are noise when you're hunting content.
---
<!-- anki-mod: 1796868357 -->
<!-- anki-hash: a3f6670865 -->
<!-- anki-id: 1796868357903 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Error trap) An exact `contains "flag{..."` search returns 0 on a file you believe holds the flag. What do you suspect first?  
A: Spacing or encoding in the payload, not an empty file.  
Extra: Grepping for the flag prefix doesn't always work, because the data may be split with whitespace, encoded, or otherwise transformed.
---
<!-- anki-mod: 1796868358 -->
<!-- anki-hash: 37ccd1ae16 -->
<!-- anki-id: 1796868358064 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Error trap) Why is "my filter returned packets" not enough to trust the result?  
A: Returning packets only shows it matched something, so compare the count against your prediction.  
Extra: A filter can be valid and still select the wrong set. Only the matched prediction confirms intent.
---
<!-- anki-mod: 1796868358 -->
<!-- anki-hash: 3d3abf0c4e -->
<!-- anki-id: 1796868358243 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Contrast) For extracting payload bytes with tshark, why use `-e tcp.payload` rather than `-e data`?  
A: `tcp.payload` is a real field name for the TCP payload, and `data` isn't a reliable stand-in.  
Extra: When a field extraction comes back empty, check the name with `tshark -G fields`.
---
<!-- anki-mod: 1796868358 -->
<!-- anki-hash: 2d82e8783d -->
<!-- anki-id: 1796868358461 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Decision) You've been editing the same filter for over 5 minutes with no progress. What do you do?  
A: Switch to stack-counting a low-cardinality field.  
Extra: Tweaking is a sunk-cost loop, while counting gives new information about what's in the file.
---
<!-- anki-mod: 1796868358 -->
<!-- anki-hash: bf468dda36 -->
<!-- anki-id: 1796868358614 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Decision) Before submitting a candidate string from a capture, what do you do?  
A: Validate it against the known flag format.  
Extra: A string that matches the format has passed a cheap, independent check, while one that doesn't is probably decoy or partial.
---
<!-- anki-mod: 1796868358 -->
<!-- anki-hash: b6c387b406 -->
<!-- anki-id: 1796868358792 -->
<!-- status: approved -->
Q: [Ch02 / Timed drill] (Causal) Why can a display filter alone not recover a flag that's split across several packets?  
A: A filter evaluates one packet at a time, so no filter can see content spread across packets.  
Extra: The next chapter covers joining packets, for example by reassembling the stream.
