## Chapter 2 Synthesis: Filters Are the Speed: Display Filters, BPF, and Field Extraction

The four units form one loop. **Shrink** the evidence with the right language, **filter** with a prediction, **extract and count**, and **re-triage** when the result surprises you. The practice below mixes the units on purpose, so you have to decide which tool and which language fits before you apply it.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    H["Hash the pcap first - read-only evidence"] --> Q{"File large, scope known by address or port?"}
    Q -->|"yes"| B["BPF prefilter: host / port / tcp / udp / icmp - and / or / not"]
    Q -->|"no"| D
    B -->|"compiles to byte compares, so no protocol meaning"| S["Smaller copy written to a new file - original hash unchanged"]
    S --> D["Display filter: runs after dissection - slower but protocol-aware"]
    D --> P["Predict the count: count F + count not F = count all - and A-and-B is never more than A"]
    P -->|"count matches prediction"| X["Extract: -Y existence test, then -T fields -e real field name"]
    P -->|"0 hits twice, or count off prediction"| R["Re-triage: wrong language? wrong port or transport? wrong field name? Check tshark -G fields"]
    R --> D
    X --> C["Stack-count a low-cardinality field: sort, uniq -c, sort -n, head"]
    C -->|"flat counts after 20 min"| R
    C --> O["Decode the rare bucket from the unsorted copy - counting destroyed order"]
    O --> V["Validate the candidate against the flag format"]
    V -->|"flag split across packets"| N["Next chapter: joining packets"]
```

### Side-by-Side Discrimination Table

| Pair (A vs B) | Use A when | Use B when | Failure mode of mixing them up |
| --- | --- | --- | --- |
| **BPF capture filter** vs **display filter** | A: you need to shrink a big file by address or port (`host`, `port`, `tcp`/`udp`/`icmp`). | B: you need anything protocol-aware (`http.host`, `dns.qry.name`). | `ip.src == 1.2.3.4` in `tcpdump` is a syntax error. A BPF expression can't see application fields. A parse error means wrong language. |
| **`!(ip.addr == X)`** vs **`ip.addr != X`** | A: the request says "exclude X" or "any host other than X". | B: you only want packets where some address differs from X. | B keeps packets *from* X whenever the other side differs. A split-in-two filter and its negation stop being exact complements. |
| **`contains`** vs **`matches "(?i)…"`** | A: the string's exact case is known. | B: case may vary, or you only have the word. | `contains` is case-sensitive. A 0 here is a result about case, not about the file. |
| **Existence test** (bare field) vs **comparison** (`field == v`) | A: "has a cookie", "has a Host", or guarding `-e` so no blank bucket appears. | B: you know the value you want. | A comparison on an absent field is false, so its negation is true. Without the existence test you pull in packets that have no such field. |
| **`http.request and …`** vs **`frame contains "S"`** | A: you want requests only. | B: you want any packet whose bytes contain S, request or response. | Using `frame contains "S"` as a request search also hits responses. |
| **`-Y` filter** vs **`-e` extract** | `-Y` selects which packets. | `-e` chooses which field to print. | `-e` without a `-Y` existence test prints blank lines, and the blank bucket then dominates the counts. |
| **Stack-count** vs **keep editing the filter** | A: lots of one protocol and no stream stands out. Count a low-cardinality field. | B: only while each edit tests a specific hypothesis (about 5 minutes). | Re-editing the same filter past 5 minutes burns time. Flat counts after 20 minutes mean re-triage, not more counting. |
| **`-e tcp.payload`** vs **`-e data`** | A: a real, verified field name. | B: never as a guess. | A guessed name returns nothing or errors. Verify with `tshark -G fields | awk -F'\t' '$3=="name"'`. |

### Interleaved Practice Set

> [!question] **Problem 1: The filter that won't exclude**  
> A 900-packet capture contains ARP, DNS, and HTTP traffic. You want everything *not* involving `10.0.0.5`, so you run `ip.addr != 10.0.0.5` and still see packets sent by `10.0.0.5`.  
> (a) Why do they survive? (b) Write the correct filter. (c) A teammate says it "will also return the ARP packets." Is that a bug in the filter? (d) If `!(ip.addr == 10.0.0.5)` returns 612 packets, what must `ip.addr == 10.0.0.5` return?

> [!check]- Answer & Why  
> (a) `ip.addr` matches the source *or* the destination. A packet from `10.0.0.5` to `10.0.0.9` has a destination that differs from `10.0.0.5`, so the `!=` comparison is true for it. It is the "`ip.addr != X` as exclude X" trap.  
> (b) `!(ip.addr == 10.0.0.5)`. This is the unambiguous form of "exclude X", whatever the tool version.  
> (c) No, it is the invariant working as designed. ARP has no `ip.addr` field, an absent field makes every comparison false, and negating a false comparison gives true. If you only want IP traffic, bound it with `ip and !(ip.addr == 10.0.0.5)`.  
> (d) 288. A filter and its negation split the packets exactly in two: 900 − 612 = 288. Predicting this before running it is the check that catches a wrong filter.

> [!question] **Problem 2: Four gigabytes, one host**  
> You get a 4 GB capture. The task says only `192.168.1.20` matters and that it spoke plain HTTP on port 80. One of its requests carries an unusual `User-Agent`.  
> (a) Name the first three steps, with the tool and language for each. (b) Your prefilter produces an empty file. What do you suspect first? (c) Why does the extraction include a `-Y` test?

> [!check]- Answer & Why  
> (a) 1) Hash the original pcap, because it is read-only evidence. 2) Shrink it with BPF, since the scope is by address and port and BPF is fast on a large file: `tcpdump -r big.pcap -w small.pcap 'host 192.168.1.20 and tcp port 80'`. The original's hash does not change, because filtering writes a copy. 3) Switch to the display-filter language for the protocol-aware part: `tshark -n -r small.pcap -Y 'http.user_agent' -T fields -e http.user_agent | sort | uniq -c | sort -n | head`. The rare user agents sit at the *top* of `sort -n` output, which is what `head` shows.  
> (b) A wrong port or transport assumption (for example, the service actually runs on 8080). An empty prefilter is not "no traffic".  
> (c) The existence test keeps packets without a `User-Agent` out of the output. Without it you get a blank bucket, and the blank bucket would be the biggest line in the count.

> [!question] **Problem 3: Predict, then judge**  
> The goal is "HTTP requests to any host other than `intranet.local` containing `admin`". On a fresh capture you run `http.request` (140 hits) and `http.request and !(http.host == "intranet.local")` (52 hits). Then you run `http.request and !(http.host == "intranet.local") and frame contains "admin"` and get 37 hits.  
> (a) Is 37 consistent with your predictions? (b) What does the 52 include that surprises people? (c) What could the 37 be missing, and how do you fix it?

> [!check]- Answer & Why  
> (a) Yes. `A and B` can never have more hits than `A`, and 37 ≤ 52 ≤ 140. If you had seen 60, the filter or your reading of it would be wrong.  
> (b) Requests with no `Host` header at all (for example, HTTP/1.0 clients). The field is absent, so `http.host == "intranet.local"` is false and its negation is true. If you need only requests that *have* a host, add the bare existence test `http.host`.  
> (c) Case variants such as `Admin` or `ADMIN`, because `contains` is case-sensitive. Use `frame matches "(?i)admin"`, or better, aim at the field you care about, such as `http.request.uri matches "(?i)admin"`. Bounding with `http.request` already protects you from the response-hit problem of `frame contains` on its own.

> [!question] **Problem 4: Two zeros and a flat table**  
> In a small capture, `frame contains "flag{"` returns 0. Your second attempt with slightly different quoting also returns 0. You then stack-count `ip.dst` and every count is 1 or 2.  
> (a) What does the "twice" rule tell you to do now? (b) Give a sensible order for the next three moves. (c) Once a candidate string appears, what must you do before submitting it?

> [!check]- Answer & Why  
> (a) Stop editing the same filter. Two unpredicted zeros mean something about the assumption is wrong. For a filter that uses a field name, check it with `tshark -G fields | awk -F'\t' '$3=="name"'`. For a string match, suspect spacing or encoding before suspecting an empty file.  
> (b) 1) Count all packets, then widen with `tcp.len > 0` to confirm there is any payload at all. 2) Pick a different low-cardinality field (a request path, a query name, a frame length) rather than one with a unique value per packet, since `ip.dst` was flat. 3) Decode the rare bucket from the *unsorted* copy, because counting destroyed the order. Keep the 20-minute timebox and re-triage if the counts stay flat.  
> (c) Validate it against the flag format. Having got packets back does not mean the answer is right.

### Novel Transfer Challenge

> [!question] **The odd ping**  
> A 1.5 GB gateway capture is mostly ICMP echo traffic between a handful of hosts. The task says a single echo request carries the flag in its payload. You have never worked with ICMP payloads in this course. Nothing stands out when you scroll.  
> Lay out your plan using only what this chapter taught: which tool and language at each step, what you predict before running, what you stack-count, how you extract the payload, and what tells you to stop and re-triage.

> [!check]- Answer & Why
>
> 1. **Hash first.** The pcap is evidence and stays read-only.
> 2. **BPF to shrink.** The scope is a transport, so use capture-filter language: `tcpdump -r big.pcap -w icmp.pcap 'icmp'`. Note `icmp` matches IPv4 ICMP only. If the result is empty, suspect the transport assumption (try `icmp6`) before suspecting no traffic. `icmp.type` is *not* BPF; it is a display-filter field.
> 3. **Display filter, with a prediction.** Switch languages and select the requests: `icmp.type == 8`. Predict from two simpler counts: `count(icmp.type == 8) + count(!(icmp.type == 8)) = count(all)`. The negation includes the echo replies, which are valid packets that simply aren't type 8. If the total doesn't add up, stop and re-triage.
> 4. **Stack-count a low-cardinality field.** With lots of one protocol and no stream standing out, count something like frame length: `tshark -n -r icmp.pcap -Y 'icmp.type == 8' -T fields -e frame.len | sort | uniq -c | sort -n | head`. The `-Y` test avoids a blank bucket. The rare length sits at the top of `sort -n` output, so the odd echo request is a bucket with a count of 1.
> 5. **Extract from the unsorted copy.** Counting destroyed order, so filter again with `icmp.type == 8 and frame.len == N` (N from the rare bucket) and print the payload with a real field name. Don't guess `-e data`. Confirm the name with the `-G fields` lookup first (the ICMP payload field is expected to be `data.data`, but verify).
> 6. **Validate** the decoded candidate against the flag format before submitting.
> 7. **Re-triage triggers.** A parse error means you are in the wrong language. An empty prefilter means a wrong transport or address assumption. Flat counts after 20 minutes mean pick a different field. If the payload turns out to be only a fragment, the flag is split across packets, and that needs the next chapter's technique rather than more filtering.
>
> **Why it works:** every step maps to a unit. BPF handles the size problem without needing protocol knowledge, the display filter handles the protocol-aware selection, the prediction guards against false confidence, and stack-counting finds the outlier without a filter hypothesis.
