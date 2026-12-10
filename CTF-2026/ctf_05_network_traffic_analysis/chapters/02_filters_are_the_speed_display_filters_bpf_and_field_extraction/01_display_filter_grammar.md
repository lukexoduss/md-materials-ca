## Display filter grammar

### Advance Organizer

**Goal.** Write a display filter that selects exactly the packets you mean, and predict how many packets it will select before you run it. The target question for this unit: *"Show me HTTP requests to any host other than X whose address contains a given string."*

**Refresher (ch01.it02).** A frame is nested header bytes (Ethernet, then IP, then TCP, then HTTP). Every field you can filter on is a named slice of those bytes, so `ip.addr` is a slice of the IP header and `http.host` is text from the HTTP header.

**Words you need.**

| Term | Meaning here |
| --- | --- |
| **Display filter** | A one-line condition. Packets that satisfy it stay visible. Packets that do not are hidden but not deleted. |
| **Field** | A named slice of a packet, such as `ip.addr` or `http.host`. |
| **Hit** | A packet that satisfies the filter. |
| **Operator** | A symbol or word between pieces of a filter, such as `==`, `and`, or `contains`. |
| **Literal** | A value you type into the filter. Text literals go in double quotes: `"www.example.com"`. |

**When to use this.** You have a capture and a question that Find Packet (Ctrl+F) answers once, but you need a *repeatable* answer: one you can rerun on another file, count, or put in a script. Find Packet is rejected because it jumps to one match, gives no count, and cannot be saved or scripted. A filter is text, so you can version it and rerun it.

**Timebox for a novice: 25 minutes.** **Stop and re-triage if** a filter returns 0 packets twice and you did not predict zero. Stop editing the expression and check the field name with `tshark -G fields | grep` (shown below).

**Lab (Debian or Kali).**

```bash
# Base image: Debian 12 or current Kali (rolling)
sudo apt update && sudo apt install -y tshark wireshark-common
tshark --version | head -1     # record this line; behaviour below depends on the major version
```

**Artifact.** `http.cap`, a small public sample capture from the Wireshark wiki "Sample Captures" page. Download it and treat it as read-only evidence: hash it first.

> [!warning] Authoring status  
> This unit was written without a lab run, so no tool output is pasted. Every "Record" cell below is yours to fill in from your own terminal. A unit that invented numbers would teach you to trust fabricated evidence. Anything version-dependent is flagged `[Unverified]`, meaning run it and look.

---

### Entry Prediction

> [!question] Entry Prediction  
> This is a thought experiment, not tool output. A packet has source `192.0.2.1` and destination `192.0.2.99` (documentation-reserved addresses). You want to hide everything involving `192.0.2.1`.
>
> Will `ip.addr != 192.0.2.1` hide this packet? Will `!(ip.addr == 192.0.2.1)` hide it?
>
> Commit to an answer for each before opening the box.
>
> > [!check]- Answer & Why  
> > `ip.addr` is a field that matches *either* the source or the destination address, so a packet has two values for it.
> >
> > **Older Wireshark (3.x), by the classic reading.** `!=` meant "some value differs from X". The destination `192.0.2.99` differs, so the packet **still shows**. That is the trap: the filter does not exclude X. `!(ip.addr == 192.0.2.1)` means "it is not true that any address equals X". The source equals X, so the packet is **hidden**. This is the working form.
> >
> > **Newer Wireshark (4.x).** The 4.0 release notes changed `!=` to mean the same as `!(… == …)`, so both forms hide it. `[Unverified for your build]`: you will test this in Step 4 below.
> >
> > Takeaway: **`!(field == X)` means the same thing on every version.** Use it, and never rely on a bare `!=` for fields that can hold two values.

---

### Conceptual Why + Worked Example

#### Why the grammar looks like this

A display filter is a tiny sentence made of three layers. Learn the layers and you can build any filter from parts.

```mermaid
flowchart LR
  F["Field name
(slice of header bytes)
http.host"] --> T{"One test per field"}
  T -->|"exists?"| E["http.host"]
  T -->|"compare"| C["http.host == &quot;x&quot;"]
  T -->|"string search"| S["http.request.uri contains &quot;gif&quot;"]
  E --> B["Boolean glue: and / or / not ( )"]
  C --> B
  S --> B
  B --> R["Whole filter = true or false per packet"]
```

1. **Tests.** There are three kinds of test on a field.
   - *Existence*: just the field name, such as `http.cookie`. It is true if the packet has that field at all, whatever its value.
   - *Comparison*: `==`, `!=`, `>`, `<`, `>=`, `<=`, true if the value matches.
   - *String operators*: `contains` (literal substring, **case-sensitive**) and `matches` (a regular expression, which is a mini pattern language).
2. **Boolean glue.** `and` (`&&`), `or` (`||`), `not` (`!`), plus parentheses. Each test is true or false for a given packet. `and` binds tighter than `or`, so write parentheses rather than memorising precedence.
3. **One verdict per packet.** The whole expression is true or false for each packet.

#### Existence versus value

`http.cookie` and `http.cookie == "a=b"` are different questions. The first asks *"does this request carry a Cookie header?"* and the second asks *"is the value exactly this?"*. A field that is **absent** makes every comparison on it false. That is why "requests without a Host header" cannot be written as `http.host != "x"`. You must test existence and negate: `http.request and not http.host`.

#### Worked example: *HTTP requests to any host other than X whose URI contains S*

**Why this decomposes.** For any filter F, every packet is in F or in `!(F)`, never both, never neither. So `count(F) + count(!(F)) = count(all)`. That identity is how you predict counts instead of guessing.

**Step 0: Hash and orient (read-only evidence).**

```bash
sha256sum http.cap          # Record: ______ (first 16 hex chars)
capinfos -c http.cap        # Record packet count: ______
```

**Step 1: Count all HTTP requests.** `http.request` is an existence test: it is true on requests only, not responses. Counting lines is a quick way to count hits.

```bash
tshark -r http.cap -Y 'http.request' | wc -l     # Record N_req = ______
```

**Step 2: Discover X from the evidence, do not assume it.** `-V` prints the full dissection of each match (ground truth, as in ch01).

```bash
tshark -r http.cap -Y 'http.request' -V | grep -a 'Host:'
# Record each distinct Host value: ______ , ______
```

Pick the host that appears on the most requests as **X**. You will reuse the exact spelling.

**Step 3: Check the field name before trusting it.** This is the re-triage move from the Advance Organizer.

```bash
tshark -G fields | awk -F'\t' '$1==''F'' && $3=="http.host"'
# Record: the line should list http.host with type FT_STRING   __________
```

Lines starting with `F` are fields. The third tab-separated column is the name you type in a filter. If this prints nothing, your field name is wrong. Fix that before editing the expression.

**Step 4: Split requests by host (the partition identity).** Test the misconception directly.

```bash
tshark -r http.cap -Y 'http.request and http.host == "X"'       | wc -l   # n_X     = ____
tshark -r http.cap -Y 'http.request and !(http.host == "X")'    | wc -l   # n_other = ____
tshark -r http.cap -Y 'http.request and http.host != "X"'       | wc -l   # n_ne    = ____
```

*Prediction before you run:* `n_X + n_other` must equal `N_req`. Any packet missing a Host header lands in `n_other` (absent field, so the comparison is false, so the `!( )` is true). If `n_ne` differs from `n_other`, your `!=` follows the old "any value differs" rule or hits an absent-Host edge case. Write the reason beside the number.

**Step 5: Choose S from the evidence.**

```bash
tshark -r http.cap -Y 'http.request and !(http.host == "X")'
```

Read the Info column of the lines this prints. Pick a short, lowercase substring that appears in *some* of those lines but not all (say, a word from the path). Call it **S**. **Predict by eye** how many of those lines contain S: ______.

**Step 6: Add the string test, then run.**

```bash
tshark -r http.cap -Y 'http.request and !(http.host == "X") and http.request.uri contains "S"' | wc -l
# Record n_hit = ______   (must satisfy 1 <= n_hit <= n_other if S was chosen as above)
```

**Step 7: Prove `contains` is case-sensitive (the second misconception).** Uppercase S, or lowercase it if S had capitals:

```bash
tshark -r http.cap -Y 'http.request and http.request.uri contains "S_IN_UPPERCASE"' | wc -l
# Predict ______ (expect 0 unless that casing really appears). Record: ______
```

A zero here is a *predicted* zero with a known cause, so it does not trigger re-triage. If you want case-insensitive search, use a regex with an explicit flag: `http.request.uri matches "(?i)s"`.

**Decision record.**

| Alternative | Rejected because |
| --- | --- |
| Find Packet | One-off, no count, not scriptable |
| `frame contains "S"` | Searches *all* bytes, including responses and Referer text, so it over-counts |
| `http.host != "X"` | Meaning of `!=` on multi-valued fields differs by version, and a missing Host is skipped |

---

### Faded Example

Same capture, same X and S. You fill in the two blanks. **Task:** requests to host X whose URI does *not* contain S.

```bash
tshark -r http.cap -Y 'http.request and http.host == "X" and ____(http.request.uri ____ "S")' | wc -l
```

> [!question] Fill the two blanks, then predict
>
> 1. Which word goes in each blank?
> 2. Using your Step 4 and Step 6 records, predict the count if every S-containing request were to X. Then predict it if every one were to another host.
>
> > [!check]- Answer & Why
> >
> > 1. `not` (or `!`) and `contains`: `http.request and http.host == "X" and not (http.request.uri contains "S")`. The parentheses wrap the *whole* string test so the `not` negates the test, not just the field.
> > 2. Requests to X split into "contains S" and "does not contain S", so `n_X = hits_X + answer`. If all S-requests went to another host, then `hits_X = 0` and the answer equals `n_X`. If all went to X, the answer is `n_X - n_hit`. Your own records decide which case you are in.
> >
> > Why this works: `http.request.uri` exists on every request, so negating the string test is safe. If you negated a field that can be *absent*, you would also capture the packets where it is missing.

---

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| Count is 0 and a red error appears | Syntax error (typo, unquoted string, missing closing quote). In scripts `| wc -l` hides the failure | Run once without `| wc -l`, or check the exit status `$?` |
| Count is 0, no error | Wrong field name, or the field is absent in these packets | `tshark -G fields | awk ...` as in Step 3 |
| `!= X` still shows X | Old "any value differs" reading on a field with two values | Use `!(field == X)` |
| `contains "Gif"` misses `gif` | `contains` is case-sensitive | Match the casing, or use `matches "(?i)gif"` |
| Regex `\.gif` matches nothing | Backslashes in a filter string are escape characters | Double them: `matches "\\.gif$"` |
| `tcp.port contains "80"` errors | `contains` needs a text or bytes field, not a number | Use `tcp.port == 80` |
| `a or b and c` selects the wrong packets | `and` binds tighter than `or` | Add parentheses: `(a or b) and c` |
| Shell eats your quotes | Filter contains `"` inside an unquoted argument | Single quotes outside, double inside: `-Y '… == "x"'` |

**When the procedure breaks completely.** If the data you want is encrypted (TLS), `http.*` fields never exist, and no filter can create them. Switch to what is visible: addresses, ports, and `dns.qry.name`.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem 1 (unassisted, ~8 min)  
> On `http.cap`, write one filter for: *HTTP requests to any host other than X whose URI ends in `.gif`, `.png`, or `.jpg`.* Before running it, write down which two counts you will compare to sanity-check the result. Then run and record.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > http.request and !(http.host == "X") and http.request.uri matches "\\.(gif|png|jpg)$"
> > ```
> >
> > The `\\.` is a literal dot, `( | | )` is "any of these", and `$` anchors to the end, so `.gif?x=1` does not match. Sanity check: `n_hit` must be at most `n_other` from Step 4, and at most the count of `http.request.uri contains "."`. If you got 0, first check whether *any* such URI exists by eye before editing the regex. A predicted zero is not a failure.

> [!question] Problem 2 (transfer, ~6 min)  
> New question, same capture: *list HTTP **responses** whose status code is not 200, and DNS queries whose name contains `"ethereal"`.* Write both filters. Which of the two needs an existence guard, and why?
>
> > [!check]- Answer & Why
> >
> > - `http.response and !(http.response.code == 200)`
> > - `dns.qry.name contains "ethereal"`
> >
> > The first needs the guard `http.response and`. Without it, `!(http.response.code == 200)` is true for *every packet that has no status code* (all requests, all DNS, all handshake packets), so you would get a huge, meaningless list. Negating a test on a field that is often absent selects "everything missing the field" plus your intended packets. The second needs no guard because `contains` is false on packets without the field, and nothing is negated. (If you rerun it on a different capture, remember case: `"Ethereal"` would not match.)

---

### Retention Anchors

**Decision triggers**

| You see | Do this |
| --- | --- |
| "any host *other than* X" | `!(http.host == "X")`, plus `http.request and` to bound it |
| "has a cookie / has a Host" | Existence test: bare field name |
| "contains this word" | `contains` (case-sensitive), or `matches "(?i)…"` |
| Zero hits, unpredicted, **twice** | Stop. `tshark -G fields | awk -F'\t' '$3=="name"'` |
| You need a number | Predict first with `count(F) + count(!F) = count(all)` |

**Invariants**

- A filter and its negation split the packets exactly in two.
- `A and B` can never have more hits than `A`.
- An absent field makes every comparison false, so negating it makes it true.

**Error traps**

- ✗ `ip.addr != X` as "exclude X" (use `!(ip.addr == X)`).
- ✗ `contains` as case-insensitive.
- ✗ `frame contains "S"` as a request search (it also hits responses).
- ✗ Reading a 0 as "no traffic" before checking syntax and the field name.

**Chapter drill (timed, from memory, then check).** Close this page. In 5 minutes, write the filter for *"HTTP requests to any host other than X containing S"* on a fresh capture, and predict its count from two simpler counts before running it.

Next: ch02.it02 introduces BPF capture filters, which are a different language from the one you just learned.
