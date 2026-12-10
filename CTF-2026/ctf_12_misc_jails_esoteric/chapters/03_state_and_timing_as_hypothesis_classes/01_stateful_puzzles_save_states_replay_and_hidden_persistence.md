## Stateful Puzzles: Save States, Replay, and Hidden Persistence

### Advance Organizer

**Where this fits.** You can already build a *hypothesis set* (a short list of structural guesses about what a challenge is) and pick a *discriminating experiment* (one cheap action whose result rules some guesses out). Ch01.it03 gave you three behavioral dimensions: **state** (behavior depends on what happened before), **timing** (behavior depends on when or how long), and **semantics** (inputs mean something other than their surface form). This unit zooms in on **state** only.

**The problem it solves.** You send the same input twice and get different answers. A tempting conclusion is "this is random." Often it is not. The challenge is *remembering* something between your requests, and the answer depends on what you have already done.

**Three terms introduced here** (each defined at first use):

| Term | One-line meaning |
| --- | --- |
| **Persistent hidden state** | Information the challenge keeps between your interactions that you cannot see directly |
| **Replay / save-state probing** | Re-sending a recorded earlier interaction (or restoring an earlier saved piece of state) to see whether the same answer comes back |
| **State-reset test** | Deliberately wiping or withholding the state, then repeating one input to see whether the behavior changes |

**Scope and time.** Novice time budget for the whole unit: about 45 minutes, including the lab. Everything runs with `python3` and `curl`.

---

> [!question] Entry Prediction  
> A local web service answers `GET /counter`. You run `curl localhost:8099/counter` three times in a row, with the exact same command each time. Before reading on, commit to a prediction: will you see the same text three times, or something else? Then name **two different explanations** for any difference you predict.
>
> > [!check]- Answer & Why  
> > You will see `hit 1`, `hit 2`, `hit 3`: the same command, three different answers. Two explanations fit that alone: (a) the service uses randomness, or (b) the service remembers how many times it was called. The output has a pattern (it counts up by exactly one each time), and randomness rarely counts. But one observation cannot prove it, which is why the rest of the unit is about experiments that separate (a) from (b) cheaply.

---

### Intuition to Formalism (Concreteness Fading)

#### Step 1: Concrete (a real, retired challenge)

**Artifact:** picoCTF 2021 web challenge **"Cookies"** (author: madStacks). Its live server (`mercury.picoctf.net`) is retired, so I could not re-run it. Everything below about it is **[Verified]** only in the sense that several independent public writeups agree (e.g. ctftime writeups 26965 and 27377, plus two 2025 blog writeups). It is **not** something I observed myself.

What the writeups agree on:

- The page has one input box with placeholder text `snickerdoodle`.
- Typing a random string gives "not a valid cookie," and the browser's stored *cookie* is `name=-1`.
- Typing `snickerdoodle` changes the cookie to `name=0`.
- Editing the cookie to `name=1` shows "chocolate chip," and `name=18` reveals the flag.

> **Pre-training: what is a cookie?** A *cookie* is a small `name=value` note that a website asks your browser to store, and your browser then sends it back automatically on every later request in a header line `Cookie: name=0`. A *header* is a labeled line of metadata attached to a web request. The key idea for us: **the cookie is a piece of memory that lives on the client's side**, and the server's answer depends on it.

Notice what happened: your *current input* (the page you load) does not decide the output. An earlier interaction (typing `snickerdoodle`) left a note behind, and that note decides the output.

#### Step 2: Representational (what the memory looks like over time)

(svg_diagram) Each request reads and may rewrite a hidden memory, so the same request can return different answers.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 250" role="img" aria-labelledby="t1">  
<title id="t1">(svg_diagram) Three identical requests reading and updating a hidden counter</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="20" y="30" width="110" height="40" />  
<rect x="20" y="100" width="110" height="40" />  
<rect x="20" y="170" width="110" height="40" />  
<rect x="250" y="20" width="150" height="200" stroke-dasharray="6 4" />  
<rect x="270" y="60" width="110" height="30" />  
<rect x="270" y="105" width="110" height="30" />  
<rect x="270" y="150" width="110" height="30" />  
<rect x="500" y="30" width="110" height="40" />  
<rect x="500" y="100" width="110" height="40" />  
<rect x="500" y="170" width="110" height="40" />  
<line x1="130" y1="50" x2="270" y2="75" />  
<line x1="130" y1="120" x2="270" y2="120" />  
<line x1="130" y1="190" x2="270" y2="165" />  
<line x1="380" y1="75" x2="500" y2="50" />  
<line x1="380" y1="120" x2="500" y2="120" />  
<line x1="380" y1="165" x2="500" y2="190" />  
</g>  
<g fill="currentColor" font-family="monospace" font-size="13" text-anchor="middle">  
<text x="75" y="55">request #1</text>  
<text x="75" y="125">request #2</text>  
<text x="75" y="195">request #3</text>  
<text x="325" y="15">HIDDEN STATE</text>  
<text x="325" y="80">hits: 0 → 1</text>  
<text x="325" y="125">hits: 1 → 2</text>  
<text x="325" y="170">hits: 2 → 3</text>  
<text x="555" y="55">"hit 1"</text>  
<text x="555" y="125">"hit 2"</text>  
<text x="555" y="195">"hit 3"</text>  
</g>  
</svg>

The dashed box is the part you cannot see. The *same* request text on the left produces three different answers on the right because the box in the middle changed between them.

#### Step 3: Abstract invariant

> **Rule.** If output $= f(\text{input}, S)$ where $S$ is information kept between interactions, then two identical inputs can give different outputs whenever $S$ differs. To test for $S$, change *only* $S$ (reset it, withhold it, or restore an earlier copy) and hold the input fixed.

- **Persistent hidden state** is any such $S$ that survives from one interaction to the next and is not shown to you.
- **Replay / save-state probing** means you restore an earlier $S$ (or re-send a recorded interaction) and check whether the old output returns.
- **State-reset test** means you remove $S$ and check whether the behavior returns to a known baseline (the *known-good baseline* from your earlier triage checklist).

---

### Worked Example: the lab service, step by step

**Why a lab replica?** The original "Cookies" server is gone, and the rules for this manual require commands you can actually run. So I wrote a small stand-in service and ran every command below myself.

> **Label: [Verified: lab replica].** `lab_state.py` is **author-written for this unit**. It is *not* the source of any retired challenge. It imitates only the mechanism that the "Cookies" writeups describe (a number in a cookie selects what the page shows; index 18 is "special"). Its "SPECIAL" string is a placeholder, not a real flag.

**Environment actually used:** Ubuntu 24.04.5 LTS sandbox, Python 3.12.3, curl 8.5.0. **[Unverified on Debian/Kali]:** the script uses only the Python standard library and curl, so on Debian or Kali you would run `sudo apt-get install -y python3 curl` and the commands are identical, but your version numbers will differ.

Save as `lab_state.py`:

```python
# LAB REPLICA (author-written, NOT the original challenge source).
import json, os, random
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
STATE = "/tmp/lab_state.json"
NAMES = ["snickerdoodle"] + ["cookie%d" % i for i in range(1, 18)] + ["SPECIAL"]
def load():
    try: return json.load(open(STATE))
    except Exception: return {"hits": 0}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, body, cookie=None):
        self.send_response(200)
        if cookie is not None: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write((body + "\n").encode())
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/search":
            q = parse_qs(u.query).get("q", [""])[0]
            if q == "snickerdoodle": self.send("valid cookie", "name=0")
            else: self.send("not a valid cookie", "name=-1")
        elif u.path == "/check":
            c = self.headers.get("Cookie", "")
            v = dict(p.strip().split("=", 1) for p in c.split(";") if "=" in p).get("name", "-1")
            try: i = int(v)
            except ValueError: i = -1
            self.send("page: " + NAMES[i] if 0 <= i < len(NAMES) else "page: invalid")
        elif u.path == "/counter":
            s = load(); s["hits"] += 1; json.dump(s, open(STATE, "w"))
            self.send("hit %d" % s["hits"])
        elif u.path == "/roll":
            self.send("roll %d" % random.randint(1000, 9999))
HTTPServer(("127.0.0.1", 8099), H).serve_forever()
```

Start it in a terminal with `rm -f /tmp/lab_state.json; python3 lab_state.py &`, then probe it.

**Step A. Repeat the identical request.**

```bash
for i in 1 2 3; do curl -s localhost:8099/counter; done
```

Observed output:

```
hit 1
hit 2
hit 3
```

*Decision and rationale:* The trigger artifact is "same input, different output, with a visible monotonic pattern." The alternative I am holding open is "randomness." I am not rejecting it yet. I am choosing an experiment that separates the two.

**Step B. Run the state-reset test on the cookie-style endpoint.**

```bash
curl -s localhost:8099/check; curl -s localhost:8099/check
rm -f jar
curl -s -c jar "localhost:8099/search?q=snickerdoodle"
curl -s -b jar localhost:8099/check
curl -s localhost:8099/check
```

Observed output:

```
page: invalid
page: invalid
valid cookie
page: snickerdoodle
page: invalid
```

Here `-c jar` tells curl to *save* the cookie into a file and `-b jar` tells it to *send* it back. Using `-b jar` is replay (the saved state comes back). Omitting it is the reset (no state is sent).

*Causal reading:* The identical URL `/check` gave `page: snickerdoodle` with the saved cookie and `page: invalid` without it. Only the state differed, so the state is the cause. That is a discriminating experiment: one hypothesis ("the answer depends on a client-held note") predicts exactly this, and "the answer depends only on the URL" predicts the opposite.

**Step C. Edit the state.**

```bash
curl -s -H "Cookie: name=18" localhost:8099/check
```

Observed output: `page: SPECIAL`. This mirrors what the retired challenge's writeups report for `name=18`.

**Time budget for Steps A to C:** about 15 minutes for a novice. **Stop and re-triage if:** the saved-cookie and no-cookie answers are identical. Then client-held state is not your explanation, and you should move to the next hypothesis rather than keep editing cookie values.

---

### First-Principles Mechanism & Misconceptions

#### Where can state live?

Behavior that "remembers" has to store the memory somewhere. There are only a few places, and each one has a different reset behavior:

| Where the memory lives | Example in this unit | Does *restarting the program* clear it? | Does *withholding it from the request* clear it? |
| --- | --- | --- | --- |
| Client side (sent back with each request) | the `name=` cookie | n/a (the server holds nothing) | **Yes** |
| Server process memory | a variable inside a running program | **Yes** | No |
| Server disk or database | `/tmp/lab_state.json` | **No** | No |
| Something outside both (another service, a cache) | [Inference] possible in bigger challenges | depends | depends |

This table is the reason a single "reset" is not one action. **Which reset you pick tests which row.**

#### Misconception 1: "Any unexpected output change means the code is non-deterministic."

**Predict.** Look at the lab's `/roll` and `/counter` side by side. Before the answer below, predict: if you delete the saved state before each call, which endpoint keeps changing?

> [!question] Predict  
> Run `/roll` three times, then run `/counter` three times, and for each ask: "does this output depend on anything *I* could reset?"
>
> > [!check]- Answer & Why  
> > Observed in the lab: `/roll` returned `roll 6317`, `roll 3450`, `roll 4175`, three unrelated numbers with no pattern and no dependence on any note or file. `/counter` returned `hit 1`, `hit 2`, `hit 3`, and when I deleted `/tmp/lab_state.json` the next call returned `hit 1` again (Step D below). A change that *can be undone by resetting something* is state. A change with no resettable cause is the candidate for randomness. (A careful method for separating these two cases comes later in the course; for now, use only the reset.)

**Refute.** Step A alone had the right *shape* for state (+1 each time) but could not prove it. Step D proves it.

**Repair.** "The output changed" is not evidence for non-determinism. It is evidence that **something other than the current input matters**. Your next move is to find what that something is.

#### Misconception 2: "Restarting the challenge always clears all relevant state."

> [!question] Predict  
> You stop the lab server and start it again. Then you call `/counter`. What do you predict it prints, given it printed `hit 3` before you stopped it?
>
> > [!check]- Answer & Why  
> > Observed: the first call after a restart printed **`hit 4`**, not `hit 1`. The counter lives in a file on disk, and restarting the *program* does not touch the file. Only after I deleted `/tmp/lab_state.json` did the next call print `hit 1`. So the restart cleared the process's memory but not this state. The state was stored somewhere the restart could not reach.

The commands I used, with observed output:

```bash
kill $(cat pid); python3 lab_state.py & echo $! > pid; sleep 1
curl -s localhost:8099/counter      # observed: hit 4
rm /tmp/lab_state.json
curl -s localhost:8099/counter      # observed: hit 1
```

**Repair.** "Restart" resets only the rows of the table that live inside the restarted thing. When a challenge seems to ignore your restart, ask: *where would a restart not reach?*

---

### Procedure: the state-reset test as a field routine

| Item | Content |
| --- | --- |
| **Trigger artifact** | The same input gives different outputs, and at least one output depends on an earlier action of yours |
| **Procedure** | (1) Save a transcript of your inputs and the outputs. (2) Withhold any client-held values and repeat one input. (3) Restart the service if you own it and repeat the input. (4) If behavior differs in (2), state is client-held; if only in (3), it is in process memory; if neither changes it, suspect disk or an external store |
| **Alternatives rejected** | "Randomness" (rejected only if resetting returns a stable baseline); "bug in my client" (rejected when a clean second client reproduces the effect) |
| **Time budget (novice)** | 15 minutes |
| **Stop and re-triage if** | None of (2) or (3) changes the behavior *and* you cannot name a place where state could live. Then drop the state hypothesis and move to your next dimension (encoding, timing, or semantics) |

---

### Contrasting Cases

|  | **Case 1: picoCTF 2021 "Cookies"** | **Case 2: picoCTF 2021 "Most Cookies"** | **Case 3: lab `/counter`** | **Non-example: lab `/roll`** |
| --- | --- | --- | --- | --- |
| **Artifact** | `Cookie: name=<number>` | A Flask `session` cookie | A server file `/tmp/lab_state.json` | No stored value |
| **Where state lives** | Client side | Client side, but signed | Server disk | Nowhere |
| **Reset by withholding?** | Yes | Yes | No | Irrelevant |
| **Reset by restart?** | n/a | n/a | No | Irrelevant |
| **Replay works?** | Yes | Yes (resend the same cookie) | Not by you directly | Nothing to replay |
| **Edit works?** | Yes, change the number | Not without the secret signing key | Not from outside | n/a |

**Case 2 detail (from writeups, [Verified] via ctftime writeup 26978; not re-run by me).** The challenge's own page shows the session cookie's first segment is base64-encoded JSON. I decoded three published values myself:

```bash
echo eyJ2ZXJ5X2F1dGgiOiJzbmlja2VyZG9vZGxlIn0 | tr '_-' '/+' | base64 -d
```

Observed outputs for the three published first segments: `{"very_auth":"blank"}`, `{"very_auth":"snickerdoodle"}`, `{"very_auth":"admin"}`. The writeup reports that the cookie carries a *signature* (the remaining segments), so editing `very_auth` to `admin` requires the server's secret key, which the challenge's source reveals is drawn from a list of cookie names. I am not reproducing that step here because it is outside this unit.

**What the cases teach together.** All three stateful cases share one invariant: *the answer changes when the remembered value changes.* They differ in *how much of the memory you may touch*, which decides whether replay alone is enough or editing is also available. The non-example changes output with nothing remembered, so no reset can explain it.

---

### Faded Example

> [!question] Fill in the missing step  
> A service returns `welcome back, level 2` on request 1 and `welcome back, level 3` on request 2, using the same command both times. A teammate says "it's random." You want to test their claim in one command. **(a)** Which row of the state table do you test first, and **(b)** what single result would make you drop the state hypothesis?
>
> > [!check]- Answer & Why  
> > **(a)** Test the cheapest row first by withholding client-held values (use a fresh curl with no cookie jar), because it needs no access to the server. **(b)** If a fresh client still shows `level 2` on its *first* request and the value climbs on its *own* second request, then the memory is not in your client's cookies and you should look at server-side rows. If a fresh client shows an unrelated, patternless number, that points away from remembered state and toward randomness. The rationale is the same as the worked example: change only the state, hold the input fixed.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, what makes `/check` return `page: snickerdoodle` for one request and `page: invalid` for another, even though the URL is identical? Which two actions in the lab did you use to show it?
>
> > [!check]- Answer & Why  
> > The server's answer depends on a cookie that the client sends with the request. With the saved cookie (`-b jar`) the answer was `page: snickerdoodle`. Without it, `page: invalid`. The two actions were **replay** (send the saved cookie back) and **reset** (withhold it). Changing only that one variable and holding the URL fixed isolates the cause.

> [!question] 2. Discrimination  
> A service printed `7`, then `7`, then `9`, with the same request each time. You delete everything your client stored and the sequence is still `7`, `7`, `9` on a fresh client. What does that say about *client-held* state, and what is your next row to test?
>
> > [!check]- Answer & Why  
> > It rules out client-held state as the sole explanation, because withholding client memory did not change the sequence. Your next test is the server side: if you own the service, restart it and see whether the sequence resets (process memory). If a restart does not reset it, look for disk or an external store. **Why:** each reset targets one location, so a result that does not change under one reset narrows the remaining possibilities, which is how you reach an answer with the fewest dead ends.

> [!question] 3. Novel transfer  
> A challenge archive gives you a game's save file and a program that loads it. Loading the same file on two different days gives two different screens. Name two places *outside the save file* where hidden state might live, and one test for each.
>
> > [!check]- Answer & Why  
> > **(1)** A settings or cache file in the user's home directory. Test: run the program with a fresh, empty home directory. **(2)** Something the program reads from the system (for example a counter file or a database it opens). Test: run it in a clean, freshly created container and compare to your baseline. [Inference] A save file does not guarantee the full state; programs often read other files too. The state-reset test generalizes by asking "what is the smallest thing I can wipe to return to a baseline?"

> [!question] 4. Spiral link (ch01.it03)  
> Ch01.it03 gave three behavioral dimensions: state, timing, semantics. In the lab, which dimension explained `/counter`, and which dimension would you move to if neither withholding nor restarting changed anything?
>
> > [!check]- Answer & Why  
> > **State** explained `/counter`. If the state-reset test fails to explain the behavior and you cannot name a place where memory could live, you do not keep digging at state; you move to the next dimension on your list (timing or semantics) and test that. **Why:** the point of a hypothesis set is that a failed hypothesis moves you on after at most two dead ends.

---

### Retention Anchors

- **Primitives.** *Persistent hidden state* is memory that survives between your interactions and that you cannot see. *Replay* restores an earlier piece of that memory. The *state-reset test* wipes or withholds it and repeats one input.
- **Causal edges.** Output depends on $(\text{input}, S)$. If you change only $S$ and the output changes, $S$ matters. Each location for $S$ is cleared by a different reset, so the *reset you choose decides which location you test*.
- **Refuted misconceptions.** (1) "Output changed, so it is random" is wrong: the lab's `/counter` changed on every call yet reset to `hit 1` when I deleted its state file. (2) "Restart clears everything" is wrong: after a restart `/counter` printed `hit 4`, because the state was on disk.
- **The wrong hypothesis from this unit.** "The counter is random." Killed by the pattern (+1) plus the reset result (`hit 1` after deleting the file).
- **Honesty ledger.** **[Verified]** by my own runs: all lab outputs and the cookie decodes. **[Verified, not re-run]**: the picoCTF 2021 "Cookies" and "Most Cookies" behaviors, via public writeups only. **[Unverified]**: behavior of the lab on Debian/Kali (the commands use only the standard library and curl, so no difference is expected).
- **Next:** timing and side-channel signatures in Misc challenges (ch03.it02).
