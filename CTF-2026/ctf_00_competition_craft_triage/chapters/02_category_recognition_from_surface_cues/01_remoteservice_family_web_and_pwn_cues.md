## Remote-Service Family: Web and Pwn Cues

### Advance Organizer

**Where this fits.** The final task for this chapter is to take 25 unseen challenge statements and label each one in under 20 minutes. That is $20 \div 25 = 0.8$ minutes per challenge, so you cannot open every file. You read the statement and the attachment list and decide from those. This unit covers the two families where the challenge lives on a machine you talk to: **web** and **pwn**. The next unit (ch02.it02) covers challenges where the artifact is a file you take home.

**Refreshers.**

- **ch00.it04:** run `file` and trust the magic bytes (the first few bytes that identify a format) over a file's name.
- **ch01.it01:** every scoreboard row has a delivery mode (attachment, remote service, or both).
- **HTTP:** a server answers a request with a status code, headers, and a body. A cookie is a `name=value` pair the server asks the browser to store with a `Set-Cookie` header, and the browser sends it back with a `Cookie` header.

**Three new ideas** (defined once, used throughout):

- **Web cue:** a URL plus *HTTP-visible state*, meaning everything one request lets you see: cookies, headers, and page source.
- **Pwn cue:** a remote host and port, plus an **ELF** binary. ELF is the Linux native-program file format. "Pwn" is slang for exploiting a memory-handling bug in such a program. `nc` (netcat) is the tool that opens a raw text connection to a host and port.
- **Source-given versus black-box:** whether you can read the code running on the other end.

> [!note] Archive notes (checked while authoring)
>
> - **Insp3ct0r** is picoCTF 2019, Web, 50 points. Its statement says some code may need inspection and gives a link, in both an https path form and an http host:port form.
> - **Cookies** is *not* picoCTF 2019, despite the context packet. A picoCTF 2021 writeup collection lists it under Web Exploitation. The URL in that statement points at a mercury.picoctf.net host. I treat it as 2021.
> - **OverFlow 0 (2019)** was not a host:port service. Its statement points to source code and to a directory on the picoCTF shell server. Writeups solved it by logging in to the shell server over SSH.
> - The clean "host and port plus ELF" pairing appears in the 2022 sequel. It offers a downloadable program, a downloadable source file, and an `nc` line. I use both versions below. [< picoCTF2019 | Web Exploitation Writeup +5](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/web_exploitation.html)

### Entry Prediction

> [!question] Commit before reading on  
> Two scoreboard rows, with nothing else known.
>
> - **Row A:** the statement contains only `nc some.host 4242`.
> - **Row B:** the statement contains only `https://some.site/path`.
>
> For each row, write a category and a probability from the grid (0.05, 0.1, 0.25, 0.5, 0.75) that your label is right. Then write down what you assumed.
>
> > [!check]- Answer & Why  
> > Neither row deserves more than 0.25 for any label. A bare host:port is only a *channel*: many programs listen on ports, and web servers do too. Insp3ct0r's statement itself includes an http host:port form. A bare URL could serve a page or a file download. Surface channels propose a category but do not decide it. The rest of the unit adds the second and third clues that move you up the grid.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: one full worked example (Insp3ct0r, picoCTF 2019)

**Step 1 – Read the row.** The statement says some code may need inspection and gives a link. The attachment list is empty. The delivery mode is therefore *remote service only*. [github](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/web_exploitation.html)

**Step 2 – Pull out the cues.** There is a URL with an `http` scheme, and the noun "code" paired with the verb "inspection". No ELF is attached, and there are no memory words such as overflow or crash.

**Step 3 – Label and confidence.** Web, $p = 0.75$ (three web cues match). *Why not higher:* the grid stops at 0.75 because a statement alone never earns certainty.

**Step 4 – Alternatives rejected.** Pwn is rejected because there is no ELF and no memory-bug wording. A bare host:port form does not count, since the scheme `http://` marks it as web.

**Step 5 – First artifact.** The page source and the files it links to. A web challenge's visible state *is* the response, and viewing it costs about a minute. An archived solution found the answer split across comments in the page, its stylesheet, and its script, which is what that first artifact exposes. [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/https-github.com-m14ghost-picoctf-2019-writeup/web-exploitation-1/insp3ct0r)

**Step 6 – Scored decision** (my planning guesses for a novice, not measured data) [Inference]:

$$
\text{EV} = p \times \text{points} = 0.75 \times 50 = 37.5, \qquad \text{rate} = \frac{37.5}{10\ \text{min}} = 3.75\ \text{pts/min}
$$

**Triage line:** `web | 0.75 | page source | classify ≤2 min | 3.75 pts/min | stop if…`

**Stop and re-triage if:**

- The response is not HTML (a binary download).
- The page is only a redirect with nothing linked.
- Ten minutes pass with no new artifact found.

If cues conflict, assign two labels (ch02.it04).

#### What "HTTP-visible state" looks like

The 2019 servers are retired, so this block runs against a throwaway local server I wrote. It is a **stand-in, not challenge output**.

- **Base image:** Ubuntu 24.04.5 LTS (Debian family). Kali was not available while authoring; the apt package names are the same there, but versions may differ.
- **Package:** `curl` 8.5.0, with Python 3.12.3 serving the page.

```bash
$ curl -si http://127.0.0.1:8098/
```

Observed output:

```
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.12.3
Date: Fri, 04 Dec 2026 03:48:42 GMT
Content-Type: text/html
Set-Cookie: demo_id=7; Path=/

<html><body><!-- demo comment --></body></html>
```

One request shows all three kinds of state:

- The status line.
- Headers, including a `Set-Cookie`.
- A source comment in the body.

Sending a cookie back (`curl -s -b "demo_id=8" …`) printed `status=200`. This stand-in ignores the cookie, but a real challenge server may branch on it.

### First-Principles Mechanism & Misconceptions

#### Why the cues work

**Web.** An HTTP server is a program that answers requests. Everything it sends you (headers, cookies, HTML, CSS, JavaScript) is yours to read, so client-side code is always "source-given". The server-side code stays **black-box** unless the statement attaches it.

**Pwn.** The ELF is native code. The remote host exists so the *flag stays on the author's machine*. The 2022 source reads a flag file at startup and tells a local runner to create their own flag file for testing, so the real flag lives only on the server. You cannot just read it; you must make the program misbehave. A given `.c` file is **source-given**: you can read the bug. An ELF with no source is black-box, which is harder. [github](https://d34thm0th3r.github.io/CTF-Writeups/picoCTF/picoCTF%202022/Binary%20Exploitation/buffer-overflow-0/buffer-overflow-0.html)

This is the classification rule, which I call **channel proposes, artifact decides**:

```mermaid
flowchart TD
  S[Statement plus attachment list] --> Q1{ELF attached or linked?}
  Q1 -- yes --> Q2{Place to run it remotely: host and port, or shell server?}
  Q2 -- yes --> PWN[Label pwn - open source file or run file first]
  Q2 -- no --> OFF[Not this family - see ch02.it02]
  Q1 -- no --> Q3{http or https URL plus page, cookie, login or inspect words?}
  Q3 -- yes --> WEB[Label web - read headers, cookies, page source first]
  Q3 -- no --> Q4{Host and port only?}
  Q4 -- yes --> PROBE[One 2-minute connection, then decide]
  Q4 -- no --> OFF2[Not this family]
```

> [!question] Predict from the flowchart  
> A statement attaches an ELF named `vuln` and gives only `https://some.site/dl/vuln`. There is no host:port and no shell-server path. Which leaf does the flowchart reach, and why?
>
> > [!check]- Answer & Why  
> > It reaches **OFF** ("Not this family - see ch02.it02"). The ELF question is answered yes, but the next question asks for a place to run it remotely, and there is none. The URL is only a download link, so the artifact is a file you take home, not a service you talk to. This is "channel proposes, artifact decides" in action: the `https` scheme proposed web, but the artifact (an ELF with no remote runner) decided otherwise.

**Counting cues.** Web cues: an `http(s)` URL, state words (cookie, login, admin, inspect, browser), and no ELF. Pwn cues: an ELF, a host:port or shell path to run it, memory words (overflow, buffer, stack, crash), and a source file. Count matches: one gives 0.25, two give 0.5, three or more give 0.75. Each *contradicting* cue removes one match.

#### Misconception 1: "Anything with a URL is web"

> [!question] Predict  
> A statement has two URLs and an `nc` line. Is it web?
>
> > [!check]- Answer & Why (refute and repair)  
> > No. In the 2022 buffer-overflow statement, both URLs are download links, one for the program and one for its source. A URL says *how you fetch something*, not *what it is*. **Repair:** ask what the URL serves. Request it with `curl -I` and read `Content-Type`, then run `file` on anything you download (ch00.it04). I could not fetch that real download here (the sandbox has no network), so its header is not observed. [hackmd](https://hackmd.io/@allianRZ/Syoaj1jOq)

#### Misconception 2: "Anything with `nc host port` is pwn"

> [!question] Predict  
> You connect and see "succeeded". Does that point toward pwn?
>
> > [!check]- Answer & Why (refute and repair)  
> > No. Stand-in check: Ubuntu 24.04.5, `netcat-openbsd` 1.226-1ubuntu2. I opened a silent local listener and ran `nc -v -w 2 127.0.0.1 8097`. The observed output was `Connection to 127.0.0.1 8097 port [tcp/*] succeeded!`, and nothing else. A successful connect only proves a socket is open. **Repair:** the transcript of the *first exchange* decides, not the connection itself.

### Contrasting Cases

| Case | Surface cues | Delivery | Label, $p$ | First artifact | What confirms or kills it |
| --- | --- | --- | --- | --- | --- |
| Insp3ct0r (2019) | URL, "inspect code", no ELF | remote | web, 0.75 | page source and linked files | the source holds the content |
| Cookies (2021) | URL, "cookies", no ELF | remote | web, 0.75 | `Set-Cookie` in response | first visit sets a cookie named `name` with value -1 |
| OverFlow 0 (2019) | overflow/buffer words, source link, shell path | attachment plus shell server | pwn, 0.75 | the `.c` file | source shows a 128-byte buffer |
| buffer overflow 0 (2022) | ELF, `.c`, `nc`, "smash the stack" | both | pwn, 0.75 | `file vuln`, then the `.c` | ELF magic confirms |
| **Non-example: Based (2019)** | `nc` only | remote | pwn, 0.25 then dropped | one connection | the solution is to convert provided data from binary, octal and hex [siunam's Website +2](https://siunam321.github.io/ctf/picoGym/Web-Exploitation/Cookies) |

> [!question] Retrieval across the table  
> Cover the table. The OverFlow 0 and buffer overflow 0 rows reach 0.75, but Based stays at 0.25. Which cues do the first two have that Based lacks?
>
> > [!check]- Answer & Why  
> > They have an **artifact** (an ELF or a `.c` file) and **memory words** (overflow, buffer, stack). Based has only the channel, `nc`. With one matching cue the count maps to 0.25, while three or more map to 0.75. The channel proposed pwn for all three, but only the artifact and wording evidence could decide, so Based stayed low and was dropped after a short probe.

#### The failed path: "Based is pwn because it has `nc`"

- **Wrong hypothesis:** a host:port means a binary to exploit.
- **Killing evidence:** the archived solution only needs a connection and base conversion of what the server sends. There is no memory-bug wording, and I could not confirm any ELF was attached [Unverified]. The first transcript asks you to *transform data*, not to feed it into a buffer. [github](https://github.com/cloudkevin/picoCTF)
- **Misconception corrected:** #2 above.
- **Cost:** with a 2-minute probe you lose 2 minutes. Chasing an overflow for 25 minutes costs $25 \div 60 \approx 0.42$ of a person-hour, out of your scarce team-hours.
- **Label:** deferred, not web and not pwn. Stop and re-triage if the first transcript speaks a puzzle.

#### Faded Example A (Cookies, picoCTF 2021)

> [!question] Fill in the triage line  
> Cues: a URL, the word "cookies", no attachment. Give the label, $p$, the first artifact, and one alternative you reject. The points value is whatever your scoreboard shows, so write the rate symbolically.
>
> > [!check]- Answer & Why  
> > Web, $p = 0.75$. Cues matched: URL, state word, no ELF. First artifact: the `Set-Cookie` header (browser dev tools or `curl -i`). Reject pwn: no ELF, no memory words. It is not 1.0 because the prompt also reads like a baking riddle. Rate $= 0.75 \times P \div 10 = 0.075P$ for a 10-minute guess [Inference]. The server's response depends on the numeric cookie value, so reading cookies first was correct. [github](https://siunam321.github.io/ctf/picoGym/Web-Exploitation/Cookies)

#### Faded Example B (OverFlow 0, picoCTF 2019)

> [!question] Fill in the triage line and compute the rate  
> Cues: overflow and buffer words, a source link, a shell-server path. Assume 100 points, $p_{solve} = 0.5$, and 25 minutes for a novice.
>
> > [!check]- Answer & Why  
> > Pwn, $p = 0.75$. Matched cues: memory words, source, a place to run it. First artifact: the `.c` file, because it is source-given and the bug is readable. $\text{EV} = 0.5 \times 100 = 50$ and $\text{rate} = 50 \div 25 = 2.0$ pts/min. The 100-point value is from the archive. **Stop and re-triage if** the source shows no input-reading function after 5 minutes. [github](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/binary.html)

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Why does a pwn challenge put the flag on a remote machine instead of in the attachment?
>
> > [!check]- Answer & Why  
> > So reading files cannot win it. You must trigger the program's bug to make it reveal the flag, which is the same reason the local copy asks for your own test flag.

> [!question] Discrimination  
> Classify with a probability: (a) a URL plus "log in as admin"; (b) `nc host port` with no files; (c) an ELF, a `.c` file, and an `nc` line plus "overflow".
>
> > [!check]- Answer & Why  
> > (a) web, 0.75: URL, state word, no ELF. (b) 0.25 and deferred: one channel cue only, so probe once for two minutes. (c) pwn, 0.75: ELF, host:port, memory word, and source all match.

> [!question] Novel transfer  
> Picobrowser (picoCTF 2019) says a site renders only in a specific browser. Label it, give the first artifact, and say which kind of HTTP state matters.
>
> > [!check]- Answer & Why  
> > Web, 0.75. The first artifact is the response when you request it with `curl -i` versus a browser. The state that matters is a *request header*, since the server decides by what the client announces. An archived solution sent a custom User-Agent header. [github](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/web_exploitation.html)

> [!question] Spiral link (ch00.it04, ch01.it01)  
> A downloaded file named `vuln` arrives from a URL. What do you run first, and what is the scoreboard's delivery mode if the statement also gives `nc`?
>
> > [!check]- Answer & Why  
> > `file vuln`, and trust the magic bytes over the name (ch00.it04). The delivery mode is *both*: an attachment plus a remote service (ch01.it01).

**Reference commands** (stand-in ELF from the base image, not a challenge file):

- **Base image:** Ubuntu 24.04.5 LTS (Debian family). **Package:** `file` 5.45.
- Command: `file /bin/ls`

```
/bin/ls: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=44900829b39271d878615772bb2a6ffa422f0891, for GNU/Linux 3.2.0, stripped
```

Only the leading `ELF` matters today.

### Retention Anchors

**Primitives**

- Web cue: URL plus HTTP-visible state (cookies, headers, page source).
- Pwn cue: remote host and port, plus an ELF.
- Source-given: you can read the code. Black-box: you cannot.
- Triage line: `label | p | first artifact | ≤2 min | pts/min | stop if…`. Keep it, because Chapter 7's autopsy template reuses it.

**Causal edges**

- Channel proposes, artifact decides.
- The flag sits remotely, so you must exploit the program rather than read a file.
- A connection success proves a socket, not a category.
- A cue-count of 1, 2, or 3 or more maps to $p$ of 0.25, 0.5, or 0.75.

**Refuted misconceptions**

- A URL does not mean web: it may only serve a download.
- `nc host port` does not mean pwn: Based, solved by converting data, is the counter-case.