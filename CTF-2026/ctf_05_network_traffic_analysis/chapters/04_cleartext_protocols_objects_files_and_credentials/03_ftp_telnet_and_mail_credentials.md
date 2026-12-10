## FTP, Telnet, and mail credentials

### Advance Organizer

**Where you are.** Chapter 4, unit 3 of 4. Last unit you pulled objects out of HTTP using headers and `Content-Length`. FTP, Telnet and mail are older cleartext protocols that put logins on the wire as ordinary bytes, so the same read-the-stream skill finds usernames and passwords.

**Two refreshers.**

- (ch03.it02) `tshark -z follow,tcp,ascii,N` glues one TCP stream's segments back together in sequence-number order.
- (ch00.it02) Base64 writes bytes as printable text with no key, so it hides nothing.

**Problem solved.** One login or transfer can span several TCP streams, or hundreds of one-byte packets, so following a single stream can miss what you want.

| New idea | Meaning |
| --- | --- |
| FTP control vs data channel | Commands travel on one TCP connection. File bytes travel on a second one, and the server announces its port with `PASV`. |
| Telnet per-keystroke packets | One typed character is often one packet. "Lines" only exist after you join them. |
| Base64 mail auth | SMTP/POP3 login values are Base64 text you must decode. |

**Timebox: 25 min** for a novice: 5 orient, 10 FTP, 5 Telnet, 5 mail.  
**Stop and re-triage if:** you have a username and password but no file bytes after 10 minutes. Look for the data connection on a high port named in the `PASV` reply.

### Lab Setup and Evidence Status

Base image: the pinned Debian/Kali capture lab from ch00. Everything here is free software.

```bash
sudo apt-get install -y tshark
tshark --version | head -1
tshark -G fields | awk -F'\t' '$3==''ftp.passive.port''||$3=="telnet.data"||$3==''smtp.auth.username''{print $3}'
```

- `[Verified]` on Ubuntu 24.04.5, the only image I could run: `TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).` All three field names exist there.
- `[Unverified]` on Debian/Kali: write down your version line. If it is older than 4.0, rerun the field check before trusting any filter below.
- My sandbox could not reach the capture hosts. I therefore claim no output from these captures except where marked `[Verified: source]`. Wherever you see **RECORD**, run the command and write your observed output in your lab log. That log is your evidence.

| Artifact (pinned at authoring) | What the listing says | Status |
| --- | --- | --- |
| `iseries.cap`, Wireshark wiki SampleCaptures | FTP and Telnet traffic between two AS/400 LPARs, stored as an IBM iSeries communications trace | Listing `[Verified]`. Passive vs active mode `[Unverified]`. |
| `telnet-cooked.pcap`, `telnet-raw.pcap`, same wiki | Cooked is a per-line Telnet session; raw is a per-character one | Listing `[Verified]`. Whether either contains a login `[Unverified]`. |
| The Ultimate PCAP `v20260710`, weberblog.net | Includes FTP with and without AUTH TLS, clear-text SMTP on port 25, SMTP with STARTTLS on 587 and implicit TLS on 465, and Telnet over IPv6 | Listing `[Verified]`. Whether the port-25 session has AUTH `[Unverified]`. [Find everything you need to learn and troubleshoot Wireshark +2](https://wireshark.org/resources) |

Treat each file as read-only evidence. Hash it first with `sha256sum FILE` and record the hash (**RECORD**).

> [!question] Entry Prediction  
> You follow the FTP stream that shows `USER`, `PASS`, `RETR report.zip` and `226 Transfer complete`. The output is only readable text and no zip bytes appear. Where are the file's bytes, and which packet tells you how to find them?
>
> > [!check]- Answer & Why  
> > The bytes are in a different TCP connection. The `227` reply to `PASV` carries the server's IP and a port, and the file travels to that port. The `226` line on the control connection only reports that the transfer finished, so a design that keeps commands apart from data lets the control connection stay readable while the bulk data flows elsewhere.

### Concrete-to-Abstract Model

**Concrete: the FTP port arithmetic.** After `PASV`, the server replies `227` followed by six comma-separated numbers. The first four are the IP address and the last two are `p1,p2`. The port is `p1 × 256 + p2`. A port is 16 bits, which is two bytes, so `p1` is the high byte and `p2` the low byte. `[Verified]` arithmetic: `python3 -c "print(195*256+80)"` printed `50000`. The inputs are illustrative, not from a capture.

**Representational.**

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 250" width="100%" role="img" aria-label="FTP passive mode: two TCP streams between client and server (svg_diagram)" font-family="sans-serif" font-size="13">  
<title>FTP passive mode: two TCP streams (svg_diagram)</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="10" y="20" width="110" height="190" rx="6" />  
<rect x="560" y="20" width="110" height="190" rx="6" />  
<line x1="120" y1="70" x2="560" y2="70" />  
<line x1="120" y1="160" x2="560" y2="160" stroke-dasharray="6 4" />  
</g>  
<g fill="currentColor">  
<text x="65" y="120" text-anchor="middle">Client</text>  
<text x="615" y="120" text-anchor="middle">Server</text>  
<text x="340" y="52" text-anchor="middle">Stream A, server port 21 (control)</text>  
<text x="340" y="90" text-anchor="middle">USER, PASS, PASV, RETR, 227 (...p1,p2), 226</text>  
<text x="340" y="142" text-anchor="middle">Stream B, server port = p1 x 256 + p2 (data)</text>  
<text x="340" y="180" text-anchor="middle">file bytes, mostly one direction</text>  
<text x="340" y="232" text-anchor="middle">The 227 reply inside A names the port of B</text>  
</g>  
</svg>

**Abstract invariant.** A protocol conversation is not one TCP stream. The stream holding the secret or file is the one the protocol assigns it to, and the packet naming that stream lives in a different stream.

**Telnet.** Many clients send each keypress immediately, and the server echoes it back. A forum poster capturing PuTTY to Cisco IOS saw doubled characters when both directions were shown `[Verified: archived post]`. So read one direction at a time. Servers normally do not echo a typed password `[Inference]`; you will test it by comparing directions. [wireshark](https://osqa-ask.wireshark.org/questions/23778/how-to-capture-telnet-traffic-in-cooked-per-line-mode)

**Mail.** SMTP `AUTH LOGIN` has the server send two challenges, `334 VXNlcm5hbWU6` and `334 UGFzc3dvcmQ6`. `[Verified]` with `base64.b64decode`: these decode to `Username:` and `Password:`. The client's next line after each is the Base64 of the value. `AUTH PLAIN` sends one blob that usually decodes to NUL, username, NUL, password.

### Worked → Faded Practice + Misconception Repair

**Worked example A: FTP (decision at each step).**

```bash
CAP=iseries.cap     # or the FTP IPv4 section of The-Ultimate-PCAP.pcapng (gunzip -k first)
sha256sum "$CAP"                                                          # RECORD
tshark -r "$CAP" -q -z io,phs | grep -iE 'ftp|telnet|smtp|pop'            # RECORD
tshark -r "$CAP" -Y 'ftp.request.command == "USER" || ftp.request.command == "PASS"' \
  -T fields -e tcp.stream -e ftp.request.command -e ftp.request.arg       # RECORD
tshark -r "$CAP" -Y 'ftp.passive.port' -T fields \
  -e tcp.stream -e ftp.passive.ip -e ftp.passive.port                     # RECORD
python3 cred_extract.py ftp "$CAP" --out out                              # RECORD
file out/*.bin; sha256sum out/*.bin                                       # RECORD
```

1. **Hierarchy.** Seeing `ftp-data` next to `ftp` suggests Wireshark saw a `PASV` reply and labelled the second connection `[Inference]`. Rejected: scrolling the packet list.
2. **Credentials.** The first column of the `USER`/`PASS` rows names the control stream.
3. **Data port.** No rows from `ftp.passive.port` means active mode, no transfer, or a non-standard setup. Re-triage there. Rejected: assuming port 20 or 21, because passive data goes to the announced port.
4. **Data stream.** The script finds the stream with a SYN (without ACK) to that port. This is the ch03.it01 handshake flag test.
5. **Bytes.** The script rebuilds the data from `tcp.seq_raw` offsets, skips retransmitted overlap and counts gaps (ch03.it02). Rejected: `follow,tcp,ascii` on the data stream, which turns binary into noise.
6. **Check.** `file` reads the magic bytes and `sha256sum` records integrity.

**Failed path (kill this hypothesis).** *"The file crossed port 21."* Run `tshark -r "$CAP" -q -z follow,tcp,ascii,<control stream>`. You will see commands and replies with no file bytes, and the `227` port is not 21.

**Worked example B: Telnet (`[Verified: source]`).**

- `tshark -r telnet-cooked.pcap -T fields -e tcp.stream | sort -n | uniq` printed a single stream, `0`. [wireshark](https://ask.wireshark.org/answers/20427/revisions)
- Following it in hex with `-z follow,tcp,hex,0 -q` gave Node 0 `192.168.0.2:1550`, Node 1 `192.168.0.1:23`, and a first line starting `ff fd 03 ff fb 18`. [wireshark](https://ask.wireshark.org/answers/20427/revisions)
- Use hex, not ASCII, because `0xff` is not printable. It begins option negotiation (a command, not text).
- Node 1 holds port 23, the server.

```bash
python3 cred_extract.py telnet telnet-raw.pcap      # RECORD
python3 cred_extract.py telnet telnet-cooked.pcap   # RECORD
```

The last lines read `N client->server packets carried M bytes`. Per-character mode should make `M` close to `N`, and per-line mode should make `M` much larger `[Inference]`. If your capture has no login prompt, point the script at the Ultimate PCAP Telnet session (`--port 23`).

**`cred_extract.py`** (`[Verified]` it compiles, and the reassembler passed a toy-bytes test in the sandbox; end-to-end on real captures is `[Unverified]`):

```python
#!/usr/bin/env python3
"""cred_extract.py - read-only helper for CTF 05, ch04.it03.
Usage:
  python3 cred_extract.py ftp    CAPTURE [--out DIR]
  python3 cred_extract.py telnet CAPTURE [--port 23]
  python3 cred_extract.py mail   CAPTURE [--port 25]
Needs tshark 4.2.x on PATH and Python 3.8+. Never writes beside the capture."""
import argparse, base64, binascii, hashlib, pathlib, subprocess, sys

def rows(pcap, dfilter, *names):
    cmd = ["tshark", "-r", pcap, "-Y", dfilter, "-T", "fields"]
    for n in names:
        cmd += ["-e", n]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.exit("tshark failed: " + res.stderr.strip())
    return [ln.split("\t") for ln in res.stdout.splitlines()]

def to_bytes(hexstr):
    return bytes.fromhex(hexstr.replace(":", ""))

def reassemble(segments):
    """segments: [(raw_seq, bytes)]. Returns (data, gap_count)."""
    if not segments:
        return b"", 0
    base = segments[0][0]
    fixed = []
    for seq, b in segments:
        off = (seq - base) % 2**32
        if off >= 2**31:               # arrived before the first segment we saw
            off -= 2**32
        fixed.append((off, b))
    fixed.sort(key=lambda t: t[0])
    out, expected, gaps = bytearray(), fixed[0][0], 0
    for off, b in fixed:
        if off > expected:             # bytes missing: count it, never pad silently
            gaps += 1
            expected = off
        skip = expected - off          # overlap with bytes already held = retransmission
        if skip < len(b):
            out += b[skip:]
            expected = off + len(b)
    return bytes(out), gaps

def try_b64(token):
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None
    ok = len(raw) >= 3 and any(raw) and all(32 <= c < 127 or c == 0 for c in raw)
    return raw if ok else None

def cmd_ftp(pcap, outdir):
    ctl = rows(pcap, " || ".join('ftp.request.command == "%s"' % c
               for c in ("USER", "PASS", "PASV", "RETR", "STOR")),
               "frame.number", "tcp.stream", "ftp.request.command", "ftp.request.arg")
    print("== control channel (frame, stream, command, argument)")
    for r in ctl:
        print(*r, sep="\t")
    pas = rows(pcap, "ftp.passive.port", "frame.number", "tcp.stream",
               "ftp.passive.ip", "ftp.passive.port")
    print("== PASV replies (frame, control stream, ip, data port)")
    for r in pas:
        print(*r, sep="\t")
    outdir = pathlib.Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for _, _, _, port in pas:
        syns = rows(pcap, "tcp.port == %s && tcp.flags.syn == 1 && tcp.flags.ack == 0" % port,
                    "tcp.stream")
        for (stream,) in syns:
            segs = rows(pcap, "tcp.stream == %s && tcp.len > 0" % stream,
                        "tcp.srcport", "tcp.seq_raw", "tcp.payload")
            by_dir = {}
            for sp, seq, hx in segs:
                by_dir.setdefault(sp, []).append((int(seq), to_bytes(hx)))
            if not by_dir:
                print("stream", stream, "port", port, ": no payload bytes")
                continue
            best = max(by_dir, key=lambda k: sum(len(b) for _, b in by_dir[k]))
            data, gaps = reassemble(by_dir[best])
            path = outdir / ("ftp_stream%s_port%s.bin" % (stream, port))
            path.write_bytes(data)
            print("== data stream %s, sender port %s: %d bytes, %d gaps, sha256 %s"
                  % (stream, best, len(data), gaps, hashlib.sha256(data).hexdigest()))
            print("   first 16 bytes:", data[:16].hex(), "->", path)

def cmd_telnet(pcap, port):
    segs = rows(pcap, "tcp.dstport == %d && tcp.len > 0" % port, "frame.number", "tcp.payload")
    kept, total = [], 0
    for fr, hx in segs:
        b = to_bytes(hx)
        total += len(b)
        tag = "IAC" if b[:1] == b"\xff" else "data"
        print(fr, len(b), tag, repr(b))
        if tag == "data":
            kept.append(b)
    print("%d client->server packets carried %d bytes" % (len(segs), total))
    print("typed (IAC-led packets dropped):", repr(b"".join(kept)))

def cmd_mail(pcap, port):
    segs = rows(pcap, "tcp.dstport == %d && tcp.len > 0" % port, "frame.number", "tcp.payload")
    for fr, hx in segs:
        for line in to_bytes(hx).split(b"\r\n"):
            toks = line.split()
            if not toks:
                continue
            raw = try_b64(toks[-1].decode("ascii", "replace"))
            if raw is not None:
                print(fr, repr(line[:60]), "->", repr(raw))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("ftp", "telnet", "mail"))
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int)
    ap.add_argument("--out", default="out")
    a = ap.parse_args()
    if a.mode == "ftp":
        cmd_ftp(a.pcap, a.out)
    elif a.mode == "telnet":
        cmd_telnet(a.pcap, a.port or 23)
    else:
        cmd_mail(a.pcap, a.port or 25)
```

The mail mode treats the last word of each client line as a Base64 candidate and keeps it only if the decoded bytes are printable or NUL. A hostname can pass by chance `[Inference]`, so read the frame context. Run `python3 cred_extract.py mail CAP --port 25` on the Ultimate PCAP (**RECORD**).

**Faded steps.**

> [!question] Faded step 1 (FTP port)  
> The server's `227` reply ends in `...,156,64)`, or you need to tell a colleague that data port 40000 corresponds to which `p1,p2`. Compute both directions: what is the port for `156,64`, and what are `p1,p2` for 40000?
>
> > [!check]- Answer & Why  
> > `156 × 256 + 64 = 40000`, so the data port is 40000. In reverse, `divmod(40000, 256)` gives `(156, 64)`. Division by 256 splits the 16-bit port back into its high and low byte, and the quotient is `p1` and the remainder is `p2`.

> [!question] Faded step 2 (mail)  
> In an SMTP capture the server sends `334 VXNlcm5hbWU6`, the client replies with one Base64 line, the server sends `334 UGFzc3dvcmQ6`, and the client replies with another. What do the two server lines decode to, and which client line holds the password?
>
> > [!check]- Answer & Why  
> > `VXNlcm5hbWU6` is `Username:` and `UGFzc3dvcmQ6` is `Password:` (`[Verified]`). The client line right after the second challenge holds the Base64 password, because each challenge is answered by the next client line. Decode it with `base64.b64decode`, since Base64 is reversible without a key.

**Misconception repair.**

| Wrong belief | Evidence that kills it | Correction |
| --- | --- | --- |
| "FTP sends the file over port 21." | The `PASV` reply names a different port, and the port-21 stream shows no file bytes. | Port 21 carries commands. The announced high port carries the data. |
| "Telnet text appears as whole lines in the packet list." | In raw mode the script's `M` is close to `N`, and a both-direction follow shows doubled characters. | Keystrokes are often one packet each. Filter one direction and join the bytes. |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (causal)  
> Why can following the FTP control stream, however carefully, never give you a transferred file? Name the packet that tells you where to look instead.
>
> > [!check]- Answer & Why  
> > The file bytes are sent on a separate TCP connection, so they never appear in the control stream's sequence numbers. The `227` reply to `PASV` carries the IP and `p1,p2` of that connection, and the port is `p1 × 256 + p2`. Sequence numbers only order bytes within one stream, so no amount of reassembly can merge two streams.

> [!question] Exit Check 2 (novel application, timed)  
> A capture has one long one-way stream to port 51234 and a short stream to port 21. Filtering `ftp.passive.port` returns nothing, and `-z io,phs` shows no `ftp-data`. In 90 seconds, write (a) the display filter that lists the SYNs opening the connections to port 51234, and (b) your hypothesis for why Wireshark never labelled the data, with the next command you would run.
>
> > [!check]- Answer & Why  
> > (a) `tcp.port == 51234 && tcp.flags.syn == 1 && tcp.flags.ack == 0`. Confirm with a hit count, since one SYN means one stream. (b) Possible explanations `[Inference]`:
> >
> > - The `PASV` reply was missing, for example because the capture began after the control login.
> > - FTP ran on an unexpected port, so the `ftp.*` fields stay empty.
> >
> > Next, run the first-bytes check on the long stream (`follow,tcp,hex` or the script's first-16-bytes output) and compare the magic bytes with `file`. Look for the control connection's credentials in the port-21 stream. Time check: if either step takes more than 5 minutes, stop and re-triage.

> [!question] Exit Check 3 (timed recall)  
> From memory, in under 60 seconds: write the display filter for client-to-server Telnet packets that carry data, and the one-line filter that finds SMTP `AUTH` commands.
>
> > [!check]- Answer & Why  
> > `tcp.dstport == 23 && tcp.len > 0` and `smtp.req.command == "AUTH"`. Both depend only on field names verified on tshark 4.2.2. Test each by hit count against the unfiltered packet count. A count of zero means a different port or version, so check `tshark -G fields` first.

### Retention Anchors

- **Primitives.**
  - Control stream = commands and replies.
  - `227 (a,b,c,d,p1,p2)` gives data port = `p1 × 256 + p2`.
  - Telnet: read one direction, drop `0xff`-led packets, and join the bytes.
  - Mail: `334` challenges decode to `Username:` and `Password:`. `AUTH PLAIN` decodes to NUL, user, NUL, password.
- **Causal edges.**
  - Two connections mean two sets of sequence numbers.
  - The data stream's SYN lets you find it.
  - Retransmission overlap is skipped because sequence numbers are byte offsets.
  - Echo is why a both-direction Telnet follow doubles characters.
- **Boundary conditions.**
  - Active mode swaps roles: the `PORT` command names the client's port and the server connects out.
  - Tshark picks dissectors by port number, so a non-standard port leaves `ftp.*` and `smtp.*` empty. Fall back to stream ranking and the first-bytes check. [pypi](https://pypi.org/project/CredSLayer/)
  - Ports 465 and 587 in the Ultimate PCAP use TLS (`[Verified]` listing), so no cleartext credentials there.
  - `[Unverified]` until you record them: PASV vs active in `iseries.cap`, login content in the Telnet files, and AUTH in the port-25 session.
- **Next unit (ch04.it04):** a timed drill of exporting, carving and checking.
