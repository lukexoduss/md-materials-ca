## Timed drill: decrypt and extract

### Advance Organizer

**Goal.** Given a capture where every byte of web traffic is hidden inside TLS, and a private key that came with the challenge, get the hidden files out. Then script it so anyone can rerun it and get the same bytes.

**You already know.** From ch05.it02, a private key can decrypt TLS only when the server chose RSA key exchange. From ch04.it04, `--export-objects` saves files from HTTP.

**New this unit (two ideas).**

1. **Command-line decryption option.** `-o NAME:VALUE` sets one Wireshark *preference* (a saved setting) for this single run.
2. **Decrypted-object export.** The same `--export-objects http,DIR` you already know, but run *after* decryption.

**Timebox: 12 minutes (novice).**

| Minutes | Job |
| --- | --- |
| 0–2 | Hash the files and write the one-sentence triage verdict |
| 2–6 | Decrypt and confirm that HTTP appears |
| 6–9 | Export |
| 9–12 | Verify with `file` and `sha256sum` |

**Stop and re-triage if decryption is not confirmed by minute 6.** Recheck the key file and the cipher suite (the cipher suite is the encryption recipe the server picked, covered in the Worked Example).

**Artifact and environment.**

- Capture: `rsasnakeoil2.pcap`, with its key `rsasnakeoil2.key`, from the Wireshark source repository's test suite (`github.com/wireshark/wireshark`, `test/captures/` and `test/keys/`). **[Verified]** downloaded 2026-12-05.
- Correction to the planning packet: this is a public test fixture, not a retired Gym challenge. I could not verify a Gym pcap with key material, so I used this one rather than invent one. It contains no flag. The practice target is the extracted files, and their hashes are the success check.
- Lab: Ubuntu 24.04.5 LTS container (Debian family), `tshark 4.2.2-1.1build3`, installed with `apt-get install -y tshark`. **[Unverified]** that Kali rolling prints identical output. Its tshark version may differ, so compare the counts, not the banner.

---

> [!question] Entry Prediction  
> You run `tshark -r rsasnakeoil2.pcap -q --export-objects http,out0` on a machine where you have never decrypted anything. The key file is sitting right next to the pcap. How many files land in `out0`, and why?

> [!check]- Answer & Why  
> **Zero files** **[Verified]**. tshark does not go looking for keys in the folder. The capture contains encrypted TLS records, so tshark never sees any HTTP to export. The key only helps if you tell tshark about it with `-o`.
>
> This kills the wrong hypothesis for this unit, **"GUI settings carry into tshark."** In this clean lab there is no saved profile, so nothing carries over.
>
> **Correction/nuance, [Inference]:** if you saved the key in the Wireshark GUI on your own machine, tshark may read that same saved profile. Don't rely on that. Spelling the setting out with `-o` makes the command self-contained, so it works on any machine and can be rerun.

---

### Conceptual Why + Worked Example

#### Step 0: Hash the evidence (read-only, as always)

```bash
# Ubuntu 24.04 (Debian family), tshark 4.2.2-1.1build3, curl
mkdir -p lab && cd lab
curl -sSfLO https://raw.githubusercontent.com/wireshark/wireshark/master/test/captures/rsasnakeoil2.pcap
curl -sSfLO https://raw.githubusercontent.com/wireshark/wireshark/master/test/keys/rsasnakeoil2.key
sha256sum rsasnakeoil2.pcap rsasnakeoil2.key
```

Observed **[Verified]**:

```
f3f74008e2585d35479b7a234010a584803c240d82723f1f857bac0eb8a8db57  rsasnakeoil2.pcap
4b1970677c88a558bda7ec37320ecbfa2f5f626ba9d0e04f279a63979a56f276  rsasnakeoil2.key
```

If your hashes differ, the upstream `master` branch has changed and your numbers will not match this unit. Stop and compare.

#### Step 1: Triage. What is it, and where do I look?

```bash
tshark -r rsasnakeoil2.pcap -q -z io,phs
tshark -r rsasnakeoil2.pcap -q -z conv,tcp
```

Observed **[Verified]**, trimmed:

```
tls   frames:33 bytes:22423          (nothing under tls; no http)
127.0.0.1:38713 <-> 127.0.0.1:443   37 frames  16 kB   12.37 s
127.0.0.1:38714 <-> 127.0.0.1:443    21 frames  7538 bytes  6.37 s
```

**Verdict (one sentence):** two TLS connections to port 443, with web traffic hidden inside. Look inside both connections, not at the packet list.

#### Step 2: Decide. Can the key work?

```bash
tshark -r rsasnakeoil2.pcap -Y 'tls.handshake.type==2' -V 2>/dev/null | grep "Cipher Suite:"
```

Observed **[Verified]**:

```
Cipher Suite: TLS_RSA_WITH_AES_256_CBC_SHA (0x0035)
Cipher Suite: TLS_RSA_WITH_3DES_EDE_CBC_SHA (0x000a)
```

Both start with `TLS_RSA_`, so the *server's private RSA key* is what protects the session secret. That is the non-PFS case, and a provided private key can open it. If a suite name said `ECDHE`, the same key would be useless.

```mermaid
flowchart TD
  A["pcap: tls frames, no http visible"] --> B{"ServerHello suite starts with TLS_RSA_ ?"}
  B -- "yes" --> C{"Key file provided by the challenge?"}
  B -- "no, ECDHE" --> X["Private key cannot decrypt: need a key log, else reason from metadata"]
  C -- "yes" --> D["tshark -o tls.keys_list:IP,PORT,http,KEYFILE"]
  C -- "no" --> Y["No key: metadata only"]
  D --> E{"http frames greater than 0 ?"}
  E -- "yes" --> F["--export-objects http,DIR"]
  E -- "no" --> G["Minute 6: recheck key file and cipher suite"]
  F --> H["file, then sha256sum"]
```

**Alternatives rejected:**

- `-z follow,tcp,ascii,0` would show only scrambled ciphertext.
- Sizes and timing are too coarse when the key is in hand.
- Using the GUI cannot be scripted.

#### Step 3: Decrypt and confirm

Anatomy of the option (flag, name, then four comma-separated fields):

| Piece | Meaning |
| --- | --- |
| `-o` | Override one preference for this run only |
| `tls.keys_list` | The preference name (the list of private keys) |
| `127.0.0.1,443` | Server address and port |
| `http` | Protocol to hand the decrypted bytes to |
| `rsasnakeoil2.key` | Path to the private key |

```bash
tshark -r rsasnakeoil2.pcap -o 'tls.keys_list:127.0.0.1,443,http,rsasnakeoil2.key' -Y http | head -3
```

Observed **[Verified]**:

```
   11   2.833071  127.0.0.1 → 127.0.0.1  HTTP 503 GET / HTTP/1.1
   19   2.944825  127.0.0.1 → 127.0.0.1  HTTP 5756 HTTP/1.1 200 OK  (text/html)
   21   2.964424  127.0.0.1 → 127.0.0.1  HTTP 471 GET /icons/jhe061.png HTTP/1.1
```

The same filter with no `-o` printed nothing. A hit count above zero (22 in the full run) is your proof that decryption worked.

> [!note] Old name  
> **[Inference]** Before Wireshark 3.0 the preference was called `ssl.keys_list`. If `-o` is rejected on an old build, check the preference name for your version.

#### Step 4: Export, then verify

```bash
mkdir out
tshark -r rsasnakeoil2.pcap -o 'tls.keys_list:127.0.0.1,443,http,rsasnakeoil2.key' -q --export-objects http,out
file out/*
sha256sum out/*
```

Observed **[Verified]** (11 files, trimmed):

```
out/%2f:             HTML document, ASCII text
out/apache_pb.png:   PNG image data, 259 x 32, 8-bit colormap, non-interlaced
out/back.gif:        GIF image data, version 89a, 20 x 22
out/blank.gif:       GIF image data, version 89a, 20 x 22
out/favicon.ico:     HTML document, ASCII text
out/jhe061.png:      HTML document, ASCII text
out/openlogo-25.jpg: HTML document, ASCII text
out/test(1):         ASCII text, with no line terminators
```

Three files named like images are really HTML. The server answered those requests with a 404 error page. `file` reads the first bytes, not the extension, so it catches this. Open `out/favicon.ico` and you see `<title>404 Not Found</title>`.

| File | sha256 |
| --- | --- |
| `%2f` (the `/` page) | `8689530e…96135c08` |
| `apache_pb.png` | `8fbb4375…90b72d37a` |
| `test2` | `b40e8d06…a3618f4d` |
| `test(1)` (12 bytes, `sdfsdfsdfsdf`) | `eac53dde…2153a8` |

> [!tip] Why these flags  
> `-q` silences the per-packet printout. `2>/dev/null` hides the harmless "Running as user root" warning (observed). `%2f` is how tshark names a request for `/`.

---

### Faded Example

New situation, same procedure. Your capture is `evidence.pcap`, the key is `server.key`, and the server is `10.0.0.5:8443`.

1. Hash first: `______ evidence.pcap server.key`
2. Confirm decryption: `tshark -r evidence.pcap ______ -Y http | wc -l`. What number means "go on", and what means "stop"?
3. Export: `tshark -r evidence.pcap ______ -q ______ out`
4. Verify: which two commands, and what do you look for?

> [!question] Fill in the four blanks (use your own paths and the 8443 port), then compare.

> [!check]- Answer & Why
>
> 1. `sha256sum evidence.pcap server.key`. Hash before touching anything, so you can prove the evidence did not change.
> 2. `-o 'tls.keys_list:10.0.0.5,8443,http,server.key'`. A result **greater than 0 means go on. Exactly 0 means stop** and re-triage, since you are not allowed to guess what is inside.
> 3. `-o 'tls.keys_list:10.0.0.5,8443,http,server.key' -q --export-objects http,out`. The `-o` must appear again. Each tshark run starts fresh, and a later command does not remember an earlier one.
> 4. `file out/*`, which checks magic bytes (is a ".png" really a PNG?), and `sha256sum out/*`, which pins the result for repeatability. Look for extension and format mismatches, like the three 404 pages above.
>
> **Why this works.** Decrypt-then-export is the same as the HTTP export you already knew. The only new part is the `-o` string, and the hit count is how you check that it worked.

---

### Boundary Conditions & Failure Modes

**Wrong hypothesis 2: "Decryption either fully works or fully fails."** It can work for some connections and not others.

| Experiment | HTTP frames | Result |
| --- | --- | --- |
| Full capture | 22 | All decrypted, 11 files |
| Only connection 0 (`-Y 'tcp.stream==0'`) | 12 | Partly decrypted, 6 files |
| Only connection 1 | 0 | Nothing |
| Full capture, frame 8 deleted (the key-exchange frame) | 0 | Nothing |
| Full capture, frame 6 deleted (ServerHello and certificate) | 0 | Nothing |

All **[Verified]**. **[Inference]** Connection 1 has no key-exchange message of its own (**[Verified]**: no handshake type 16 in that stream), so it appears to reuse the secret from connection 0's handshake. Connection 1 alone has no way to get that secret. Dropping the handshake frame kills both connections. **A capture that starts after the handshake is undecryptable** with a private key.

**Key-file trap [Verified].**

| Change | tshark result |
| --- | --- |
| Unrelated RSA key (`openssl genrsa`) | 0 frames, no error |
| Missing key file (tshark only) | 0 frames, no error message visible |
| Wrong port (`8443` instead of `443`) | Still 22 frames |

The wrong-port result surprised me. In 4.2.2 the key matched anyway, apparently via the server's certificate. **[Inference]** Do not use "wrong port" as your first explanation when you get zero hits. A missing, wrong, or non-RSA key is far more likely. Zero hits with no error is not "decryption failed loudly". It looks identical to "nothing there".

**The ECDHE limit.** A private key cannot open an `ECDHE` session. That needs a key log (ch05.it02) or a metadata-only approach.

**Repeatable script (bash, no Python).** Save this as `extract.sh`, then `chmod +x extract.sh`:

```bash
#!/usr/bin/env bash
# usage: ./extract.sh capture.pcap key.pem port outdir
set -euo pipefail
pcap=$1; key=$2; port=$3; out=$4
mkdir -p "$out"
sha256sum "$pcap'' ''$key"
n=$(tshark -r ''$pcap" -o "tls.keys_list:127.0.0.1,${port},http,${key}" -Y http 2>/dev/null | wc -l)
echo "decrypted http frames: $n"
[ "$n" -gt 0 ] || { echo "STOP: decryption not confirmed - re-triage"; exit 1; }
tshark -r "$pcap'' -o ''tls.keys_list:127.0.0.1,${port},http,${key}'' -q --export-objects ''http,${out}" 2>/dev/null
file "$out"/* | sed 's/^/  /'
```

Observed **[Verified]**: with the right key it printed `decrypted http frames: 22` and listed 11 files. With the unrelated key it printed `decrypted http frames: 0` then `STOP: decryption not confirmed - re-triage`. The script has the minute-6 stop rule built in. The script hardcodes `127.0.0.1` as the server address. Edit it for a real capture.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (set a 5-minute timer; no looking back)  
> From memory, write (a) the single command that decrypts and exports, and (b) the two verification commands. Run them on `rsasnakeoil2.pcap`. What three numbers or facts must you see?

> [!check]- Answer & Why  
> (a) `tshark -r rsasnakeoil2.pcap -o 'tls.keys_list:127.0.0.1,443,http,rsasnakeoil2.key' -q --export-objects http,out`  
> (b) `file out/*` and `sha256sum out/*`
>
> **Must see:** 11 files in `out`; the full capture gives 22 HTTP frames when you count with `-Y http`; and `jhe061.png`, `openlogo-25.jpg`, `favicon.ico` are reported as HTML, not images.
>
> **Why.** The count confirms decryption, the `file` output confirms the extraction, and the hashes make it repeatable. Skipping `-o` or the verification step is the two failure paths from earlier.

> [!question] Novel case (transfer)  
> A challenge gives you `capture.pcapng` and `keys.log` (a key log that the browser wrote). There is no private key. Write the decrypt-and-export command. Then say what changes in your triage decision.

> [!check]- Answer & Why  
> `tshark -r capture.pcapng -o 'tls.keylog_file:keys.log' -q --export-objects http,out`
>
> **[Inference]** The `tls.keylog_file` preference is the documented key-log counterpart of the RSA preference. I did **not** run this form in this lab, since the sample has only an RSA key, so confirm the hit count before trusting it.
>
> **What changes.** The ServerHello suite check no longer gates the decision, because a key log carries the actual session secrets and works for ECDHE too. Everything else stays the same: hash first, confirm hits above 0, export, `file`, `sha256sum`.

---

### Retention Anchors

**Decision triggers**

- TLS in the protocol hierarchy and no HTTP, plus a key file provided: check the ServerHello suite, then use `-o`.
- Suite starts with `TLS_RSA_`: a private key works. Suite starts with `ECDHE`: it does not.
- Zero hits at minute 6: recheck the key file and the cipher suite, then check that the handshake is in the capture.

**Invariants**

- Every tshark run needs its own `-o`. Nothing carries over.
- The hit count above 0 is your only proof of decryption.
- Verify exports with `file` and a hash, never by the extension.

**Common error traps**

- Reading zero hits as "no HTTP in the capture". It may mean a wrong key.
- Trusting `.png` or `.ico` names (3 of 11 here were 404 HTML pages).
- Using a capture that starts mid-connection and expecting the key to still work.

**Timed drill reminder.** Chapter 5 ends with writing the decrypt-and-export command from memory, against the clock.
