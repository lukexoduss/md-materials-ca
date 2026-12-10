## Where Firmware Comes From

### Advance Organizer

Chapter 3 is about turning a firmware blob into something you can exploit: acquire it, extract its filesystem, find the bug. This unit is step zero — the step most novices skip past by assuming it's already solved. In CTF 11 you will regularly be handed a prompt like "here is a router model, find the vuln" with no attached file. The wrong reflex is to reach for a soldering iron. The right reflex is to run a cost-ranked checklist before touching the device at all.

**One-sentence refresher (ch01.it02 — The Embedded Attack Surface Map):** that unit sorted ways to *attack* a device into physical, network, and update-channel categories and ranked them by how much access each one costs you to reach; this unit reuses that exact cost logic, but applies it to a different question — not "where do I attack" but "where do I get the blob."

By the end of this unit you can look at any CTF 11 device/firmware prompt and name, in order, which acquisition channel you'd try first, second, and third — and state in one sentence why the order is not arbitrary.

**Next unit preview:** once you have a blob, ch03.it02 covers carving its partitions apart. Nothing about partition boundaries belongs here yet.

> [!question] Entry Prediction  
> A CTF 11 challenge gives you only this: "TP-Link Archer C7, firmware version unknown, find the backdoor." No file is attached, no device is in front of you yet. Before reading further, commit to an answer: what is the *very first action* you take, and why?

> [!check]- Answer & Why  
> The first action is a vendor-site lookup — search TP-Link's public support/download page for the Archer C7's firmware archive — **before** assuming you need the physical router. Most consumer router vendors host every firmware version they've ever shipped, free, no account, no purchase, specifically so support staff and customers can self-serve. If you guessed "acquire the device and desolder the flash chip," hold that thought — the Mechanism section below explains exactly why that instinct is backwards, and when it's finally correct.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** The Damn Vulnerable Router Firmware project (DVRF, Zachary Cutlip/Praetorian) is a real, publicly archived training target built from an actual Netgear-derived image. Nobody practicing on DVRF buys a Netgear router and desolders its flash chip — the project ships the firmware image (and, for the hardware-dump exercises, pre-captured raw flash dumps) directly for download. The lesson generalizes: a huge fraction of real router/IoT research — including published work against Netgear and TP-Link product lines — starts with the vendor's own public download portal (`netgear.com/support/download`, `tp-link.com` downloads), not with a workbench.

**Representational.** Three channels, ranked by what they cost you:

| Channel | What it requires | Typical time cost | Money cost | Skill floor | Risk |
| --- | --- | --- | --- | --- | --- |
| Vendor portal download | A web browser, the model/hardware-revision number | Minutes | $0 | None | None |
| Update-channel capture | Network position between device and update server, a capture tool | Tens of minutes–hours | $0 (free tools) | Packet-capture literacy | Low (non-destructive) |
| Physical flash dump | The physical device, a flash-read tool, solder/clip skill | Hours–days | ~$10–30 (programmer+clip) | Moderate hardware skill | Can brick the device |

**Abstract invariant.** State it as a rule: **try channels in ascending cost order and stop at the first one that yields a usable blob.** The ordering isn't a style preference — it falls directly out of who built each barrier and how hard they tried to keep you out (next section).

### First-Principles Mechanism & Misconceptions

**Why the ordering is causal, not conventional.** Each channel's cost is set by *who controls access to it and what they built it for*:

- A vendor support portal is built *for* mass public redistribution — it has essentially zero access barrier by design, because the vendor wants anyone with the device to be able to self-serve a firmware update without calling support.
- An update/OTA channel is built for the *device*, not for you — reaching it requires putting yourself in the data path (same network segment, ARP/DNS position, or a proxy the device is configured to trust), which is a real but modest barrier, solvable with free software (Wireshark, `mitmproxy`) and no hardware.
- The flash chip itself is the vendor's *last* line of distribution control — getting data off it bypasses every software-level barrier the vendor built, which is why it demands physical tooling, destructive risk, and the most skill.

Cost rises with how deliberately the vendor tried to keep that channel closed. That is the invariant from the previous section, justified.

**Misconception — Predict → Refute → Repair.**

- **Predict (the common wrong hypothesis):** "Embedded firmware always has to be pulled off the chip — that's what makes it 'hardware' hacking."
- **Refute (the evidence that kills it):** DVRF ships ready-made images; OWASP IoTGoat (a deliberately-insecure OpenWrt-based training firmware) is downloadable outright, and one of its intentionally planted weaknesses is an OTA update flow that leaks the firmware in plaintext over HTTP — you can capture it with `tshark` without ever opening the device. Published router research routinely cites "downloaded from vendor support page" as the acquisition step. If desoldering were mandatory, none of this tooling or published work would exist in its current, low-cost form.
- **Repair (the corrected procedure):** Always run the vendor-portal check first (timebox ~10 minutes), then the update-channel check (timebox ~30–45 minutes), and treat a physical dump as the fallback you reach *only* after both cheaper channels have been genuinely exhausted — not the default starting move.

**Boundary condition — when physical dump is actually the right call:** the vendor never published that firmware version publicly (common on enterprise/industrial embedded gear, not consumer routers), the update channel is encrypted/authenticated end-to-end so capture yields nothing usable, or you specifically need to verify what's *actually flashed* on a suspect unit rather than what the vendor *claims* ships (tamper/implant investigation). DVRF and RHme-series (Riscure's retired hardware CTFs, publicly archived after each competition closed) both include scenarios built around this exact boundary — they deliberately don't publish every image, so the physical-dump path is the intended one for part of the challenge set. [Unverified: exact current repository path/availability of the RHme series — confirm before citing a URL in a writeup.]

### Contrasting Cases

| Case | Prompt detail | Correct channel | Why |
| --- | --- | --- | --- |
| A. TP-Link Archer C7 vuln-hunt | Vendor actively sells this model | Vendor portal | Public support page hosts every firmware version for free |
| B. OWASP IoTGoat OTA review | No public firmware repo; device does self-update | Update-channel capture | Intentional plaintext OTA — `tshark`/`mitmproxy` sees the blob in transit |
| C. DVRF "no-network-firmware" variant | Challenge states firmware was intentionally pulled from public hosting | Physical flash dump | Boundary condition met — cheaper channels are closed by design |
| Non-example (wasted cost) | Same as Case A, but learner buys a CH341A programmer and desolders the flash chip anyway | — | Vendor portal would have worked in 5 minutes; the hardware step cost hours and risked bricking the unit for no gain |

**Free-equivalent / hardware-required labels, both paths shown:**

- *Update-channel capture (software only, free):* on Kali 2024.x, `tshark -i eth0 -f "tcp port 80" -w ota_capture.pcap` while the test device performs a manual "check for update," then reopen in Wireshark and follow the HTTP stream. Expected observed behavior: a plaintext HTTP GET for a `.bin`/`.img` file, followed by the file bytes in the response — this is the documented class of weakness IoTGoat is built to demonstrate.
- *Physical flash dump — labeled HARDWARE-REQUIRED:* CH341A USB SPI programmer (~$10) + SOIC8 test clip, `flashrom` (Debian/Kali package `flashrom`, 1.2+): `flashrom -p ch341a_spi -r dump.bin`. Observed behavior per the tool's documented operation: it reports the detected chip ID, then a read-progress indicator, finishing with the dump written to `dump.bin`.
- *Physical flash dump — FREE SIMULATOR equivalent (no hardware owned):* DVRF's packaged raw flash dumps let you practice every step *after* acquisition (identification, analysis) using a captured log of a real extraction, without owning a programmer.
- *Vendor portal:* no tool needed beyond a browser; once downloaded, `file firmware.zip` / `unzip -l firmware.zip` confirms you received a real archive before moving on — reusing the already-established `file`/`strings` triage habit, not a new technique.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Explain in one or two sentences *why* the physical-flash-dump channel costs more than the update-channel capture, in terms of who built the barrier.

> [!check]- Answer & Why  
> The update channel is a barrier the vendor built loosely (it has to let the device itself through, so a well-positioned observer rides along almost for free). The flash chip is the vendor's last, most deliberate control point — getting data off it means defeating physical packaging and soldering, not just network position, which is why it demands tools, skill, and risk the other two don't.

> [!question] Discrimination  
> A CTF 11 prompt says: "Device is an unreleased prototype; the vendor's website has no public downloads, and the device doesn't phone home for updates at all." Which channel is left, and what does that tell you about the boundary condition?

> [!check]- Answer & Why  
> Physical flash dump — both cheaper channels are structurally closed (no public distribution, no update traffic to intercept), which is precisely the boundary condition under which the highest-cost channel becomes the *correct* first move, not a fallback.

> [!question] Novel transfer  
> You're handed a smart thermostat and told only "find the firmware." You discover its companion phone app fetches a signed update package over HTTPS with certificate pinning. Does this change your triage order, and why?

> [!check]- Answer & Why  
> Pinned HTTPS makes the update-channel capture effectively as costly as (or costlier than) a physical dump, since standard MITM capture won't see plaintext bytes. The cost table isn't fixed per channel-type in the abstract — it's re-evaluated per device. Here, vendor-portal check still goes first; if that fails, physical dump may actually outrank update-capture for *this specific device*, even though the general-case ordering put capture second.

> [!question] Spiral link (ch01.it02)  
> The Attack Surface Map ranked physical, network, and update-channel attack surfaces by access cost. State, in one sentence, how that same ranking logic reappears in this unit under different labels.

> [!check]- Answer & Why  
> The three *acquisition* channels (vendor portal, update-channel capture, physical flash dump) map onto the same cost hierarchy as the three *attack surface* categories from ch01.it02 — "vendor portal" is essentially the zero-cost case the attack-surface map didn't need to name (the vendor hands you access), while update-channel and physical dump directly mirror the network-surface and physical-surface cost tiers already learned.

### Retention Anchors

- **Primitive:** three acquisition channels — vendor portal, update-channel capture, physical flash dump.
- **Causal edge:** acquisition cost is set by how deliberately the vendor restricted that channel — looser-built barriers cost less to pass.
- **Procedure:** triage in ascending cost order, timebox each stage (~10 min portal, ~30–45 min capture), stop and re-scope toward hardware only once both are genuinely exhausted or structurally unavailable.
- **Refuted misconception:** "firmware always requires desoldering the flash chip" — killed by DVRF/IoTGoat's free, no-hardware acquisition paths and by ordinary vendor-portal practice in published router research.
- **Boundary condition retained:** physical dump is correct, not wasteful, exactly when the vendor never published the image *and* the update channel is closed or encrypted beyond cheap capture.



Create a doc
