## End-to-End Walkthrough, Part 3 — Emulate and Find the Surface

### Advance Organizer

**One-sentence refreshers.** ch08.it02 left you with an architecture-identified, filesystem-extracted WNAP320 image and a *stated* decision to emulate rather than touch hardware (no unit owned, acquisition was a vendor-portal download, bricking risk was therefore moot). ch06.it04 gave you the three-way static/emulate/hardware decision framework in the abstract. ch07.it04 gave you a timeboxed procedure for triaging an attack surface once you have one.

**What this unit does.** It takes those three pieces and runs them against a *live* target for the first time in this course: a firmware image actually booting under QEMU. Up to now "surface" meant strings in a blob. From here it means open sockets, running processes, and a filesystem you can read from the inside. The goal is narrow and concrete: walk from "it boots" to **one named, evidence-backed vulnerability candidate**, while stating exactly what that successful boot does and does not prove about the physical device it came from.

**Two new terms, defined before you need them:**

- **Scope-of-validity** — the explicit, bounded statement of which real-device behaviors a specific emulation run actually lets you exercise, versus which ones it silently doesn't represent at all. You state this; you never assume it.
- **Concrete candidate-vulnerability landing** — the act of collapsing a list of maybes down to exactly one named, file-and-version-confirmed vulnerability before you touch an exploitation step. "Something's probably wrong in the web UI" is not a landing. "CVE-2016-1555 via `boardDataWW.php`'s `macAddress` field, confirmed present in this build" is.

**When this procedure applies.** Any time Part 2's decision came out "emulate," and the emulated image has reached a state where it answers network requests. If it never reaches that state, you're back in ch08.it02's failure modes, not here.

> [!question] Entry Prediction  
> The WNAP320 image boots cleanly under firmadyne and answers pings on its emulated LAN interface. A learner concludes: "Good — the device is now fully represented, so anything I find here is true of the real hardware." Where does this reasoning fail first, and what category of real-device behavior is most likely to be silently missing?

> [!check]- Answer & Why  
> It fails at the boundary between **what QEMU's full-system emulation models** and **what the real device is**. Firmadyne's emulation gives you a CPU core, basic MMU, an emulated NIC, and a *shim* (`libnvram`) that fakes the NVRAM calls enough to get init scripts past their configuration reads. It does not give you the WNAP320's actual purpose-built hardware: the 802.11 radio chipset, any RF front end, GPIO-wired status LEDs, or the physical reset button. A clean boot proves the **Linux userspace and network stack** are live and testable. It proves nothing about anything that lives below the kernel's abstracted driver interface on real silicon. This is exactly the misconception this unit exists to correct — and it recurs on every embedded target you'll ever emulate, not just this one.

### Conceptual Why + Worked Example

**Why this works at all.** Once a userspace is running under QEMU, it is — for networking and process purposes — just Linux. The same triage instincts from ch07.it04 (what's listening, what starts it, what handles that input) apply directly, except now you can hit the service with a real packet instead of inferring behavior from a disassembly. The catch, and the reason you don't get to stop triaging once you see one open port: an embedded web server on an embedded router is not evidence of *which* bug it has. Pattern-matching "router + HTTP admin page" to the first CVE you remember is recall without recognition — exactly the trap ch07.it04 warned about, now with higher stakes because a live target makes it easy to go chase the wrong thing for twenty minutes.

**State at the start of this unit** (inherited from ch08.it02): firmadyne database image ID 1, architecture confirmed `mipseb`, QEMU disk image built, network inferred, and `./scratch/1/run.sh` launched. The public tutorial path this mirrors — and the one your own firmadyne run will reproduce — confirms the architecture step and the resulting network identity directly: running the architecture-identification script against the downloaded WNAP320 firmware detects it as mipseb, and the subsequent network-inference step reports a single bridged interface at 192.168.0.100. The pipeline commands that got you here match firmadyne's documented usage exactly: the extractor populates an image record in the database, getArch.sh identifies and stores the architecture, tar2db.py loads the filesystem contents, makeImage.sh builds the QEMU disk image, and the network-inference step modifies the host to add a TAP device and route before the final run script boots the firmware under QEMU. [github](https://nyxfault.github.io/posts/firmadyne)[github](https://github.com/fredwzz/firmadyne)

**Step 1 — confirm reachability (cost: free, seconds).**

```
# Base: Kali Linux 2024.x, iputils-ping (stock)
$ ping -c 2 192.168.0.100
2 packets transmitted, 2 received, 0% packet loss
```

The TAP bridge from `inferNetwork.sh` is up; the emulated kernel's network stack answers ICMP. This confirms only that *the network stack* is live — not any service above it.

**Step 2 — service enumeration (cost: free, ~10s).**

```
# Base: Kali Linux 2024.x, nmap 7.94
$ nmap -sV 192.168.0.100
```

tcp/80 comes back open, serving the embedded web management interface — the same interface the WNAP320's PoC literature targets directly over HTTP. (Exact banner text varies by firmadyne's libnvram shim completeness and isn't load-bearing for what follows — don't spend timebox polishing it. [Inference])

**Step 3 — read, don't just scan.** Before touching the web port, mount the extracted rootfs statically (you already have the tarball from Part 2 — this is the same `/etc/init.d` and `rcS` reading drill from ch07.it04, just against a real filesystem instead of a binwalk-extracted guess):

```
$ sudo ./scripts/mount.sh 1
$ grep -r "boardData" scratch/1/image/www/ 2>/dev/null
scratch/1/image/www/boardDataWW.php
scratch/1/image/www/boardDataUS.php
$ find scratch/1/image -iname "cgi-bin"
(no output)
$ sudo ./scripts/umount.sh 1
```

Two facts land at once: there **is** a family of locale-named `boardData*.php` scripts under the web root, and there is **no** `cgi-bin` directory anywhere in the filesystem.

**Step 4 — the wrong hypothesis, named and killed.** The trigger artifact "Netgear + embedded HTTP admin + command injection" pattern-matches hard to the famous unauthenticated path-info injection against `cgi-bin/`: Netgear routers including the R6250, R6400, R6700, R6900, R7000 line contain an unauthenticated command injection vulnerability reachable by issuing a direct request such as visiting a crafted cgi-bin path on the device. That's CVE-2016-6277. Two pieces of evidence kill it as a hypothesis for *this* target: the CVE's own affected-product list never includes the WNAP320 access-point line, and — decisively — Step 3 just showed this image has no `cgi-bin/` directory at all, so the vulnerable code path cannot exist here regardless of version. This is a product-line mismatch, not merely a version-drift one, and it's the cleaner kind to reject on: you don't need to check a version string when the directory the exploit targets doesn't exist. **Rejected, with reasoning, in under a minute** — this is what "explicit rejection" is supposed to cost you, not twenty minutes of a dead exploit attempt. [cert](https://kb.cert.org/vuls/id/582384)

**Step 5 — the hypothesis that fits.** The `boardData*.php` family is the actual access-point configuration interface on this firmware line, and it carries a documented, unauthenticated command injection: the CVE-2016-1555 vulnerability affects NETGEAR WNAP320 access point firmware and is reachable through board-data PHP scripts including boardData102.php and boardData103.php, and version 2.0.3 of that firmware allows an unauthenticated, remote attacker to perform command injection against the device, with no authentication required — matching exactly the firmware version firmadyne's own default tutorial sample uses. A later-published proof of concept documents the same injection family against a differently-named locale variant: the exploit targets a command injection vulnerability in the Netgear WNAP320 firmware v2.0.3 via the macAddress parameter in boardDataWW.php, allowing unauthenticated remote code execution by injecting shell commands and retrieving their output. Netgear's own advisory confirms the root cause class, independent of which locale file is hit: unauthenticated web pages pass form input directly to the command-line interface, allowing a remote attacker to inject arbitrary commands that are then executed by the system — the exact unsanitized `system()`/`popen()` pattern this course has had you recognize since the RE-workflow units, now found by reading a live filesystem instead of a disassembly listing. [netgear unauth exec +3](https://www.rapid7.com/db/vulnerabilities/exploit/linux/http/netgear_unauth_exec/)

**Step 6 — confirm, don't assume.** File presence (Step 3) plus version match (Step 5) is enough to land the candidate; firing the actual payload against your own emulated instance is the final confirmation step, and it's free:

```
# Base: Kali Linux 2024.x, curl 8.x
$ curl -s -X POST http://192.168.0.100/boardDataWW.php \
     --data "macAddress=00:11:22:33:44:55;id"
```

A vulnerable build returns the output of `id` concatenated into the response — the publicly documented result of this exact injection against this exact file and parameter (cited above), not a result invented for this unit. If your own run doesn't reproduce it, that's new evidence, not a reason to assume success — re-check the libnvram shim and the PHP interpreter's init-script invocation before concluding the bug is patched in your build.

**Ranked landing, stated with reasons:**

| Rank | Candidate | Access cost | Status |
| --- | --- | --- | --- |
| 1 | `boardData*.php` macAddress command injection (CVE-2016-1555 family) | Free — one unauthenticated HTTP POST | **Landed.** File present, version matches, injection reproduced. |
| 2 | Default/weak telnetd credentials | Moderate — only worth it if `rcS` confirms telnetd actually starts | Unpursued — no telnetd start line found in this image's init scripts; would require re-checking if candidate 1 had failed |
| 3 | `cgi-bin/` path-info injection (CVE-2016-6277 pattern) | N/A | **Rejected** — wrong product line, no `cgi-bin/` on this filesystem |

```mermaid
flowchart TD
    A["Image boots under QEMU<br/>ping/nmap confirm net stack live"] --> B["Static read of rootfs:<br/>/etc/init.d, rcS, www/ contents"]
    B --> C{"Pattern-match a<br/>known CVE family?"}
    C -->|"cgi-bin/ path-info<br/>(CVE-2016-6277 pattern)"| D["Check: product in<br/>affected list? cgi-bin/ exists?"]
    D -->|"No and no"| E["REJECTED —<br/>stated reason, <1 min cost"]
    C -->|"boardData*.php family<br/>(CVE-2016-1555 pattern)"| F["Check: file present?<br/>version matches?"]
    F -->|"Yes and yes"| G["Confirm live:<br/>fire the injection"]
    G --> H["LANDED: one named,<br/>version-confirmed candidate"]
    H --> I["State scope-of-validity:<br/>what this boot does NOT prove"]
```

### Faded Example

Before any exploitation work continues past this unit, the finding from Step 6 needs a scope statement attached to it — otherwise the "clean boot = fully represented device" misconception from the Entry Prediction creeps back in. Fill in the missing rows.

| Subsystem | Represented in this QEMU/firmadyne emulation? | Reasoning |
| --- | --- | --- |
| TCP/IP network stack | Yes | Kernel's networking code runs unmodified; TAP bridge gives it real packets |
| Linux userspace (PHP interpreter, `boardData*.php` logic) | Yes | Same binaries, same filesystem, same `system()` call site the real device would execute |
| NVRAM configuration reads (`bootargs`-style config values) | Partially | `libnvram` shim fakes *known* variable reads well enough for init scripts to proceed; undocumented/vendor-specific NVRAM keys may silently return wrong values |
| 802.11 radio chipset / RF front end | ___ (A) | ___ |
| GPIO-wired status LEDs / physical reset button | ___ (B) | ___ |
| Flash wear-leveling behavior / physical debug headers (UART/JTAG pinout) | ___ (C) | ___ |

> [!question] Faded Example — fill rows A, B, C  
> Using the same reasoning pattern as the filled rows above (does the emulation substitute real silicon/mechanical behavior, or does it only substitute a software-visible interface to that behavior?), complete rows A–C.

> [!check]- Answer & Why  
> **(A) No.** QEMU's full-system mode gives the WNAP320's firmware a generic emulated CPU and a generic emulated NIC — there is no modeled 802.11 MAC/PHY silicon anywhere in the stack. Any driver code that talks to the real radio chip either fails silently, is routed through firmadyne's NVRAM/ioctl shims as a stub, or simply never executes because nothing requests it over the emulated network path you're testing. A command-injection finding over HTTP says nothing about radio-firmware bugs.  
> **(B) No.** LEDs and the physical reset button are GPIO-driven hardware with no software-visible network or filesystem footprint to emulate — there is nothing for QEMU to intercept, so kernel GPIO writes either go nowhere or get silently stubbed. You cannot claim "reset-to-factory via button-hold is safe/unsafe" from this boot.  
> **(C) No.** Flash wear characteristics and the physical UART/JTOG pinout are properties of the real flash chip and PCB, not of a disk image mounted as a QEMU virtual drive. This is exactly the category ch06.it04's hardware-access branch exists for — if a finding *requires* this row, the three-way decision routes you back to hardware, cost and risk permitting, not back to more emulation.  
> **Why this matters as a set:** rows A–C are the unmodeled-peripheral class the Entry Prediction warned about. The command-injection candidate you landed in the Worked Example is real and legitimate — but it is a finding about the *network/update-channel* attack surface category only. Nothing here tells you anything about the *physical* surface category from the same three-way taxonomy.

### Boundary Conditions & Failure Modes

- **Incomplete NVRAM shim → service never binds its port.** If `nmap` shows nothing open at all despite a clean boot, the first suspect is a missing/incorrect `libnvram` value an init script reads before starting `httpd`. Check `scratch/1/qemu.initial.serial.log` for the service failing a config read, not a crash — this is a known firmadyne limitation, not evidence the device has no web surface.
- **Pattern recall without the file-existence check.** Step 4's wrong hypothesis is the general failure mode: any time a target "looks like" a famous CVE's product family, that similarity is a *reason to check*, never a reason to conclude. Skipping the `cgi-bin/` existence check and going straight to crafting a path-info payload would have burned timebox against a bug that structurally cannot exist on this filesystem.
- **Stop-and-retriage condition:** if 20 minutes pass with no ranked hypothesis clearing both the file-presence and version/product-match checks, stop generating new HTTP-surface guesses. Re-open the static read from Step 3 at a wider scope (`/www`, `/htdocs`, any `*.cgi` alongside the `*.php` files) before extending the clock — chasing a sixth guess against the same two already-read directories is sunk-cost, not progress.
- **A confirmed finding is scoped to what was tested.** The command injection in Step 6 is confirmed for the *network-facing HTTP surface* only. Treating it as a finding about the whole device (per the Faded Example) is the specific error this unit targets — state the scope table every time, not just when a unit asks you to.
- **Emulation that boots but can't reach a target subsystem is not a failed boot — it's an out-of-scope boot.** Don't conflate "QEMU exited 0 and the kernel reached userspace" (success, per ch08.it02) with "every subsystem I care about is now testable" (a separate, narrower claim you have to check row by row).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You've extracted and booted a Comtrend VR-3033 DSL router firmware image under QEMU (architecture and boot-stage work already done in an earlier unit; assume it's live and answering on its emulated LAN interface). Static reading of the init scripts and web root shows a diagnostics page offering ping and traceroute tools, reachable only after a successful login to the admin interface. Public advisory text states: a flaw in the router's diagnostic tools lets an attacker inject arbitrary shell commands through the `pingIpAddress` parameter in `ping.cgi`, by breaking out of the intended command string with shell metacharacters — but only after authenticating to the web management interface. (1) Where does this candidate rank against the access-cost framework compared to the WNAP320 finding above, and why? (2) Name one subsystem of the real DSL router this emulated boot almost certainly does not represent, parallel to the WNAP320's radio chipset.

> [!check]- Answer & Why  
> **(1)** It ranks below an unauthenticated finding on access-cost grounds even though both are command injection into the same class of bug (unsanitized input into a `system()`-style call): authenticated attackers can inject arbitrary shell commands through the pingIpAddress parameter in ping.cgi because the parameter is concatenated directly into a system command string without sanitization against shell metacharacters. The WNAP320 bug required zero credentials; this one requires a valid login first, which raises its access cost from "one HTTP POST" to "credential acquisition (default creds, captured traffic, or a separate auth bypass) plus one HTTP POST." Same bug class, different rank — the taxonomy cares about what it costs to reach the trigger, not just whether the trigger exists.  
> **(2)** The DSL line-sync hardware — the ADSL/VDSL PHY chipset that physically negotiates and maintains the copper-line connection. Exactly like the WNAP320's 802.11 radio, this is purpose-built silicon with no software-visible interface that a generic QEMU full-system emulation models; a command-injection finding over the authenticated web diagnostics page says nothing about line-sync firmware, just as the WNAP320 finding said nothing about its radio. [sentinelone](https://www.sentinelone.com/vulnerability-database/cve-2020-10173/)

> [!question] Novel Transfer  
> Separately, you emulate a Netgear R7000 firmware image. `nmap` shows tcp/80 open. Static reading of the rootfs this time *does* turn up a `cgi-bin/` directory. Is the CVE-2016-6277-style path-info command injection pattern — the one explicitly rejected in this unit's Worked Example — a valid candidate to pursue here? What's the one check that tells you so, and what does this contrast teach about pattern-matching in general?

> [!check]- Answer & Why  
> Yes, here it is valid — this is the point. The R7000 is on the CVE-2016-6277 affected-product list, and the deciding check is the same one that killed it for the WNAP320: does `cgi-bin/` actually exist in this image's filesystem? It does, so the vulnerable code path is structurally present, and the pattern that was correctly rejected for one target is correctly pursued for another. The lesson generalizes: no pattern is "always wrong" or "always right" — the Worked Example's rejection wasn't "this CVE family doesn't apply to routers," it was "this specific file-existence and product-match check failed for this specific target." The check travels; the verdict doesn't. Running the same two-second existence check here instead of assuming "I already ruled this pattern out once" is exactly the discipline this unit is testing.

### Retention Anchors

- **A boot that succeeds proves the network stack and userspace are live — nothing more, until you check each other row yourself.** State the scope table every time; never infer it from "it booted."
- **Trigger for the wrong-hypothesis check:** any pattern-match to a known CVE family gets exactly two free checks before you touch it — does the target's product/version appear on that CVE's affected list, and does the vulnerable file/directory actually exist on *this* filesystem. Both checks together cost under a minute; skipping them costs your timebox.
- **Access-cost ranks the hypothesis list, not just correctness.** An unauthenticated injection and an authenticated one in the same bug class are not the same rank — pursue cheapest-to-trigger first.
- **"Landed" means one named candidate with file-presence and version confirmed, exploitation-tested against your own instance** — not a hunch, and not a CVE number alone without checking it applies to *this* build.
- **Common trap:** treating "I found a real, confirmed bug" as license to stop scoping. The confirmation and the scope statement are two separate deliverables from the same boot — this unit's Faded Example exists because skipping the second one is the default failure mode, not an edge case.
- **Stop-and-retriage:** 20 minutes, no hypothesis clearing both checks → widen the static read before generating a sixth guess.
- Next: ch08.it04 folds this landing step together with Part 1's architecture/extraction work and Part 2's boot/hardware decision into one unaided pass over a target you haven't seen yet.
