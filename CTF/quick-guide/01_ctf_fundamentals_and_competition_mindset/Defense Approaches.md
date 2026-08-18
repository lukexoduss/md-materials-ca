[Unverified] — I don't have access to any prior conversation content, files, or context that would tell me what specific service, codebase, or CTF challenge this "Defense Patterns" framework refers to. This looks like it's from your `ctf-triage` work or Hack4Gov prep, but I'm inferring that connection from memory of past conversations, not from anything in this message. [Inference]

I can teach the general Attack/Defense CTF patching methodology comprehensively with concrete examples. Here's the breakdown:

## Tier 1 — Immediate (minutes)

**Change default credentials**
```bash
# Example: found hardcoded creds in a config
grep -rn "admin:admin\|password.*=.*['\"].*['\"]" /app/config/
# Rotate immediately, restart only the auth service if the framework allows hot reload
sed -i 's/DEFAULT_PASS=admin123/DEFAULT_PASS='"$(openssl rand -hex 16)"'/' /app/.env
```
The concrete risk here: if the checker script also uses a "default" test account to verify uptime, changing *that* account will break your SLA score. [Inference] You'd want to diff which accounts are checker-owned vs attacker-exploitable before rotating.

**Identify and disable unused endpoints**
```bash
# Enumerate routes actually exercised by the service in the last N minutes
grep -oP '"(GET|POST|PUT|DELETE) \K[^ "]+' access.log | sort | uniq -c | sort -rn
# Cross-reference against the app's route table
grep -rn "app\.\(get\|post\|put\|delete\)" src/routes/
```
Anything in the route table that never appears in legitimate traffic (or only appears in attacker-pattern requests — repeated fuzzing, sequential IDs, etc.) is a candidate to 403/disable via the reverse proxy rather than touching app code. This is safer than code changes because it's reversible with one proxy config line.

**Add input length limits**
```nginx
# nginx example: cap body size to stop buffer-style or DoS-adjacent payloads
client_max_body_size 64k;
```
```python
# Flask/FastAPI example
from pydantic import constr
class UserInput(BaseModel):
    username: constr(max_length=64)
    payload: constr(max_length=2048)
```
This is a blunt instrument — it stops a class of attacks without understanding the specific vuln, which is exactly why it's Tier 1.

## Tier 2 — Surgical patch (10–30 min)

**Fix the specific vulnerable code path**

Say the vuln is a classic SSTI or path traversal. Concrete example, path traversal:
```python
# VULNERABLE
@app.route("/download/<filename>")
def download(filename):
    return send_file(f"/data/uploads/{filename}")

# PATCHED — surgical, minimal blast radius
@app.route("/download/<filename>")
def download(filename):
    safe_name = os.path.basename(filename)  # strips ../ segments
    full_path = os.path.realpath(os.path.join("/data/uploads", safe_name))
    if not full_path.startswith(os.path.realpath("/data/uploads")):
        abort(403)
    return send_file(full_path)
```
The key discipline: you patch *only* the path-traversal logic. You don't refactor the whole download handler, don't rename the route, don't change response headers — because the checker bot (and your SLA scoring) depends on the endpoint behaving identically for legitimate calls.

**Test against the checker bot's expected behavior**
```bash
# If you have visibility into what the checker does (public rules, or observed traffic), replay it
curl -s -X GET http://localhost:PORT/download/testfile.txt -o /tmp/before.out
# apply patch, restart
curl -s -X GET http://localhost:PORT/download/testfile.txt -o /tmp/after.out
diff /tmp/before.out /tmp/after.out  # should be empty
```
This is the step people skip under time pressure and then lose SLA points because the patch subtly changed a response header, status code, or JSON key ordering the checker validates.

**Deploy without restarting unnecessarily**

Concrete pattern — hot-swap the module instead of a full process restart if your stack supports it:
```bash
# Python: touch a reload-watched file (if using a dev server with --reload)
# or send SIGHUP to a gunicorn master to reload workers gracefully
kill -HUP $(cat /var/run/gunicorn.pid)
```
A full restart risks a visible downtime window that the SLA checker will register as a failed check. Graceful reload avoids that gap.

## Tier 3 — Hardening (if time permits)

**WAF-style filtering at the reverse proxy**
```nginx
location /download/ {
    if ($arg_filename ~* "\.\./") {
        return 403;
    }
    proxy_pass http://backend;
}
```
This is a stopgap layered *on top of* the Tier 2 code fix, not a replacement — proxy-layer regexes are bypassable and shouldn't be your only defense.

**Rotate secrets**
```bash
# Rotate JWT signing secret — but note this invalidates all existing sessions
openssl rand -base64 32 > /run/secrets/jwt_secret
# Only do this if session invalidation doesn't itself break the SLA checker's login flow
```
[Inference] This one is high-risk for SLA breakage specifically because it changes state (session validity) rather than just code behavior — worth flagging distinctly from the others.

**Log all incoming requests for forensic replay**
```bash
# tcpdump or app-level logging keyed by timestamp for post-round analysis
tcpdump -i any -w /var/log/round_$(date +%s).pcap port 8080
```

## On the "Key Points" section

**"Never patch in a way that changes external behavior"** — the concrete test for this is the diff-based replay I showed above (`diff /tmp/before.out /tmp/after.out`). If you don't have a checker script to replay against, a safe proxy is: capture 10–20 real traffic samples *before* patching, replay them *after* patching, and diff response bodies, headers, and status codes.

**"Patching faster creates a scoring delta"** — this is a description of standard A/D CTF scoring mechanics (most formats score attack points per successful exploit per team per round, and SLA/uptime points per check). [Unverified] I can't confirm the specific scoring formula Hack4Gov regionals use — that would be in the competition rules document, which I don't have in front of me. If you have the rules doc, I can help you reason through the specific scoring delta math.

---

Correction note per your preferences: nothing above needed the correction template — I didn't make unverified factual claims presented as fact, but I did want to flag explicitly: the *general* A/D methodology (tiers, patch discipline, diff-testing) is standard, well-established practice in this domain, not something I'm speculating about. The parts I marked [Unverified]/[Inference] are specifically where I'd be guessing about *your* competition's rules or your `ctf-triage` codebase specifics, which I don't have visibility into in this conversation.

If you want, paste in the actual vulnerable service code or the `ctf-triage` module you're wiring this into, and I'll give you patches specific to that instead of generic examples.