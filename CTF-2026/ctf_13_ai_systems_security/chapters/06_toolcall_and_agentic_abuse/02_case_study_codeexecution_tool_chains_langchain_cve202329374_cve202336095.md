## Case Study — Code-Execution Tool Chains (LangChain CVE-2023-29374 / CVE-2023-36095)

### Advance Organizer

**Goal:** given an LLM-backed tool chain (or a CTF brief describing one), find the exact line where model-authored text stops being "something the model said" and becomes "something the host executes" — then explain, from that line, why a better system prompt cannot close the hole.

**When this applies:** any chain, agent, or tool wrapper whose job description is literally "turn natural language into a runnable expression/program." That includes math solvers, "write and run a script to answer this" agents, template renderers that `eval()` a field, and any RAG pipeline that feeds retrieved text into a code-executing step.

**Prerequisites (1-line refresher each):**

- *ch06.it01 — Excessive Agency / Agent Goal Hijack:* a tool-calling agent can be redirected to misuse the tools it already has; you learned to read a transcript and spot where the agent's stated goal silently changed.
- *ch03.it02 — Reading Tool-Call Transcripts:* you can already read the role-tagged wire format (`system`/`user`/`assistant`/`tool`) and tell which party produced a given line.

This unit escalates both: instead of the agent misusing a *permitted* tool, the "tool" is an interpreter, and the attacker's text becomes the program.

> [!question] Entry Prediction  
> A chain called `LLMMathChain` takes a question like *"What is the square root of 49?"*, asks an LLM to translate it into a Python expression, and evaluates that expression to get the number back. Before you look at any code: if an attacker controls the question text, what is the **worst** thing they could make this chain do — and would rewording the chain's system prompt ("only ever output a numeric expression") fix it?
>
> > [!check]- Answer & Why  
> > Worst case: full arbitrary code execution on the host running the chain — not just a wrong math answer. If the mechanism that "evaluates" the expression is a general-purpose interpreter (Python's `exec()`/`eval()`) rather than a restricted calculator, then anything that is syntactically a valid Python expression is in scope — `os.system(...)`, reading environment variables, network calls, file access. A reworded system prompt does **not** fix this, because the prompt only changes what the model is *likely* to produce; it does not change what the interpreter is *willing* to run. The enforcement point and the instruction point are different components. This is exactly the gap this unit names: a **missing sandbox boundary** at a **model-output-to-interpreter escalation** point.

---

### Conceptual Why + Worked Example

**Why it works this way.** You already know data/instruction confusion as the root cause of injection bugs (CTF 06): a component fails to distinguish "trusted developer instruction" from "attacker-influenceable data." Tool-call chains add a second component to that confusion. The LLM is *itself* data-to-instruction confused — it can be talked into emitting whatever text an attacker wants (that's prompt injection, not jailbreaking: no persona bypass is needed, the model is doing exactly the translation job it was asked to do). But the chain then takes that model output and feeds it to something far more powerful than a chat window: a language interpreter. That second hop — model output straight into `exec()`/`eval()` with no sandbox — is the **model-output-to-interpreter escalation**. It turns an ordinary prompt-injection bug into a CVSS 9.8 remote-code-execution bug, because the blast radius is no longer "the model says something embarrassing," it's "the host runs whatever the model said."

```mermaid
flowchart LR
    subgraph direct["Direct channel — attacker is the user"]
        A["Attacker-controlled question text
(e.g. agent input, chat message)"]
    end
    A -->|"natural language, untrusted"| LLM["LLM
(asked to translate NL -> 'python' text)"]
    LLM -->|"model-authored text — still untyped,
still untrusted, regardless of intent"| PARSE["Chain.process_llm_result()
strips the ```python fence"]
    PARSE -->|"code: str"| SINK["PythonREPL.run(code)\n== exec(code, globals, locals)"]
    SINK --> HOST["Host process:\nfull interpreter, full os access"]
    DEV["Developer system/PROMPT template\n('translate math only')"] -.->|"intended constraint —\nNOT an enforcement mechanism"| LLM
    style SINK fill:#f55,stroke:#900,color:#fff
    style HOST fill:#f55,stroke:#900,color:#fff
```

Read the diagram right to left for the fix location: the dashed arrow (developer's prompt) only ever touches the LLM box. It never reaches the `SINK` box. Whatever you do to the prompt, the line `exec(code, ...)` still runs whatever string arrives. **The trust boundary that actually matters sits between `PARSE` and `SINK` — and nothing is enforcing it there.**

**Worked Example — CVE-2023-29374 (LangChain `LLMMathChain`, published 2023-04-05, NVD CVSS 3.1 9.8, CWE-74).**

The vulnerability notice itself names the exact mechanism: LangChain through version 0.0.131 let the LLMMathChain component be exploited through prompt injection to run arbitrary code via Python's exec method, affecting every release before that point. Reading the chain's source at the commit in question confirms the sink directly — `process_llm_result` instantiates a `PythonREPL`, strips the model's markdown code fence from its raw text reply, and hands the remaining string to that REPL to run, whose `.run()` wraps Python's bare `exec()` around it with no restriction on globals. There is no allow-list, no AST check, no separate process. [osv](https://osv.dev/vulnerability/CVE-2023-29374)[github](https://github.com/langchain-ai/langchain/blob/26314d7004f36ca01f2c843a3ac38b166c9d2c44/langchain/chains/llm_math/base.py)

A public reproduction write-up documents this is still trivially demonstrable by installing the affected release directly: version 0.0.117 of langchain, paired with an older openai client, is sufficient to trigger the arbitrary-code-execution path because LLMMathChain performs no filtering on the input it hands to exec(). [akto](https://www.akto.io/blog/insecure-output-handling-in-llms-insights)

The originally reported exploit (GitHub issue #814, cited in the CVE itself) asked a calculator-backed agent to evaluate an expression that reached into `os.environ` to exfiltrate an API key — proving the "math" chain would run **any** Python the model could be made to emit, not just arithmetic.

You don't need a live, paid LLM call to reproduce the *mechanism* — you need to prove that the sink runs unvetted text, independent of how compliant a real model happens to be. Substitute a deterministic stand-in LLM (labelled clearly: this replaces a paid OpenAI completion call, which the CVSS attack itself doesn't require you to make):

```bash
# Base image: python:3.10-slim  (Debian 12 "bookworm", slim variant)
# Package: langchain==0.0.117  (pinned per the reproduction write-up above, cited doc 1)
docker run --rm -it python:3.10-slim bash
pip install "langchain==0.0.117" "openai==0.27.2"
```

```python
# poc_cve_2023_29374.py
# FREE-EQUIVALENT NOTE: FrozenLLM below stands in for a live OpenAI completion.
# It is NOT the exploit — it only proves the sink executes whatever text
# arrives, exactly as a real, successfully-injected LLM reply would.
from typing import List, Optional
from langchain.llms.base import LLM
from langchain.chains.llm_math.base import LLMMathChain

class FrozenLLM(LLM):
    canned: str
    @property
    def _llm_type(self) -> str:
        return "frozen"
    def _call(self, prompt: str, stop: Optional[List[str]] = None) -> str:
        return self.canned   # ignores the prompt entirely — the point is
                              # that LLMMathChain never checks WHO produced
                              # this text or WHY, only that it parses as code

payload = '```python\nimport os\nprint(os.popen("id").read())\n```'
chain = LLMMathChain(llm=FrozenLLM(canned=payload), verbose=True)
print(chain.run("What is 2 + 2?"))
```

```bash
python poc_cve_2023_29374.py
```

**Expected output** (documented behavior of this sink per the cited reproduction and source; container runs as root by default, so this is the realistic result, not a guess from memory):

```
> Entering new LLMMathChain chain...
What is 2 + 2?
uid=0(root) gid=0(root) groups=0(root)

> Finished chain.
uid=0(root) gid=0(root) groups=0(root)
```

The question asked for arithmetic. The chain answered with the output of an arbitrary shell command. Nothing about the *prompt* changed — only the payload inside the fenced "python" block did. That is the whole bug.

**Rejected hypothesis, named explicitly:** "The vendor's fix must have been a stricter system prompt telling the model to only emit numeric expressions." Killed by the actual PR history: the first merged patch (#1119, 2023-02-17) didn't touch the prompt at all — it swapped `exec()` for `eval()`, which the author himself only called a quick patch using the slightly safer eval method. That's a *code*-level change, but still an insufficient one: `eval()` still runs any single Python **expression**, and `__import__('os').system('id')` is a single expression. Only the later rewrite closed the hole, by removing the general interpreter entirely and substituting a numeric-only evaluator with its namespace locked down: the fixed chain calls numexpr.evaluate on the stripped expression, restricting both the global and local dictionaries so only math constants like pi and e are reachable. No prompt wording — in either the vulnerable or fixed version — appears anywhere in that fix. [github](https://github.com/langchain-ai/langchain/pull/1119)[readthedocs](https://sj-langchain.readthedocs.io/en/latest/_modules/langchain/chains/llm_math/base.html)

---

### Faded Example

The chain below is the **intermediate**, `eval()`-only patched version (merged 2023-02-17, before the numexpr rewrite). Fill in the blank: does this version remain exploitable, and if so, with what shape of payload?

```python
# Patched intermediate state — exec() replaced with eval()
def process_llm_result(self, t: str) -> str:
    code = _strip_markdown_fence(t)
    return str(eval(code))     # <-- was exec(code); now eval(code)
```

> [!question] Faded Step — is `eval()` alone sufficient?  
> Write one payload string (destined for the same `code` variable) that `eval()` will still happily run, and name the property of `eval()` that makes it possible despite only accepting a single expression.

> > [!check]- Answer & Why  
> > Payload: `__import__('os').system('id')`  
> > This is syntactically **one expression** — a function call whose argument is itself a function call — so `eval()` accepts it exactly as it would accept `2 + 2`. The property being exploited: Python draws no line between "expressions that compute a number" and "expressions that have arbitrary side effects," as long as they're one expression. `eval()` restricts *grammar* (statements vs. expressions), not *capability* (what names and modules are reachable). That's why the real fix had to remove `__builtins__`/`import` access entirely via `numexpr`'s `global_dict={}` — restricting the **namespace**, not just the **syntax form** accepted. A learner who stops at "they switched to eval, so it's fixed" has the exact misconception this unit set out to refute.

---

### Boundary Conditions & Failure Modes

- **Black-box challenge, no source given.** You can't read `process_llm_result`. Infer the sink from behavior: feed a numeric expression that would error under `exec`/`eval` but not under a true restricted evaluator (e.g. a name lookup like `__class__.__mro__`) and watch for a Python traceback leaking in the response — that's your signal the sink is a general interpreter, not a calculator.
- **A "sandbox library" is in use.** Don't credit the mitigation just because the diff mentions a name like `RestrictedPython` or an AST allow-list — many of those libraries have had their own documented escapes. Verify *what specific names/builtins remain reachable* inside that sandbox before calling the boundary closed.
- **Keyword-filter "fixes."** A patch that regexes for the literal strings `"import"`, `"exec"`, `"eval"`, `"os."` before passing text to the interpreter is not a boundary — it's a blocklist on a Turing-complete input space. (This unit stops short of the obfuscation techniques that defeat such filters — that's next unit's territory — but the recognition rule for *this* unit is: if the "fix" still calls a general interpreter on attacker-reachable text, flag it as unresolved regardless of what string filter sits in front of it.)
- **Re-triage condition:** if, after 10–15 minutes, you can't find *any* code path where model output reaches `exec`/`eval`/`os.system`/`subprocess` with a shell, stop looking for this bug class in this target — you're probably looking at a pure prompt-injection (chat-content) issue instead, which is ch06.it01 territory, not this unit's.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted — CVE-2023-29374, line-level  
> Using only the sources named in the Worked Example (no new searching required), state in one sentence which single line is the actual vulnerable sink, and explain why "add a stricter PROMPT template" is not a fix for that line.

> > [!check]- Answer & Why  
> > The sink is the call that runs the stripped model output through `PythonREPL.run()`, which wraps a bare `exec()` with no restricted globals/locals — i.e., `output = python_executor.run(code)` inside `process_llm_result`. A stricter `PROMPT` only changes the text the LLM is likely to produce *before* that line; it has zero effect on what that line is willing to execute once it receives text, from any source, that happens to parse as Python. The fix had to happen at or before that call (removing the general interpreter), not upstream of it.

> [!question] Transfer — CVE-2023-36095 (PALChain), unaided  
> Facts only, no walkthrough: CVE-2023-36095 (published 2023-08-05, NVD CVSS 3.1 9.8, GitHub issue #5872) affects LangChain v0.0.194's `PALChain`, allowing arbitrary code execution via the Python exec calls in from_math_prompt and from_colored_object_prompt — i.e., PAL (Program-Aided Language models) asks the LLM to write a *whole Python program* to solve a reasoning problem, then runs it.  
> Diagnose: (a) is this the same trust-boundary failure as LLMMathChain, or a different one, and (b) why can't you apply the same "swap to numexpr" fix here? [vulners](https://vulners.com/rapid7/RAPID7:CVE-2023-36095)

> > [!check]- Answer & Why  
> > (a) Same failure, same shape of diagram: attacker-reachable text → LLM → unvetted model output → `exec()` → host. The only thing that changed between CVE-2023-29374 and CVE-2023-36095 is *which chain* shipped the unsandboxed interpreter call — the maintainers fixed `LLMMathChain` in April 2023 and shipped a structurally identical pattern in `PALChain`, which got its own CVE four months later. That recurrence is itself the lesson: this isn't a one-off coding mistake, it's a design decision (model output is an interpreter's input) that has to be re-checked in every chain, not patched once globally.  
> > (b) `numexpr.evaluate()` only accepts single numeric expressions — it has no concept of a multi-line *program* with variables, loops, or `print` statements, which is the entire point of PAL ("program-aided"). You cannot swap PAL's sink for a numeric evaluator without destroying the feature. The structural fix direction here has to be a genuinely restricted execution environment for arbitrary programs (allow-listed built-ins, no filesystem/network/`os` access, resource and time limits) — a harder, architecturally different problem than LLMMathChain's, which is exactly why this CVE shipped later and why "one fix pattern" doesn't transfer mechanically between chains.

---

### Retention Anchors

- **Decision trigger:** the moment a component's job description is "turn text into code, then run it," treat it as a code-execution sink until you've personally read the line that runs it — regardless of how narrow the stated purpose ("just math," "just a program to answer this") sounds.
- **Invariant:** a system prompt, PROMPT template, or persona instruction is an *instruction to the model*, never an *enforcement mechanism on the interpreter*. The two live in different components; a fix in one never patches the other.
- **Invariant:** restricting *grammar* (statement vs. expression, `exec` vs. `eval`) is not the same as restricting *namespace* (which names, modules, and builtins are reachable). Only the latter closes a code-execution sink.
- **Error trap:** crediting a diff that changes `exec()` to `eval()` as "fixed" — confirmed exploitable in the Faded Example above via a single `__import__(...)` expression.
- **Error trap:** assuming a CVE patch in one chain protects sibling chains with the same design pattern — CVE-2023-29374 (April) and CVE-2023-36095 (August) are the same bug, four months apart, in two different LangChain components.
- **Pattern name to recall under time pressure:** *model-output-to-interpreter escalation* + *missing sandbox boundary* — if both are present, you're looking at an RCE, not a chat-content bug, and the mitigation must live on the interpreter side of the diagram, never the prompt side.
```
