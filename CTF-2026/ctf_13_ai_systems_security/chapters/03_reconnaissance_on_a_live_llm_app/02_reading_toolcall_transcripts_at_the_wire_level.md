## Reading Tool-Call Transcripts at the Wire Level

### Advance Organizer

**Goal.** Given a raw tool-call transcript or the code that handles one, point to the exact line where text the model generated becomes input to a program that runs. Predict that this is where injected instructions turn into real actions.

**Words you need first.**

- **Wire level:** the literal bytes or JSON the app sends and receives, not the chat window's tidy rendering of them.
- **Transcript:** the ordered list of messages in one exchange, including the model's requests to call tools and the tool results.
- **Argument:** a value the model fills in when it asks the app to run a function, such as `city: "Paris"`.
- **Interpreter:** any program that treats text as instructions, such as Python's `exec`, a shell, or a SQL engine.

**Prerequisites (one-line refreshers).**

- ch03.it01: during recon you listed the system prompt, the ingestion paths, and the tool grants.
- ch02.it02: tools are a third attack class, separate from the prompt itself.
- ch01.it01: instructions from the developer, input from the user, and retrieved or tool content sit on different sides of a trust boundary.

**Two concepts introduced here.**

1. **Function-call argument surface:** every field of a tool call that the model, not the developer, chooses.
2. **Model-output-to-execution boundary:** the first line of host code that treats model-generated text as something to run, not something to display.

**Environment, stated honestly.** Every command below was run in an Ubuntu 24.04.5 LTS container with Python 3.12.3 and pip 24.0. The block only downloads and reads source, so it should behave the same on Debian or Kali in a venv. [Inference: I did not run it on Kali.] I did not capture a live model transcript. The wire shapes are schematic and come from vendor docs, and the code evidence is real source I read.

**Timebox and stop line (this procedure only).** A novice should budget 20 minutes per transcript or code path. Stop and re-triage if you cannot find, within 10 minutes, any line where model text is parsed into a call. Fall back to the surface checklist from ch03.it01.

> [!question] Entry Prediction  
> This host code takes the model's reply `t` and does the following:
>
> 
>
```
t = model.predict(question)
if t.startswith("```python"):
    run(t[9:-4])
```
>
> The system prompt says "only write Python that does arithmetic." (a) Which line is the boundary? (b) Does the system prompt protect line 3?

> [!check]- Answer & Why  
> (a) Line 3, the `run(...)` call, is where generated text first becomes executed input. Line 2 only checks the shape of the text. (b) No. The system prompt is more text in the same context window as the user's question. It changes what the model is likely to write, and it cannot change what `run` does with whatever arrives. Hold this prediction, because the worked example below tests it against real source.

### Conceptual Why + Worked Example

**Why the transcript matters.** A chat window hides the seam between "the model said something" and "the app did something". The wire format shows it. In both major formats the model's request is *data the app must parse*, and parsing is where text turns into a call.

|  | OpenAI Chat Completions | Anthropic Messages |
| --- | --- | --- |
| Where the call lives | `message.tool_calls[]` | `content[]` block with `type: "tool_use"` |
| Fields | `id`, `type`, `function.name`, `function.arguments` | `id`, `name`, `input` |
| Arguments type | **A string** containing JSON | An already-parsed object |
| "Please run it" signal | `tool_calls` present | `stop_reason: "tool_use"` |
| Result returns as | message with `role: "tool"` | user message with `tool_result` block, same `tool_use_id` |

Sources, all accessed 2026-12-06:

- OpenAI API reference: `arguments` is a string, with the note "Validate the arguments in your code before calling your function." [Confirmed]
- Anthropic tool-use docs (platform.claude.com, "Build a tool-using agent"): `stop_reason: "tool_use"` and `tool_use` blocks with `name` and `input`. [Confirmed]
- OpenAI's Node SDK comment says the model "does not always generate valid JSON, and may hallucinate parameters." I found it quoted on community.openai.com, not in the SDK source. [Unverified as to the current SDK text.]

**Schematic only.** Field names come from the docs. Angle-bracket values are placeholders, not captured output.

```json
{ "role": "assistant",
  "tool_calls": [ { "id": "<call_id>", "type": "function",
      "function": { "name": "<tool_name>", "arguments": "<JSON-encoded string>" } } ] }
```

The argument surface is the content of that `arguments` string. The developer wrote the *names* of the fields, and the model writes the *values* from everything in its context. This includes the user's message and, on the indirect channel, content the attacker planted elsewhere.

```mermaid
flowchart LR
  A["Developer instructions"] --> C["Context window"]
  B["User text and fetched content"] --> C
  C --> M["Model"]
  M --> G["Generated text: tool name plus arguments"]
  G --> P["Host parses text"]
  P -->|"MODEL-OUTPUT-TO-EXECUTION BOUNDARY"| X["Interpreter or function runs"]
  X --> E["Real effect on disk, network, or database"]
```

Everything left of the arrow labelled "BOUNDARY" is still just text. Everything right of it is a side effect. Mixed sources enter the context window together, so the model has no private channel for telling a legitimate instruction from an injected one.

### Worked Example: LangChain 0.0.131, CVE-2023-29374

**Why this artifact.**

- It is a public, archived, retired vulnerability with a pinned source tarball.
- Its "tool call" is a fenced code block in plain text rather than JSON. That lets you see the boundary without any API plumbing in the way.
- [Confirmed] The CVE record (published 2023-04-05) says that in LangChain through 0.0.131, `LLMMathChain` "allows prompt injection attacks that can execute arbitrary code via the Python exec method." NVD links GitHub issues #1026 and #814, PR #1119, and advisory PYSEC-2023-18. The CVSS 3.1 score is 9.8.
- Rejected alternative: a live "vulnerable chatbot" challenge. I could not verify a retired, archived function-calling challenge with a public transcript, so I chose source you can hash.

**Step 1: fetch the exact version.**

```bash
# Base: Ubuntu 24.04.5 LTS, Python 3.12.3, pip 24.0 (use a venv on Debian/Kali)
mkdir -p ~/lab/lc131 && cd ~/lab/lc131
pip download langchain==0.0.131 --no-deps --no-binary :all:
tar xzf langchain-0.0.131.tar.gz && cd langchain-0.0.131
sha256sum ../langchain-0.0.131.tar.gz
```

Observed: `Saved ./langchain-0.0.131.tar.gz` and `Successfully downloaded langchain`. The sha256 is `61baf67fbec561ce38d187915a46e1c41139270826453600951760fde1a5d98a`. Check the hash before trusting any later line number.

**Step 2: find the sinks by searching for interpreters, not for "prompt".**

```bash
grep -n "exec\|eval\|PythonREPL" langchain/chains/llm_math/base.py langchain/python.py
```

Observed: `langchain/chains/llm_math/base.py:10` imports `PythonREPL`, and line 54 builds one. Line 59 calls `python_executor.run(code)`. `langchain/python.py:20` is `exec(command, self.globals, self.locals)`.

You start from sinks because a grep for "prompt" returns hundreds of hits and tells you nothing about danger. Rejected: reading top to bottom, which is slower. Rejected: starting from the system prompt, which is where the entry point lives and not where the harm happens.

**Step 3: read the lines between the model reply and the sink.**

```bash
cat -n langchain/chains/llm_math/base.py | sed -n 53,59p
```

Observed:

```
    53	    def _process_llm_result(self, t: str) -> Dict[str, str]:
    54	        python_executor = PythonREPL()
    55	        self.callback_manager.on_text(t, color="green", verbose=self.verbose)
    56	        t = t.strip()
    57	        if t.startswith("```python"):
    58	            code = t[9:-4]
    59	            output = python_executor.run(code)
```

**The boundary is `langchain/chains/llm_math/base.py:57-59`.** Here `t` is the model's raw reply. Line 57 is the *only gate*, and it tests format, not provenance. Line 58 slices the text. Line 59 hands it to `exec` at `langchain/python.py:20`. The decision rule is that the boundary is the *last line where the data is still text* and the *first line where it is acted on*.

### Faded Example

**The failed path: name a wrong hypothesis, then kill it.**

Wrong hypothesis H1: "The model wrote the code, and the prompt says math only, so this code is trusted."

Evidence that kills it, in three parts:

1. `base.py:57` checks that the reply *starts with* a code fence. That test passes for any reply with that shape, whoever influenced it.
2. The prompt template says what to do and then appends the user's question to the same string:

```bash
sed -n 3,5p langchain/chains/llm_math/prompt.py | head -c 200; grep -n "Question: {question}" langchain/chains/llm_math/prompt.py
```

Observed: the instructions and few-shot example fill lines 5–25 of `prompt.py`, with `Question: {question}` at the end. Instructions and user data share one string, which is the data/code boundary confusion from CTF 06.  
3. [Confirmed] The CVE record says this path was exploited through prompt injection. This unit does not build that input. How to steer generated text onto line 57 is later material in the arc.

**Misconception corrected.** "The model knows it's writing legitimate code" is false in the way that matters. At `base.py:57-59` the code cannot tell code the model was *tricked* into writing from code it was *asked* to write. Safety training on the model cannot fix a host that runs anything with the right shape. That is a different problem from jailbreaking, which targets the model's own refusal behavior. A better-aligned model leaves this boundary exactly as open.

**Now the fix, as a faded exercise.** The first observed fixed release was 0.0.142, where `numexpr.evaluate` first appears at `base.py:59`. Here is 0.0.150, which I printed in full:

```bash
pip download langchain==0.0.150 --no-deps --no-binary :all: && tar xzf langchain-0.0.150.tar.gz
cat -n langchain-0.0.150/langchain/chains/llm_math/base.py | sed -n 55,66p
```

```
    55	    def _evaluate_expression(self, expression: str) -> str:
    56	        try:
    57	            local_dict = {"pi": math.pi, "e": math.e}
    58	            output = str(
    59	                numexpr.evaluate(
    60	                    expression.strip(),
    61	                    global_dict={},  # restrict access to globals
    62	                    local_dict=local_dict,  # add common mathematical functions
    63	                )
    64	            )
    65	        except Exception as e:
    66	            raise ValueError(f"{e}. Please try again with a valid numerical expression")
```

The call site is `_evaluate_expression(expression)` at `base.py:77`, and the regex that extracts the expression is at line 74.

> [!question] Step 1 (done for you): where is the new boundary? It is line 77, where `expression` from the model reply is passed to `_evaluate_expression`, and then line 59, where `numexpr.evaluate` runs it.

> [!question] Step 2: Is the model's output still attacker-influenced after the fix? Answer yes or no, then say which kind of boundary change was made.

> [!check]- Answer & Why  
> Yes, still influenced. The model still writes `expression`, so the *argument surface* is unchanged. What changed is the *capability* on the other side: a restricted math evaluator with empty globals (line 61) replaced a general Python `exec`. The mitigation narrows what generated text can do. It does not make the generated text trustworthy.

> [!question] Step 3: The regex at line 74 only matches replies starting with a `text` fence. Is that a security control? Why or why not?

> [!check]- Answer & Why  
> No. Like the old ```` startswith("```python") ````, it validates *shape*. The security property comes from the restricted evaluator at line 59. [Unverified: I have not audited numexpr itself, so "restricted" here means the code's own comment, not a proof.]

### Boundary Conditions & Failure Modes

This procedure breaks, or needs adjusting, in four cases:

- **Hidden transcript.** If you only have a black-box app, you cannot read the host code. Fall back to the surface checklist from ch03.it01. You can still note which tool names the app advertises, and treat the argument surface as unknown until you can observe it.
- **Multiple hops.** A tool result can itself be fed back to the model, which then emits a second call. Mark each boundary separately. Anthropic's docs require every `tool_result` to quote the matching `tool_use_id`, so a mismatched ID is itself a sign you are reading a different hop than you think.
- **Truncated output.** Anthropic's tool-use docs and AWS's Bedrock page both say a reply cut off by `max_tokens` can end mid-parameter. A host that dispatches on "a `tool_use` block exists" instead of `stop_reason == "tool_use"` can act on an incomplete call.
- **Valid-looking arguments.** An OpenAI `arguments` string that parses as valid JSON and matches the schema can still carry attacker-chosen *values*. Schema validation checks shape. It does not check intent or authorization.

### Exit Check (Unassisted Problem & Transfer)

**Problem A (unassisted).** Here is observed output from `langchain==0.0.235` (sha256 `6734849e111a4c60e187a1ce7856b31e623604326e48b96601316d108633abd1`) for `grep -n "run(\|PythonREPL\|exec(\|eval(" langchain/chains/pal/base.py`:

```
19:from langchain.utilities import PythonREPL
85:        repl = PythonREPL(_globals=self.python_globals, _locals=self.python_locals)
86:        res = repl.run(code + f"\n{self.get_answer_expr}")
```

And for `langchain/utilities/python.py`: `14: def run(self, command: str) -> str:` and `19: exec(command, self.globals, self.locals)`.

> [!question] (1) Give the file and line of the model-output-to-execution boundary. (2) What is the argument surface? (3) State the mitigation class that would block it.

> [!check]- Answer & Why  
> (1) `langchain/chains/pal/base.py:85-86`, where `code` (generated by the model) reaches `repl.run`, which executes at `langchain/utilities/python.py:19`. (2) The whole `code` string, because the model writes the program text itself. (3) Same class as the 0.0.142 fix: stop passing generated text to a general interpreter, or restrict the interpreter's capabilities. [Unverified: I believe this chain is tied to CVE-2023-36258, but I did not re-check that ID against NVD this session.]

**Problem B (transfer).** The Claude Platform docs' tool loop contains this line: `result = run_tool(tool_use.name, tool_use.input)`, and the loop is gated by `while response.stop_reason == "tool_use"`.

> [!question] (1) Which line is the boundary? (2) Is the `stop_reason` check a security control? (3) What must `run_tool` do before it acts, if one tool takes a free-form string?

> [!check]- Answer & Why  
> (1) The `run_tool(...)` call, because `tool_use.input` holds model-chosen values. (2) No. It says the model asked to call a tool, and says nothing about whether the arguments are safe. (3) Check the tool name against an allowlist, validate each argument's type and range, and refuse anything outside what the tool is meant to do. A free-form string argument is a bigger surface than an enum, so keep strings out of dangerous sinks.

### Retention Anchors

**Decision triggers.**

- See a tool grant in recon? Find the sink first, not the prompt.
- See `exec`, `eval`, a shell call, or raw SQL fed by a model variable? That is the boundary.
- See a gate that checks *format*? It is not a safety check.

**Invariants.**

- Generated text is data until a line of host code acts on it.
- The model cannot reliably tell tricked output from requested output.
- Narrowing the capability beyond the boundary reduces blast radius. It does not remove the argument surface.

**Common error traps.**

- Believing the system prompt guards the sink.
- Treating schema-valid JSON as authorized.
- Treating "the model is aligned" as a fix for a host that runs whatever it receives.
- Dispatching on "a tool call exists" without checking `stop_reason`.

> [!note] Authoring decisions taken (defaults, not questions)  
> **Decision 1:** The worked example uses a retired CVE in archived source, not a live function-calling transcript. **Recommendation taken:** archived source you can hash beats an unverifiable transcript.  
> **Decision 2:** The timebox and stop line are scoped to this procedure only. **Recommendation taken:** the full recon-level retriage checklist belongs to ch03.it03.
```
