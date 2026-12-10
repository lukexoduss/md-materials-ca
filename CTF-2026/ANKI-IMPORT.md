# Importing `CTF-2026` `.cards.md` Flashcards into Anki (Agent Specification)

This document is a self-contained specification for an AI coding agent or script importing the **`121` `.cards.md` decks** (`~3,205` cards across `14` `ctf_*` topics) under `CTF-2026/ctf_*/chapters/**/*.cards.md` into **any external user's Anki collection** without requiring `loom` or `spool`.

---

## 1. File Discovery & Structure

Find all deck files with:
```text
CTF-2026/ctf_*/chapters/**/*.cards.md
```

Each `.cards.md` file has:
1. **YAML frontmatter** at the top:
   ```yaml
   ---
   deck: Tech::CA-CTF::ctf_00_competition_craft_triage
   tags: [weave, ch00]
   status: draft
   ---
   ```
   - `deck`: Target Anki deck hierarchy (`::` separator). You may keep `Tech::CA-CTF::ctf_*` or remap the prefix (e.g., `CTF::ctf_*`) per user preference.
   - `tags`: List of tags to attach to every note in the file (e.g., `["weave", "ch00"]`).
2. **Card blocks separated by `---`** (a line matching `^\s*---\s*$` **outside** fenced ```` ``` ```` code blocks).
3. **Author-local HTML metadata comments** at the top of blocks:
   ```markdown
   <!-- anki-mod: 1796868135 -->
   <!-- anki-hash: 8fb7a3688a -->
   <!-- anki-id: 1796868135360 -->
   <!-- status: approved -->
   ```
   - **IMPORTANT:** `anki-id`, `anki-mod`, and `anki-hash` belong to the repository author's Anki database. **Strip all `<!-- ... -->` metadata comments before rendering** and **do not** pass `anki-id` when creating notes in a new Anki collection.

---

## 2. Parsing Rules (Handling Real-World Edge Cases)

An importer **MUST** handle these exact rules:

1. **Fence-aware `---` splitting:** Track ```` ``` ```` fence state line-by-line. Never split on `---` inside a fenced code block.
2. **Strip HTML metadata comments:** Drop lines matching `^\s*<!--\s*(?:anki-id|anki-mod|anki-hash|status|source):.*?-->\s*$`.
3. **Card type detection:**
   - **Cloze note:** If the block contains `{{c\d+::...}}` outside code fences (and has no `Q:`/`A:` markers), treat it as an Anki **Cloze** note (`Text` = body, `Back Extra` = `Extra:` if present).
   - **Basic note (`Q:` / `A:` / optional `Extra:`):**
     - Standard format:
       ```markdown
       Q: <question markdown (may span multiple lines/code blocks)>
       A: <answer markdown (may span multiple lines/code blocks)>
       Extra: <optional explanation/context>
       ```
     - **Bold-marker edge case (`5` files in this corpus):** Some decks use `**Q:**`, `**A:**`, `**Extra:**` (e.g. `hashes_and_macs_extension_and_leakage.cards.md`, `file_inclusion_path_trust.cards.md`, `capstone_full_remote_exploit_under_nx_aslr_picoctf_2019_rop64.cards.md`, `windows_privilege_escalation_token_and_service_decision_tree.cards.md`, `finding_the_exploitable_surface.cards.md`). Normalize leading `(?m)^\s*(?:\*\*|__)?(Q|A|Extra)(?:\*\*|__)?\s*:(?:\*\*|__)?\s*` before extracting fields.
   - **Stray preamble blocks:** If a block has neither `Q:`/`A:` nor `{{c\d+::...}}` (e.g., `"Selecting high-yield cards..."`), **skip it** and log it as skipped rather than failing the file.
4. **Markdown → Anki HTML conversion:**
   - Convert Markdown to HTML (`markdown` / `markdown-it-py` with fenced code + tables enabled).
   - Convert LaTeX math for Anki's built-in MathJax:
     - Display math `$$...$$` → `\[...\]`
     - Inline math `$...$` (outside `<code>`/`<pre>`) → `\(...\)`
   - Do **not** alter content inside `<pre><code>...</code></pre>`.

---

## 3. Method A: Push Live via AnkiConnect (Recommended)

**Prerequisites:** Anki desktop running with the **AnkiConnect** add-on (`2055492159`) listening on `http://127.0.0.1:8765`.

1. **Verify connection & available note types:**
   ```json
   {"action": "modelNames", "version": 6}
   ```
   - Inspect the returned note type names (typically `"Basic"`, `"Cloze"`). Check their exact field names via `modelFieldNames`:
     ```json
     {"action": "modelFieldNames", "version": 6, "params": {"modelName": "Basic"}}
     ```
     (Standard `"Basic"` has `["Front", "Back"]`; if `"Extra"` is present in a card, append `<hr><div class="extra">...</div>` to `Back` unless the user's note type has a dedicated `Extra` field.)
2. **Create decks before adding notes:**
   ```json
   {"action": "createDeck", "version": 6, "params": {"deck": "Tech::CA-CTF::ctf_00_competition_craft_triage"}}
   ```
3. **Add notes in batches (`addNotes` or `addNote`):**
   ```json
   {
     "action": "addNote",
     "version": 6,
     "params": {
       "note": {
         "deckName": "Tech::CA-CTF::ctf_00_competition_craft_triage",
         "modelName": "Basic",
         "fields": {
           "Front": "<p>...</p>",
           "Back": "<p>...</p><hr><p><em>Extra:</em> ...</p>"
         },
         "options": {
           "allowDuplicate": false,
           "duplicateScope": "deck"
         },
         "tags": ["weave", "ch00"]
       }
     }
   }
   ```
   - `allowDuplicate: false` makes re-runs idempotent (existing cards return a duplicate error that the script can count as `skipped_duplicate`).
   - Do **not** modify the `.cards.md` files on disk unless the user explicitly asks to rewrite their `anki-id` comments.

---

## 4. Method B: Offline `.apkg` Generation (No AnkiConnect)

If the user does not have AnkiConnect installed or wants a portable `.apkg` file:
1. Use Python `genanki` + `markdown`:
   - Generate deterministic `deck_id` (e.g., `int(hashlib.sha256(deck_name.encode()).hexdigest()[:8], 16)`) and `model_id`s for Basic and Cloze.
   - Map each `.cards.md` file's `deck:` to a `genanki.Deck`, and each parsed card to a `genanki.Note` with `guid=genanki.guid_for(deck_name, front_text)` for idempotent re-imports.
   - Package all decks into `ctf-2026.apkg` via `genanki.Package(decks).write_to_file("ctf-2026.apkg")`.
2. Instruct the user to import `ctf-2026.apkg` via **Anki → File → Import**.

---

## 5. Post-Import Verification

After importing, verify:
1. All `14` `ctf_*` subdecks exist and contain notes (`findCards` with `deck:"<prefix>::ctf_*"` or check Anki deck browser).
2. Sample 3–5 cards containing code blocks (e.g., `ctf_02_cryptography`) and math (`$...$`) to confirm `<pre><code>` formatting and MathJax (`\(...\)` / `\[...\]`) render cleanly.
3. Report exact counts: `created`, `skipped_duplicate`, `skipped_preamble`, and `errors` (with file paths).
