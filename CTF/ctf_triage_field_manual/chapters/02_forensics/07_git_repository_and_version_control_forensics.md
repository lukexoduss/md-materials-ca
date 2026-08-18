## Git Repository and Version Control Forensics

### Overview

Version control forensics challenges hide the flag not in the current working tree but in the *history* — a deleted commit, an amended message, a stashed change, a force-pushed-over branch tip, or a file removed in a later commit but still reachable through `.git/objects`. The core skill is treating `.git` as its own miniature filesystem/database with dangling, unreferenced, and reflog-only objects that ordinary `git log`/`git status` won't surface.

### File/Artifact Identification

**Key Points**
- Confirm you actually have a `.git` directory (not just a working tree snapshot) — without it, this is a static file-recovery problem, not a version-control-history problem.
- Identify the object storage format: loose objects vs packed objects, since recovery commands differ.

**Structural identifiers**

| Artifact | Location | Purpose |
|---|---|---|
| Loose objects | `.git/objects/xx/yyyy...` (SHA1/SHA256 split) | Individual blob/tree/commit/tag, zlib-compressed |
| Packfiles | `.git/objects/pack/*.pack` + `.idx` | Compacted objects after `git gc` |
| Refs | `.git/refs/heads/`, `.git/refs/tags/` | Named pointers to commits |
| Reflog | `.git/logs/HEAD`, `.git/logs/refs/...` | Local history of ref movements, survives force-push/reset |
| Stash | `.git/refs/stash` (a special ref) | Uncommitted work snapshots |
| Index | `.git/index` | Staging area binary file |
| Packed-refs | `.git/packed-refs` | Compacted ref list |

**Command cheatsheet**
```bash
file .git/objects/*/*        # loose objects show as "zlib compressed data"
git cat-file -t <hash>       # object type: blob/tree/commit/tag
git cat-file -p <hash>       # pretty-print object content
git rev-parse --git-dir      # confirm valid git dir
ls -la .git/                 # inventory what's present: reflog, packs, stash
```

### Decision Tree

```mermaid
flowchart TD
    A[.git directory provided] --> B{git log shows the flag/expected commit?}
    B -- Yes, visible in history --> C[Simple: git show <commit> or git log -p]
    B -- No --> D{git log --all --reflog shows it?}

    D -- Yes --> E[Checkout/cat-file that commit directly]
    D -- No --> F{Reflog .git/logs/HEAD has entries beyond current branch tip?}

    F -- Yes --> G[Dangling commit likely: git fsck --unreachable/--dangling]
    F -- No/reflog empty or missing --> H{Are there loose objects not referenced by any ref?}

    G --> I{fsck finds dangling commit/blob?}
    I -- Yes --> J[git show / git cat-file -p on dangling hash]
    I -- No --> H

    H -- Yes, loose objects exist --> K[Brute-force enumerate: cat-file -p every object, grep for flag]
    H -- No loose objects, packed only --> L[Unpack: git unpack-objects or verify-pack -v, then enumerate]

    C --> M[Also check: git log --diff-filter=D for deleted files]
    E --> M
    J --> M
    K --> M
    L --> M
```

### Investigative Question Sequence

1. **Does `git log` on the current branch already show the answer?** — Always rule out the trivial case first; not every challenge hides history deeply.
2. **Does `git log --all` (all refs) differ from `git log` (current branch)?** — Reveals commits on other local branches you haven't checked out.
3. **Does the reflog (`git reflog`, or raw `.git/logs/HEAD`) show ref movements that current branches/tags don't explain?** — Reflog survives `reset --hard`, `rebase`, and force-push locally, making it the single best source for "vanished" commits.
4. **Does `git fsck --unreachable --dangling` surface orphaned commits or blobs?** — Catches objects with no ref and no reflog entry, as long as they haven't been garbage-collected.
5. **Was a file ever deleted in a later commit?** (`git log --diff-filter=D --summary`) — The flag may have existed in an early commit and been intentionally removed afterward, remaining fully recoverable from that commit's tree.
6. **Is there an amended commit whose original version is still a loose object?** (`git commit --amend` doesn't delete the prior commit object, it just moves the ref)
7. **Are there stashed changes never committed?** (`git stash list`, and check `.git/refs/stash` even if `stash list` reports empty due to expiry)

### Tool-and-Command Cheatsheet

**Key Points**

*Basic history inspection*
```bash
git log --all --oneline --graph --decorate     # every ref, visual graph
git log --all --reflog --oneline                # include reflog-only commits
git show <commit_hash>                          # full diff for one commit
git log -p -- path/to/file                      # full history of one file's content
git log --diff-filter=D --summary --all         # find commits that deleted files
git log --follow -p -- deleted_filename          # trace a file across renames before deletion
```

*Reflog recovery (survives reset/rebase/force-push locally)*
```bash
git reflog show --all
cat .git/logs/HEAD                              # raw reflog if git reflog is disabled/stripped
git reflog show HEAD@{0} HEAD@{10}              # inspect specific historical states
git checkout HEAD@{5}                           # jump to a prior state directly
```

*Dangling/unreachable object recovery*
```bash
git fsck --full --unreachable --dangling --no-reflogs
git cat-file -p <dangling_hash>                 # inspect a found object
git show <dangling_hash>                        # if it's a commit, show its diff
git branch recovered-branch <dangling_hash>     # restore it to a real branch
```

*Raw object enumeration (when refs/reflog are stripped entirely)*
```bash
find .git/objects -type f | sed 's/.*objects\///;s/\///' > all_hashes.txt
while read h; do
  echo "== $h =="; git cat-file -t "$h" 2>/dev/null; 
done < all_hashes.txt

# Brute-grep every commit/blob for a flag pattern
git rev-list --objects --all | while read hash rest; do
  git cat-file -p "$hash" 2>/dev/null | grep -aH "flag{" && echo "  ^ in $hash"
done
```

*Packfile handling*
```bash
git verify-pack -v .git/objects/pack/pack-*.idx     # list all objects in a packfile
git unpack-objects < .git/objects/pack/pack-*.pack  # explode pack back into loose objects
```

*Stash recovery*
```bash
git stash list
git fsck --unreachable | grep commit | awk '{print $3}' | xargs -n1 git log --oneline -1 --format="%H %s"  # find stash-like dangling commits with 2+ parents
git stash apply <stash_hash>
```

### Rewritten History / Force-Push Branch

```mermaid
flowchart TD
    A[Suspect history was rewritten - rebase/amend/force-push] --> B{Local clone with reflog intact?}
    B -- Yes --> C[git reflog: find pre-rewrite HEAD position]
    B -- No, fresh/shallow clone --> D{Remote server accessible for old refs?}
    C --> E[git branch recovery <old_hash>, inspect freely]
    D -- Yes --> F[Check remote reflogs / API history if hosting provider exposes it]
    D -- No --> G{Shallow clone? .git/shallow file present}
    G -- Yes --> H[git fetch --unshallow to retrieve full history if remote still has it]
    G -- No --> I[History likely genuinely gone locally: check packfiles for orphaned pre-rewrite objects via fsck]
```

```bash
cat .git/shallow                                # confirms shallow clone limitation
git fetch --unshallow                           # attempt full history retrieval
git log -g --date=iso                           # reflog with full timestamps, useful for ordering rewrites
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Assuming `git log` shows everything**: `git log` only walks reachable history from the current `HEAD`/branch — deleted branches, amended-away commits, and dangling objects are invisible to it by design. Default to `git log --all --reflog` as a habit, not an afterthought.
- **Giving up when `git fsck` finds nothing**: if the repo has been through `git gc` with default pruning, unreferenced objects younger than the grace period survive, but older dangling objects may already be gone — this is a genuine dead end, not a search failure, and worth confirming via `.git/gc.log` before spending more time.
- **Overlooking `.git/COMMIT_EDITMSG` and `.git/MERGE_MSG`**: these plaintext files can retain fragments of commit messages or merge context not visible anywhere in `git log` output.
- **Ignoring the packed-refs file**: `.git/packed-refs` can list tags/branches that were deleted from `.git/refs/` on disk but never removed from the packed file — a manual `cat .git/packed-refs` sometimes reveals refs `git branch -a` won't show if the repo state is inconsistent.
- **Treating `--amend` as destructive**: amending a commit creates a *new* commit object and moves the branch pointer; the original commit object typically remains as a dangling object recoverable via `fsck` until garbage collected.
- **Missing renamed-then-deleted files**: `git log -p -- filename` stops at the rename boundary; use `--follow` to trace history across renames, or the file's earlier content will appear to simply vanish.
- **Assuming binary blobs need special handling**: `git cat-file -p` on a blob just outputs raw bytes — pipe to `file -` or `xxd` if the "flag" is itself an image, archive, or other binary artifact rather than plaintext.

### Getting Unstuck Checklist

- Run `git fsck --full --unreachable --dangling --no-reflogs` even if the repo "looks clean" — `--no-reflogs` surfaces objects that are dangling independent of reflog state, catching a different set than the default flags.
- Enumerate every loose object under `.git/objects/` directly with `find`/`git cat-file -t` if `fsck` and `reflog` both come up empty — this bypasses ref-based traversal entirely.
- Check `.git/logs/` recursively, not just `.git/logs/HEAD` — per-branch reflogs (`.git/logs/refs/heads/<branch>`) can hold history the HEAD reflog doesn't.
- If working from a bare repo or bundle, try `git clone` it into a working copy first — some inspection commands behave more predictably outside a bare repo.
- Grep the raw `.git` directory as a last resort, treating it like any other blob: `grep -r "flag{" .git/` (zlib-compressed loose objects won't match, but plaintext refs, logs, and config often will).
- If the repo was provided as a `.git` folder without a checked-out working tree, remember `git status`/`git log` still work from within it — you don't need a working directory to inspect history.
- Cross-reference commit **author/committer timestamps** (not just commit order) — a commit dated suspiciously out of sequence with its parent is a common indicator of history rewriting.

**Related Topics**
- Forensics — Filesystem Timeline and Journal Analysis
- Forensics — Metadata Extraction and EXIF Analysis
- Web Exploitation — Source Code Disclosure and .git Exposure on Live Servers
- Reverse Engineering — Static Disassembly Fundamentals
- OSINT — Social-Footprint Tracing (commit author correlation)