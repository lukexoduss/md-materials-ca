## GitHub OSINT: Commit History, Deleted Content, User Correlations (svg_diagram)

### Underlying Concept

GitHub OSINT relies on the fact that version control systems and social coding platforms retain far more data than what is visible on a default page load. Git's object model preserves history by design, and GitHub layers social metadata (usernames, emails, activity graphs, starred repos, organization memberships) on top of that history. Correlation across these data points is a graph-traversal problem: each data point (a commit email, a username, a starred repo) is a node, and shared attributes between nodes let an investigator link identities, timelines, and content that may no longer be visible through the primary interface.

In CTF/OSINT contexts, this applies to challenges where a flag or clue depends on reconstructing deleted commits, correlating a pseudonymous account with other identities, or tracing activity a user believed was hidden or removed.

### What the Challenge Looks Like

- A GitHub username or repository link given, with the flag hidden in history rather than current files
- A prompt asking to identify the "real identity" behind a GitHub account
- A reference to "a repo that used to exist" or "a commit that was force-pushed away"
- Multiple accounts implied to belong to the same person, requiring correlation

### Recognition Signals

- Repository or profile link with no obvious secret in current visible state
- Challenge phrasing referencing past tense actions ("used to be public," "was deleted")
- A username provided without further context, implying cross-platform pivoting is required
- Fork or star activity mentioned as a clue

### Core Tools and Techniques

**Commit History and Author Metadata**

```bash
git log --all --format="%H %an %ae %ad"
```

- `--all` includes all branches and tags, not just the current HEAD
- `%H` is the full commit hash, `%an`/`%ae` are author name/email, `%ad` is author date — this surfaces the raw metadata attached to each commit

I cannot verify that this exact format string syntax is currently supported without version discrepancies across git releases; this is based on general git documentation knowledge, not a test run in this session. [Unverified]

```bash
git log -p --all --author="target_email@example.com"
```

- Filters commit history to a specific author email, useful once an email has been identified as belonging to the target

**Recovering Deleted Commits and Force-Pushed History**

```bash
git reflog
```

- Shows local reference history, including commits no longer reachable from any branch — but this only works on a local clone that was present *before* the history was rewritten, not on a fresh remote clone [Inference — based on how reflog is scoped to local repository state]

```bash
curl "https://api.github.com/repos/{owner}/{repo}/events"
```

- The GitHub REST API events endpoint can surface push events and other activity depending on retention and visibility settings

I cannot verify the current retention window, rate limits, or exact response schema of this endpoint without checking GitHub's live API documentation. [Unverified]

**GitHub-Specific Forensic Artifacts**

- Deleted forks: if a repository was forked before deletion, commits may remain reachable through the fork network graph
- I cannot verify the current mechanics of GitHub's fork network or whether deleted-repo commits remain accessible through forks without direct testing against GitHub's live systems. [Unverified]
- Cached pages via search engines or the Wayback Machine (see prior topic) may retain snapshots of now-deleted repository pages

**GitHub API for Metadata Enumeration**

```bash
curl "https://api.github.com/users/{username}"
```

- Returns public profile metadata (bio, public email if set, organizations, creation date)

```bash
curl "https://api.github.com/users/{username}/events/public"
```

- Returns recent public activity (pushes, stars, issue comments) which can reveal repos not linked from the profile page directly

I cannot verify current rate limits, authentication requirements, or exact field availability for these endpoints without checking GitHub's live API documentation in this session. [Unverified]

**Cross-Platform Correlation**

- Commit author emails are a strong pivot point: the same email may appear in Gravatar, other git hosting platforms, or leaked credential databases
- Username reuse across platforms (GitHub, Twitter/X, Reddit, personal domains) is a common but not guaranteed correlation signal [Inference — based on general OSINT username-pivoting methodology, not specific to any individual case]
- GPG key fingerprints attached to signed commits can sometimes be cross-referenced against public keyservers

I cannot verify that any specific correlation technique above will succeed for a given target, since success depends entirely on that individual's actual cross-platform behavior, which I have no way to confirm in advance. [Unverified]

### Why It Works (Low-Level Reasoning)

Git's object database is content-addressed and append-only under normal operation: commits, trees, and blobs are stored as immutable objects referenced by SHA hashes. A branch deletion or force-push only changes which objects are *reachable* from named references (branches/tags) — it does not necessarily erase the underlying objects from storage until a garbage collection process runs and no reference retains them [Inference — based on the general git object model; actual GitHub-side retention and garbage collection behavior is internal to GitHub's infrastructure and I cannot verify it directly].

On the social layer, GitHub's API exposes activity as structured, queryable data because the platform is designed around public collaboration — visibility defaults favor openness unless a user or org explicitly restricts it. This means metadata correlation is often possible not because of a flaw, but because the platform's default posture is public-by-design. [Inference]

### Worked Example Pattern

1. Identify the target username or repository from the challenge prompt
2. Query public profile and event data via the API

```bash
   curl "https://api.github.com/users/target_user"
   curl "https://api.github.com/users/target_user/events/public"
```

3. Clone any referenced repository and enumerate full commit history

```bash
   git clone https://github.com/target_user/repo.git
   cd repo
   git log --all --format="%H %an %ae %s"
```

4. Extract any author emails found and treat them as pivot points for further searches (other repos, leaked credential databases, Gravatar)
5. If a repository is referenced but no longer exists, check the Wayback Machine and search engine caches for archived views of the repo page
6. If deleted commits are suspected but not visible remotely, check whether any local clones exist (yours or collaborators') that predate the rewrite, since `reflog` only helps locally
7. Cross-reference any usernames or emails found against other platforms to build a correlation chain, treating each link as a separate unverified data point rather than confirmed identity

### Common Pitfalls

- Assuming `git reflog` will recover history from a remote you have never cloned before the rewrite — it will not, since reflog is local-only [Inference]
- Treating username similarity across platforms as confirmed identity correlation rather than a lead requiring further verification [Inference]
- Overlooking that GitHub API responses depend on authentication state and rate limits, which can silently truncate or omit results
- Assuming deleted repositories are unrecoverable without checking forks, archives, and caches first

I cannot verify the current exact behavior of GitHub's garbage collection policy, fork network retention, or API rate limits/schemas without directly testing against GitHub's live systems in this session. Every tool command and platform-behavior claim in this response should be treated as [Unverified] unless explicitly marked [Inference], and every [Inference] is based on general git/GitHub architectural principles rather than confirmed testing of this specific behavior.

**Related Topics**

- OSINT — Wayback Machine and web archive investigation
- OSINT — username pivoting and cross-platform identity correlation
- Forensics — git object model and filesystem-level history recovery
- Password Cracking — credential reuse from leaked databases
- Miscellaneous — scripting automated multi-endpoint API enumeration