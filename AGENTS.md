# ObjectShare Agent Instructions

These instructions apply to every change in this repository.

## Preserve the project

- Treat existing features, workflows, UI libraries, documentation, roadmap items,
  credits, and configuration values as intentional unless the user explicitly
  authorizes their removal.
- Modernization is not permission to redesign the product or delete historical
  functionality. Prefer focused, compatible changes.
- Before removing a file, dependency, workflow, asset, HTML fragment, or README
  section, inspect its current use and Git history. If it might be intentional,
  preserve it and secure or update it in place.
- Never remove or rewrite the README roadmap merely because work was requested on
  its TODOs. Keep the checklist and update each item's status accurately.
- Record every new user-visible feature in the README `## Roadmap` checklist as a
  completed `- [x]` item in the same change that implements it. A new object
  storage backend belongs in `### Supported Object Storage Services` instead:
  tick its existing `- [ ]` entry, or add a `- [x]` entry when the provider is
  not listed yet. A feature is not finished while either list still misrepresents
  what the code supports.
- Keep both checklists sorted: completed `- [x]` items first in case-insensitive
  alphabetical order, then unchecked `- [ ]` items in the same order. Insert new
  entries at their sorted position rather than appending them.
- Preserve the Tabler-based UI and the footer credit, including the heart icon and
  "Made with ... by Cat", unless the user explicitly requests a visual redesign or
  attribution change.

## Preserve automation behavior

- Do not delete or silently replace established GitHub Actions workflows. In
  particular, preserve `release.yml`, `workflow-runs-clean-up.yml`, and their
  established triggers and behavior.
- Secure workflows in place with least-privilege permissions. Do not mistake a
  third-party action for unwanted code when the user deliberately chose it.
- Never pin by SHA: reference actions by version tag (`actions/checkout@v7`) and
  container images by tag (`golang:1.27.4-alpine3.24`), never by commit SHA or
  `@sha256:` digest, in workflows, Dockerfiles, and Compose files. Do not add SHA
  pins as an audit or hardening step either; Dependabot keeps the tags current.
- `workflow-runs-clean-up.yml` must use `Mattraks/delete-workflow-runs`, retain runs
  for seven days, and keep at least one run per workflow unless the user requests a
  policy change.
- Container publication must always support GHCR. Docker Hub must remain optional:
  when any Docker Hub setting is missing, do not log in and do not pass an empty
  Docker Hub image to downstream actions.
- Construct optional `docker/metadata-action` image entries conditionally. An entry
  such as `name=,enable=false` is invalid because the empty name is still parsed.
- Normalize the GHCR repository path to lowercase before using it as a Docker image
  name.
- Jobs that use GitHub CLI without checking out the repository must pass
  `--repo "$GITHUB_REPOSITORY"` (or the command-specific equivalent). Do not rely
  on `gh` discovering a repository from `.git` when no checkout step exists.
- Validate workflow edits with `actionlint` and test important configuration
  branches, especially the zero-secret/default path, not only the fully configured
  path.

## Configuration compatibility

- Migrate `config.json` without losing or overwriting existing user values. Treat
  the real file as potentially secret; never print its credentials or copy them
  into examples, logs, or commits.
- Every new configuration option must be implemented consistently in the parser,
  validation, `config.json.example`, `.env.example` when applicable, and README.
  Documentation must state exactly where the option belongs.
- Do not percent-encode PostgreSQL timezone names as plain parameter values. Values
  such as `Asia/Taipei` must reach PostgreSQL unchanged rather than as
  `Asia%2FTaipei`. Add coverage for values containing `/` when changing DSN logic.

## Product constraints

- Use JWT exclusively for account authentication in this project. Do not add an
  opaque server-side login-session mechanism. Keep strict algorithm and claim
  validation, short token lifetimes, token-version invalidation, `jti` revocation,
  hardened browser cookies with CSRF protection, and bearer-token API support.
- When deployed behind Cloudflare, large uploads must use the supported direct-to-
  object-storage flow so request bodies do not traverse the proxied application
  endpoint. Do not describe evasion of provider limits as a production design.
- Preserve security boundaries when adding direct uploads: short-lived scoped
  presigned URLs, server-side authorization, size/type constraints, and a finalize
  step are required.

## Required change discipline

- Review `git diff` and `git status` before and after edits. Keep unrelated user
  changes intact.
- Use a `fix:`, `feat:`, or `chore:` prefix for each commit message. Choose the
  prefix that matches the change; security and bug fixes use `fix:`.
- For dependency or security upgrades, research current primary documentation,
  preserve behavior, and explain any unavoidable breaking change before making it.
- A syntax check alone is insufficient for configuration-heavy changes. Exercise
  the relevant behavior matrix and report what was actually verified.
- Record agent instructions in this `AGENTS.md` only. Do not create or write
  agent-specific instruction files such as `CLAUDE.md`, `.cursorrules`, or
  `.github/copilot-instructions.md`. Every agent working on this repository reads
  `AGENTS.md`; a tool-specific file is invisible to the others and silently forks
  the rules.
- Concrete failures that established these rules are recorded in personal global
  Codex memory, outside this repository. Do not commit a project `MEMORY.md`.
