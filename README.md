# pubsafe

`pubsafe` is a local-only CLI for checking whether a repository is ready to make public. It looks for common secret patterns, forbidden generated folders, missing safety files, risky network or telemetry code patterns and generated files that should not be committed.

The tool is intentionally small, dependency-free and read-only by default.

## Why this exists

AI-assisted coding makes it easy to create public repositories quickly. It also makes it easy to publish `.env` files, build output, tokens, logs or telemetry code by accident. `pubsafe` gives a fast local preflight check before a repo goes public.

## Install

Run directly from this repository:

```sh
python -m pubsafe audit /path/to/repo
```

For local development:

```sh
python -m venv .venv
python -m pip install -e .
pubsafe audit .
```

## Usage

Audit a repository without modifying it:

```sh
pubsafe audit .
```

Generate standard safety files:

```sh
pubsafe init .
```

`pubsafe init` writes `.gitignore`, `LICENSE`, `SECURITY.md` and `README_PUBSAFE.md` only when they do not already exist. To overwrite those files, pass `--force`.

## Privacy

`pubsafe` runs locally. It does not collect user data, read browser profiles, inspect cloud accounts or access remote services.

## Security

`pubsafe` checks for common risky files and secret-shaped strings before publication. It is a local safety net, not a replacement for GitHub secret scanning, human review or key rotation after an accidental leak.

## No telemetry

`pubsafe` has no telemetry, analytics, tracking, crash reporting or usage reporting.

## Local-only behavior

`pubsafe` makes no network requests and sends no repository content anywhere. The audit command only reads files from the target directory.

## What files are generated

`pubsafe init` can generate:

- `.gitignore`
- `LICENSE`
- `SECURITY.md`
- `README_PUBSAFE.md`

No `.env` file is generated. No build folder, cache folder, log folder or dependency folder is generated.

## Safe usage before running in a real repo

Run `pubsafe audit .` first and review every finding. Commit or stash unrelated work before running `pubsafe init`. Run `git status --short` after generation and inspect generated files before committing. Use `--force` only after reviewing what will be replaced.

## Development

```sh
python -m unittest discover -s tests
```

