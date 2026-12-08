# EnvGuard

> **Guide & Preview:** [amarnl.github.io/guides/envguard.html](https://amarnl.github.io/guides/envguard.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** `v0.1.0` — Working Python CLI (stdlib only, no dependencies)

Pre-push secret & large-file scanner for Git repositories. Catches `.env` files, API tokens, private SSH keys, and >50 MB binaries before `git push`.

## Usage

```bash
python src/main.py .
python src/main.py /path/to/repo
```

## Planned Features

- Pattern & entropy scan for API keys, tokens, and private keys
- `.env` and large binary (>50 MB / >100 MB) pre-push guard
- One-command Git `pre-commit` / `pre-push` hook installer
