# EnvGuard

> **Status:** Early Scaffold / Planning

Pre-push secret & large-file scanner for Git repositories. Catches `.env` files, API tokens, private SSH keys, and >50 MB binaries before `git push`.

## Planned Features

- Pattern & entropy scan for API keys, tokens, and private keys
- `.env` and large binary (>50 MB / >100 MB) pre-push guard
- One-command Git `pre-commit` / `pre-push` hook installer
