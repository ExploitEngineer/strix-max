# strix-max

[Strix](https://github.com/usestrix/strix), the open-source AI pentesting agent, running on your **Claude Pro/Max subscription** instead of a metered API key.

Everything else is upstream Strix, merged in automatically every day.

## What this fork adds

Upstream Strix can already run on a ChatGPT subscription. This fork adds the same for Claude:

- `strix auth login claude` signs in with your Claude account in the browser. On a machine without a browser, `--manual` lets you open the link anywhere and paste back the code Anthropic shows.
- `STRIX_LLM="claude/<model>"` runs scans on that subscription. Requests go to Anthropic the way Claude Code sends them, so the plan accepts them.
- Tokens refresh on their own, so long scans don't stop when a sign-in expires.
- `strix auth status` and `strix auth logout` handle both subscriptions.

## Install

You need Python 3.12+, [uv](https://docs.astral.sh/uv/) and Docker.

```bash
git clone https://github.com/ExploitEngineer/strix-max.git
cd strix-max
uv tool install --editable .
```

To update, run `git pull`. Code changes apply right away; when dependencies change, run the install command again.

## Use

```bash
strix auth login claude                    # one-time browser sign-in
export STRIX_LLM="claude/claude-opus-5-5"  # any Claude model your plan includes
strix --target https://your-app.example    # scan as usual
```

| Command | What it does |
| --- | --- |
| `strix auth login claude [--manual]` | Sign in with a Claude Pro/Max plan |
| `strix auth login chatgpt` | Sign in with a ChatGPT Plus/Pro plan (upstream) |
| `strix auth status` | Show which subscriptions are signed in |
| `strix auth logout [claude\|chatgpt]` | Forget one sign-in, or all of them |

Sign-ins are stored in `~/.strix/subscription-auth.json`. For targets, scan modes and every other option, see the [Strix docs](https://docs.strix.ai).

> [!WARNING]
> Anthropic doesn't officially support Claude subscriptions outside its own apps. Only scan systems you are authorized to test.

## Staying in sync with upstream

A [scheduled workflow](workflows/sync-upstream.yml) merges `usestrix/strix` into `main` every day at 04:23 UTC. You can also run it from the Actions tab.

- It merges and never rewrites history, so changes made in this fork stay.
- If upstream changes the same lines as this fork, it pushes nothing and opens an issue named "Upstream sync conflict" that lists the files.

To resolve a conflict:

```bash
git remote add upstream https://github.com/usestrix/strix.git  # once
git fetch upstream
git merge upstream/main         # stops at the conflicting files
# fix the files, keeping upstream's change and ours
uv run pytest
git add <fixed files>
git commit
git push origin main
```

Then close the issue.

The workflow pushes with a `SYNC_TOKEN` secret: a fine-grained token for this repository with Contents and Workflows set to read and write. GitHub's built-in token can't push upstream's workflow changes.

## License

Apache-2.0, the same as upstream. Strix is built by [usestrix](https://github.com/usestrix/strix). This fork only adds the Claude sign-in.
