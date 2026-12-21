# strix-max

A fork of [usestrix/strix](https://github.com/usestrix/strix) that adds sign-in with a Claude Pro/Max subscription, next to the ChatGPT one upstream already has:

```bash
strix auth login claude
export STRIX_LLM="claude/claude-opus-5-5"
```

The README's "Sign in with a Claude subscription" section has the details.

## Staying current with upstream

`.github/workflows/sync-upstream.yml` runs every day at 04:23 UTC, and on demand from the Actions tab (Sync upstream, Run workflow). It merges upstream `main` into this repository's default branch:

- Nothing new upstream: it stops.
- New upstream commits: it merges them and pushes the merge commit. The fork's own commits are never rewritten, so changes made here stay.
- A conflict, when upstream changed the same lines as this fork: it pushes nothing and opens an issue named "Upstream sync conflict" that lists the files. Later runs fail the same way and comment on that issue until the conflict is resolved.

### One-time setup: `SYNC_TOKEN`

GitHub won't let the built-in Actions token push a commit that changes a file in `.github/workflows/`, and every upstream change to its own workflows is such a commit. Without a token that may do so, those syncs fail at the push step.

1. Create a fine-grained token at GitHub, Settings, Developer settings, Fine-grained tokens. Give it access to this repository only, with the permissions Contents: Read and write, and Workflows: Read and write.
2. Add it to this repository under Settings, Secrets and variables, Actions, as a secret named `SYNC_TOKEN`.

### Resolving a conflict

```bash
git fetch upstream
git merge upstream/main         # stops at the conflicting files
# edit the files, keeping both upstream's change and ours
uv run pytest                   # make sure both still work together
git add <resolved files>
git commit
git push origin main
```

Then close the issue. The next run finds the fork up to date.

Here `upstream` is the remote `https://github.com/usestrix/strix.git` and `origin` is this repository.
