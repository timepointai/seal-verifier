# seal-verifier

Check a Timepoint sealed forecast yourself, from the public feed, without trusting Timepoint's servers for anything but the bytes they serve.

```
pip install -r requirements.txt
python -m sealverify seal_4d9bbdb9f959
python -m sealverify verify --all
```

For one seal id it:

1. Fetches `https://app.timepointai.com/public/v1/seals/<id>` (no account, no key).
2. Checks the id is `seal_` + the first 12 hex digits of `hash`.
3. Recomputes SHA-256 over the served `preimage` (UTF-8 bytes) and checks it equals `hash`. It also checks the preimage is RFC 8785 canonical JSON and that the label, probability and window the feed displays are the ones inside the preimage.
4. Downloads both OpenTimestamps proofs (`proof_urls`), checks each one commits to `hash`, and follows it to its attestation:
   - **complete**: the proof ends at a Bitcoin block. The tool fetches that block's 80-byte header from two public explorers (blockstream.info, mempool.space), checks the header hashes to the block hash they report, that they agree, and that the header's Merkle root is the proof's result. It prints `sealed before <block time> UTC (Bitcoin block N)`.
   - **pending**: the calendar has not anchored it in a block yet. It prints `pending` and the calendar URL. `--upgrade` asks the calendars for the finished proof now.
5. Prints the settlement fields if the seal is settled (`resolution`, `outcome`, `settled`, `source_url`, `settled_via`, `hit`).

Each seal ends with one verdict:

| verdict | exit code | meaning |
|---|---|---|
| `VERIFIED` | 0 | every check passed, including the hash recompute and a Bitcoin anchor on both proofs |
| `FAILED` | 1 | something did not match: treat the seal as not proven |
| `INCOMPLETE` | 3 | nothing failed, but something could not be checked yet (no preimage published, a proof still pending, `--no-bitcoin`) |

Exit code 2 means the feed could not be read or the seal id does not exist. `--json` prints one JSON report per seal.

## Current state of the feed (December 4, 2026)

The feed does not publish preimages yet; that change is being rolled out. Until it is, every seal reads `preimage not published by the feed yet` and ends `INCOMPLETE`: the proofs and Bitcoin anchors still check, but only against the published hash, not against the forecast text. Seals made in December are still pending on the calendars; `--upgrade` completes the ones the calendars have already anchored.

## What is checked, and what is not

Checked:

- The published hash is the SHA-256 of the published preimage (once preimages are served).
- Both proofs commit to that hash, and a complete proof reaches a real Bitcoin block header. The hash therefore existed before that block was mined.
- The feed's displayed forecast fields match the sealed ones.

Not checked yet:

- **Chaining.** v1 seals are independent: nothing links one seal to the next, so this tool cannot tell whether a seal was quietly dropped or replaced before anyone looked. The next format (v2) adds a hash chain (`prev`), a genesis record with a Merkle root over every v1 hash, and a daily root stamped on Bitcoin. `python -m sealverify roots` already checks the daily roots against the git witness and Bitcoin (see below). `sealverify/v2.py` has the Merkle and chain primitives and `tests/test_v2_vectors.py` the draft vectors (skipped by default, `SEALVERIFY_V2=1` to run); the checks are not wired in yet.
- **Baselines.** v1 seals do not commit to a baseline (a model's or market's probability at seal time), so the tool cannot say whether the forecast beat one.
- **Settlements.** In v1 the settlement (`resolution`, `outcome`, `source_url`) is a claim by Timepoint, not hashed or timestamped. The tool prints it; check the `source_url` yourself.
- **Resolution criteria and void rules.** Not committed in v1.

Trust assumptions:

- **Block identity.** The tool trusts the explorers to report which block is at height N (it checks the header itself). To remove that, run `--no-bitcoin` and check the reported height against your own node, or use the `ots verify` client with a node.
- **Block time.** Bitcoin block timestamps can be off by up to about two hours. "Sealed before" means "existed before this block"; the honest bound is the block time plus that tolerance.
- **The feed.** The tool reads only what the public feed serves. A seal that was never published cannot be checked; a seal removed from the feed is caught only by the v2 chain.

## Daily roots and the git witness

Once the v2 log is live, Timepoint closes each UTC day that has new log records with a `daily_root` record: a Merkle root over that day's record hashes, linked to the previous day's root by `prev_root`. The server lists every root, oldest first, at `GET https://app.timepointai.com/public/v1/log/roots` (each item: `day`, `hash`, the exact `canonical` text whose SHA-256 is `hash`, `first_seq`, `last_seq`, and the two OpenTimestamps `proofs` once stamped). Until the log is live that endpoint returns 404, and both tools below say so and stop.

A root only helps if Timepoint cannot quietly replace it later. So each root is witnessed in two places it does not control alone:

- **Git, by 01:00 UTC on D+1.** The `witness` workflow in this repository (`.github/workflows/witness.yml`) runs at 00:20 and 00:45 UTC and hourly as a catch-up. It fetches the roots and, for each one not yet here, appends one line to `roots/YYYY/YYYY-MM.jsonl` (RFC 8785 canonical JSON: `day`, `root`, `hash`, `prev_root`, `first`, `head`, `count`, `first_seq`, `last_seq`, `canonical`, as served) and commits it as `witness: root <day> <hash12>`. Lines are never rewritten or deleted. If the server later serves a different root for a day already here, or stops serving it, the witnessed line stays, the difference is recorded in `roots/CONFLICTS.md`, and the job fails. A daily root is immutable, so a conflict means the log was rewritten.
- **Bitcoin, by 00:00 UTC on D+3.** The hash of the root record is stamped on two OpenTimestamps calendars, like a seal.

Check them:

```
git clone https://github.com/timepointai/seal-verifier && cd seal-verifier
python -m sealverify roots              # served roots vs. this repo's history and Bitcoin
python -m sealverify roots --offline    # only the witnessed lines and their commit times
```

For each root it checks that `hash` is the SHA-256 of the canonical root record, that `prev_root` names the previous root, that the served root matches the witnessed line, that the earliest commit adding the line (`git log --format=%cI -- roots/`) is no later than D+1 01:00 UTC, and that both proofs reach a Bitcoin block by D+3 00:00 UTC (plus the two-hour block-time tolerance). A root that is late, missing past its deadline, conflicting or unattested is `FAILED`; one still inside its deadlines is `INCOMPLETE`. Exit codes are those of `verify`. It needs a full clone: a shallow one is refused, because its oldest commit would appear to add every line.

What the commit time is worth. A git commit's timestamp is written by whoever makes the commit, so it is a claim, not a proof: the account that pushes here could backdate a commit, or rewrite history and force-push. The witness is credible for other reasons. The repository is public, so once a root is pushed anyone may have fetched it, and a rewrite cannot reach their copies. The commits are made by GitHub Actions, whose run history shows when each run happened (for as long as GitHub keeps it; the owner can delete runs, so it is supporting evidence, not proof). And the Bitcoin stamp, two days later, bounds the same hash independently. A root is only as safe as its copies: if you depend on these seals, watch or fork this repository, or fetch it on your own schedule, so that you hold the roots in a place Timepoint cannot touch. A difference between your copy and this one is evidence on its own.

Limits: scheduled GitHub Actions runs can start late under load (the two early runs leave room for that), and the D+1 check is run against whatever history your clone holds.

## Seal format (v1)

- Public seal: `hash = SHA-256(JCS(forecast))`, where JCS is RFC 8785 canonical JSON and the forecast object is `{visibility: "public", label, forecast: "Yes: <question>", probability, window_end}`. The feed serves the canonical text as `preimage`.
- Proofs: the 32-byte hash is submitted to two OpenTimestamps calendars (`a.` and `b.pool.opentimestamps.org`); each reply is served as a detached `.ots` file.
- Everything else on the record (`sealed_at`, `models`, status, settlement) is outside the hash.

## Options

```
python -m sealverify [verify] (<seal_id> ... | --all)
  --base URL     public API base (default https://app.timepointai.com)
  --no-bitcoin   do not fetch block headers from explorers
  --upgrade      ask the calendars to finish pending proofs
  --json         one JSON report per seal

python -m sealverify roots [--repo DIR] [--offline] [--no-bitcoin] [--json] [--base URL]
python -m sealverify.witness [--repo DIR] [--commit] [--base URL]   # what the workflow runs
```

The public list is rate limited (60 requests a minute per IP); `--all` backs off and takes about a minute and a half for 42 seals.

## Development

```
python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -t .
```

Tests run offline against fixtures captured from the feed on 2026-12-04 (`tests/fixtures/`), plus a synthetic copy of one seal with its preimage filled in. `SEALVERIFY_NETWORK_TESTS=1` adds a live check.

`sealverify/jcs.py` and `sealverify/otsproof.py` are copied from Timepoint's seal tooling, which writes the seals.

## License

Apache-2.0. See `LICENSE`.
