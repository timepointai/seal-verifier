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
3. Recomputes SHA-256 over the served `preimage` (UTF-8 bytes) and checks it equals `hash`, and that the preimage is RFC 8785 canonical JSON. The format version is read from the preimage (`v` inside the hashed bytes), never from the feed.
4. Compares every decision-relevant field the feed shows (`label`, `question`, `probability`, `window_end`, `resolves_by`, `criteria`, `void_rule`, `baseline`, `visibility`) with the sealed value; for v2 `probability` is compared with the sealed `probability_bp`. A field the feed shows that the preimage does not hold is printed as an **unsealed claim** and never counted as verified; an unsealed probability, question or window makes the seal `INCOMPLETE` at best.
5. Downloads both OpenTimestamps proofs (`proof_urls`). It refuses a proof URL that is not on the API's own origin (it is not fetched), the same proof listed twice, and two proofs with the same bytes. It checks each proof commits to `hash` and follows it to its attestation:
   - **complete**: the proof ends at a Bitcoin block. The tool fetches that block's 80-byte header from two public explorers (blockstream.info, mempool.space), checks the header hashes to the block hash they report and that they agree, checks the header's proof of work against its own `nBits` target (and that the target is a real mainnet one for that height), and that the header's Merkle root is the proof's result. It prints `sealed before <block time> UTC (Bitcoin block N)`.
   - **pending**: the calendar has not anchored it in a block yet. It prints `pending` and the calendar URL. `--upgrade` asks the calendars for the finished proof now.
6. Checks `sealed_at` against the block. For v2 it is sealed, and the proof must come after it (less two hours of block-time slack) and by 00:00 UTC three days after its day. For v1 it is the feed's claim: a claimed time after the block (beyond the slack), or more than 72 hours before it, fails.
7. For a v2 seal, reads the whole public log (`/public/v1/log`), checks it with the reference chain rules and checks the seal is in it with the same bytes. Until the log is served this is `n/a`, so a v2 seal is `INCOMPLETE` at best.
8. Prints the settlement fields if the seal is settled (`resolution`, `outcome`, `settled`, `source_url`, `settled_via`, `hit`), each marked as an unsealed claim: a seal's hash says nothing about how it was settled.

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
- The feed's displayed forecast fields match the sealed ones; any it shows that are not sealed are labelled unsealed claims.
- A v2 seal is in a public log that verifies from its genesis.

Not checked yet:

- **Chaining of v1.** v1 seals are independent: nothing links one seal to the next. The v2 log's genesis commits every public v1 hash (a Merkle root over them), so once the log is live a v1 seal dropped or added later shows up as a genesis mismatch; `sealverify/sealv2.py` (ported from Timepoint's reference checker) and `roots` check that.
- **Baselines.** v1 seals do not commit to a baseline (a model's or market's probability at seal time), so the tool cannot say whether the forecast beat one.
- **Settlements.** The settlement on a seal record (`resolution`, `outcome`, `hit`, `source_url`) is a claim by Timepoint. For v1 it is not hashed or timestamped at all; for v2 the settlement is its own record in the log, which `roots` checks for chain order but not for truth. The tool prints it as an unsealed claim; check the `source_url` yourself.
- **Resolution criteria and void rules.** Not committed in v1.

Trust assumptions:

- **Block identity.** The tool trusts the explorers to report which block is at height N (it checks the header itself). To remove that, run `--no-bitcoin` and check the reported height against your own node, or use the `ots verify` client with a node.
- **Block time.** Bitcoin block timestamps can be off by up to about two hours. "Sealed before" means "existed before this block"; the honest bound is the block time plus that tolerance.
- **The feed.** The tool reads only what the public feed serves. A seal that was never published cannot be checked; a seal removed from the feed is caught only by the v2 chain.

## Daily roots and the git witness

Once the v2 log is live, Timepoint closes each UTC day that has new log records with a `daily_root` record: an RFC 6962 Merkle root over that day's record hashes, linked to the previous day's root by `prev_root`. The server lists every root, oldest first, at `GET https://app.timepointai.com/public/v1/log/roots` (each item: `day`, `hash`, the exact `canonical` text whose SHA-256 is `hash`, `first_seq`, `last_seq`, and the two OpenTimestamps `proofs` once stamped), and the log itself at `GET /public/v1/log`. Until the log is live the roots endpoint returns 404, and both tools below say so and stop.

A root only helps if Timepoint cannot quietly replace it later, so each one is witnessed outside Timepoint:

- **Git, by 01:00 UTC on D+1.** The `witness` workflow (`.github/workflows/witness.yml`) runs at 00:20 and 00:45 UTC and hourly as a catch-up. With no credentials it fetches the roots and, for each one not yet here, appends one line to `roots/YYYY/YYYY-MM.jsonl` (RFC 8785 canonical JSON: `day`, `root`, `hash`, `prev_root`, `first`, `head`, `count`, `first_seq`, `last_seq`, `canonical`, as served). A second step creates the commit, `witness: root <day> <hash12>`, through the GitHub API (`createCommitOnBranch`) with no author, committer or date of its own: GitHub writes the commit, sets its time and signs it with its own key (committer `GitHub`, login `web-flow`, shown as Verified). Lines are never rewritten or deleted. If the server later serves a different root for a day already here, or stops serving it, the witnessed line stays, the difference is recorded in `roots/CONFLICTS.md`, and the job fails. A daily root is immutable, so a conflict means the log was rewritten.
- **The witness line on Bitcoin.** In the same commit the workflow saves two OpenTimestamps proofs of the line itself (`roots/YYYY/<day>.a.ots` and `.b.ots`, over SHA-256 of the line without its newline) and upgrades them on later runs until they reach a block. That bounds when the line existed without trusting GitHub.
- **The root on Bitcoin, by 00:00 UTC on D+3.** Timepoint stamps the hash of the root record on two calendars, like a seal, and serves the proofs with the root.

Check them:

```
git clone https://github.com/timepointai/seal-verifier && cd seal-verifier
python -m sealverify roots              # served roots vs. the log, this repo's history, GitHub and Bitcoin
python -m sealverify roots --offline    # the witnessed lines only (no Timepoint server)
```

For each root it checks:

1. the root record is a well-formed v2 `daily_root` and `hash` is the SHA-256 of its canonical form;
2. the log: it reads all of `/public/v1/log`, checks each item against its own canonical text, checks the whole chain with the reference rules (`sealv2.verify_chain`: every record hash, every `prev` link, the genesis over the public v1 seals, re-seals, settlements and disputes), and checks the root against it (`sealv2.verify_roots`: it follows the previous root, covers the next `count` records, and `first`, `head` and the recomputed RFC 6962 root match);
3. the served root matches the witnessed line, and every witnessed day is still served;
4. the git witness: the commit that first added the line (from your clone's history) is on GitHub's `main`, GitHub reports it verified and signed by `web-flow`, and GitHub's time for it (the later of its commit date and when GitHub verified the signature) is no later than D+1 01:00 UTC. A commit that is unsigned, signed by anyone else, or not on GitHub fails, whatever its local date says;
5. both proofs of the witness line reach a Bitcoin block by D+3 00:00 UTC;
6. both served proofs of the root reach a Bitcoin block by D+3 00:00 UTC.

Every block header is checked for proof of work against its `nBits` target. A root is `VERIFIED` only when all of these pass; if the log is not served, GitHub cannot be reached (`--no-github`, or rate limits: set `GITHUB_TOKEN` for a higher limit), or a proof is pending, it is `INCOMPLETE` at best. A root that is late, missing past its deadline, conflicting, not covered by the log or unattested is `FAILED`. Exit codes are those of `verify`. It needs a full clone: a shallow one is refused.

What is still trusted. A plain git commit's date is written by whoever makes it; this check does not use it. What remains:

- **GitHub.** The commit time is GitHub's: it signed the commit and reports when. GitHub (or anyone who controls its signing key) could in principle sign a commit with a false date. The witness line's own Bitcoin proofs bound the same line independently, but only to within hours to days (calendars aggregate, and the bound is a block, not a minute), so the 01:00 deadline itself rests on GitHub.
- **The repository owner.** The owner can force-push `main`. A rewritten history cannot carry GitHub's signature on backdated commits, so `roots` fails it; but the owner could delete the history and start a new one, which you notice only if you held a copy. Watch or fork this repository, or fetch it on your own schedule: a difference between your copy and this one is evidence on its own.
- **Block identity and the explorers.** As for seals: explorers say which block is at a height; the tool checks the header's proof of work and that two explorers agree.
- **Your clone.** Which commit first added a line is read from your local history; GitHub then confirms that commit. Use a clone of the real repository.
- **Schedules.** Scheduled GitHub Actions runs can start late under load; the two early runs leave room for that.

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

python -m sealverify roots [--repo DIR] [--offline] [--no-github] [--no-bitcoin] [--upgrade] [--json] [--base URL] [--github-repo OWNER/NAME]
python -m sealverify.witness prepare --plan FILE [--repo DIR] [--no-stamp]          # the workflow, no credentials
python -m sealverify.witness publish --plan FILE --github-repo OWNER/NAME           # the workflow, GITHUB_TOKEN
```

The public list is rate limited (60 requests a minute per IP); `--all` backs off and takes about a minute and a half for 42 seals.

## Development

```
python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -t .
```

Tests run offline against fixtures captured from the feed on 2026-12-04 (`tests/fixtures/`), plus a synthetic copy of one seal with its preimage filled in. `SEALVERIFY_NETWORK_TESTS=1` adds a live check.

`sealverify/jcs.py`, `sealverify/otsproof.py` and `sealverify/sealv2.py` are copied from Timepoint's seal tooling, which writes the seals; `tests/test_sealv2.py` and `tests/fixtures/v2/` are its vectors and tests.

## License

Apache-2.0. See `LICENSE`.
