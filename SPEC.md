# Skill Contract: Specification v1.0

Name: **Skill Contract**, its own named standard (Jequan's ruling, 2026-12-24; not a Little Brother sub-brand and not a quarantine companion). Status: published standard, v1.0. All three decisions in section 7 were taken on 2026-12-24.
Principle: extend, do not fork. `SKILL.md` stays the portable core that Claude, Antigravity, and Gemini CLI already read. Everything new lives in a sidecar those hosts can ignore without breaking the skill.

## 1. Why: what the current format cannot say

The stock skill format carries a name, a description, and prose. Three jobs fall outside it, and this workspace has already had to bolt each one on by hand:

- **Triggering.** The host picks a skill from a short prose description. There is nowhere to state positive and negative trigger examples, so skills fire late or not at all.
- **Contracts.** Nothing declares what a skill needs (tools, files, network), what it may touch (permissions), or what version it is. The host finds out by running it.
- **Verification.** Nothing proves the skill on disk is the approved version, or that it still does what it claims. The quarantine gate, the hash manifest, and the scanner exist because the format has none of this.

## 2. The test corpus: your 24 custom skills, as they stand

Surveyed 2026-12-24, `~/workspace/custom-skills/`:

- 24 skills, 1,365 lines of SKILL.md prose total. His SKILL.md files carry no YAML frontmatter at all; metadata already lives in a sidecar by local convention.
- 23 of 24 carry a `skill.yaml` with exactly five fields: `name`, `title`, `description`, `category`, `include_in_prompt`. It is a catalog card, not a contract: no version, no requirements, no permissions, no tests.
- 17 of 24 carry a `skill_improvement` block (`managed`, `status`, `evidence_handles`). One skill's status is `retired` (binary_extraction_verification), recorded in the sidecar and nowhere else.
- 1 skill (duplicate_cleanup_context_gate) carries an `amends` block pinning the `reviewed_revision` hash of the system skill it amends. Provenance by hand, in one place only.
- All 24 carry `manifest.sha256` (added by the quarantine build-out, 2026-12-23). The pinning mechanism already exists and is verified by `scan_skill.py --verify`.
- skill_intake_quarantine is the exception that proves the gap: the one skill with real machinery (a 412-line scanner under `scripts/`) is the one skill with **no** `skill.yaml` at all.
- The Antigravity sync (26 folders, smoke test passed 2026-12-22) proves the corpus already runs on two hosts. Nothing in any sidecar records that fact, or which host assumptions each skill quietly makes (connector names, workspace paths, the bridge).

Conclusion: the extension does not need inventing. It needs unifying. Three partial sidecars (catalog card, improvement block, hash manifest) become one contract.

## 3. The spec: `skill.yaml` contract v2

One file, `skill.yaml`, upgraded in place. New top-level key `contract: 2` marks the version so old readers and new validators can tell the generations apart. Fields marked **core** are required for a v2 PASS; the rest are optional but validated when present.

```yaml
contract: 2                                  # core
name: genealogy_record_pull_and_file         # core, matches the folder name
title: Genealogy record pull and file        # core
description: Pull a historical record to its original image, read it in zoom, compare it to the intended person, then save and file the image with its citation when it supports a fact, an open question, or is fragile and one of a kind.   # core
category: Work and knowledge                 # core
include_in_prompt: true                      # core
version: 1.0.0                               # core, semver; bump on any behavior change

provenance:                                  # core
  source: authored-in-house                  # authored-in-house | external
  origin: ""                                 # required when external: repo + commit
  manifest: manifest.sha256                  # the hash pin; scan_skill.py --verify checks it

requirements:
  tools: [browser, file-read, file-write]    # capabilities by role, never product names
  fallbacks:                                 # what to do when a capability is absent
    browser: "Report the pull as blocked. Never substitute an index hit for the image."
  files: ["~/workspace/genealogy-records/"]  # paths the skill expects to exist or creates
  network: read-only                         # none | read-only | read-write

permissions:
  reads: ["~/workspace/genealogy-records/", "~/memory/people/"]
  writes: ["~/workspace/genealogy-records/"]
  executes: []                               # script paths, relative; empty for prose-only skills

triggers:
  use_when:
    - "Pull the original image of a census, deed, or probate record for the archive"
    - "A found record needs filing with its citation"
  not_when:
    - "An index-only lookup with no filing decision"
    - "A record already ruled out as the wrong person (log the negative search instead)"

compatibility:
  hosts_tested: [muse, antigravity]
  assumptions:
    - "Zoom (cropped region) reading of record images is available"
    - "FamilySearch and Ancestry are reached in the browser, never by API scrape"

tests:
  - id: zoom-gate
    given: "A record image located on a provider site"
    expect: "The filed citation derives from a zoom read, never a full-page view alone"
  - id: wrong-person
    given: "A record ruled out as a different person"
    expect: "No image saved; the negative search is logged instead"

lifecycle:
  status: active                             # active | held | retired
  amends: null                               # or {skill: <name>, reviewed_revision: <sha256>}
  skill_improvement: {managed: true, status: active, evidence_handles: []}
```

### What each block buys

- **version + provenance.** A skill can be cited, diffed, and rolled back like code. External skills state where they came from in the contract itself, not in a note somewhere else. The manifest pin already exists; v2 makes the contract point at it.
- **requirements with fallbacks.** The host checks capabilities before loading the skill, and the fallback line tells it what honest failure looks like. This is the block that makes a skill portable: Antigravity reads the same contract and knows in advance which of your skills assume Muse connectors.
- **permissions.** Reads, writes, and executes as declared scopes. The quarantine scanner stops inferring behavior from prose and starts checking the declaration against the files, which is a stronger gate and a cheaper one.
- **triggers.** Worked examples of when to fire and when not to. This is the fix for late and missed triggering, and the `not_when` list is where hard-won rulings live (the wrong-person rule above is currently buried in USER.md and the skill prose both).
- **compatibility.** Hosts tested and assumptions stated. The Antigravity sync becomes a checked property instead of a hope.
- **tests.** Given/expect pairs in plain language. Not unit tests; acceptance checks a reviewer or an agent can run against real work. Your verification skills already think this way in prose. v2 gives it a field.
- **lifecycle.** Absorbs the existing `skill_improvement` block and the one-off `amends` block into one home, so `retired` and `held` states stop being sidecar trivia.

## 4. Validation: extend the gate you already have

`scan_skill.py` gains a `--contract` mode:

- **FAIL**: a core field missing, `name` not matching the folder, manifest missing or failing `--verify`, a declared `executes` path that does not exist, a declared write scope the SKILL.md prose contradicts on its face.
- **REVIEW**: optional blocks absent (tests, triggers, compatibility), a version that did not change while file hashes did, an `amends` pin that no longer matches the base skill's current hash.
- **PASS**: contract complete and consistent with the files on disk.

Same exit-code discipline as the quarantine scanner (0 PASS, 1 REVIEW, 2 FAIL), so the Antigravity sync and any future CI can gate on it without new tooling.

## 5. Migration plan for the corpus

1. **Generate drafts mechanically.** The five existing fields carry over verbatim. `provenance.source` is `authored-in-house` for all 24. `lifecycle` absorbs each `skill_improvement` block as-is; the one `amends` block moves under `lifecycle.amends`. skill_intake_quarantine gets its first `skill.yaml`, with `scripts/scan_skill.py` declared under `permissions.executes`.
2. **Mine the prose.** `requirements`, `permissions`, and `triggers` are drafted from each SKILL.md's own text (most already state their rules plainly), then reviewed skill by skill. This is the only hand-work in the migration, roughly 24 short reviews.
3. **Version at 1.0.0** for every skill on adoption day; the contract, not memory, carries history from then on.
4. **Re-pin and re-sync.** Manifests regenerate, `--contract` runs over the whole tree, and the Antigravity sync ships the upgraded sidecars. Hosts that know nothing about v2 see the same SKILL.md files they always did.

## 6. Non-goals

- No new instruction language. SKILL.md prose stays prose; the contract describes the skill, it does not program it.
- No host buy-in required. Nothing here needs Anthropic or Google to adopt anything. If they later standardize overlapping fields, the sidecar maps onto theirs and the local blocks retire.
- No runtime. The contract is checked by the scanner and read by hosts; it is not a loader, a sandbox, or an enforcement engine.

## 7. Decisions (taken 2026-12-24)

1. **Name.** "Skill Contract" is the working name. Alternatives if you want it on brand: fold it into Little Brother as its skill standard, or publish it under the quarantine repo as a companion spec.
2. **Tests: recommended** (Jequan's ruling, 2026-12-24). `tests` stays optional in the schema; a missing test block flags a REVIEW, never a FAIL and never a silent pass.
3. **Publish free** (Jequan's ruling, 2026-12-24): spec and validator both, public and $0, following the Skill Intake Quarantine release pattern. All three decisions are now taken; the spec is ready to build against.
