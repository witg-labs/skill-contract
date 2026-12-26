# Skill Contract

A contract format for agent skills, and the validator that checks it.

A skill today is a name, a short description, and prose. That leaves three
jobs with nowhere to live: when the skill should fire and when it should not,
what it needs and what it is allowed to touch, and any proof that the skill
on disk is the version that was approved. Skill Contract puts those in one
sidecar file, `skill.yaml`, next to the `SKILL.md` every host already reads.
Hosts that know nothing about the contract ignore the sidecar and lose
nothing.

## What a contract declares

- **Version and provenance.** Semver, where the skill came from, and a hash
  manifest pin, so a skill can be cited, diffed, and rolled back like code.
- **Requirements with fallbacks.** The capabilities the skill needs, named by
  role rather than by product, and one line per capability saying what honest
  failure looks like when it is absent.
- **Permissions.** The read, write, and execute scopes the skill claims. The
  validator checks the declaration against the files, instead of inferring
  behavior from prose.
- **Triggers.** Worked examples of when to fire the skill and when not to.
  The negative list is where hard-won rulings live.
- **Compatibility.** Hosts the skill has been tested on, and the assumptions
  it quietly makes.
- **Tests.** Given and expect pairs in plain language. Recommended, not
  required: a missing test block flags a review, never a failure.
- **Lifecycle.** Active, held, or retired, plus a pin to any base skill the
  skill amends, so an amendment can be checked against the base it reviewed.

The full format is in [SPEC.md](SPEC.md). A complete worked example from a
real skill is in [examples/](examples/).

## The validator

`scan_skill.py --contract` checks a skill against the standard. It is the
same scanner that gates the Skill Intake Quarantine, extended with a
contract mode. Python standard library only, so it runs anywhere Python
does, unchanged.

```
python3 scan_skill.py <skill-dir> --contract     # one skill
python3 scan_skill.py <parent-dir> --contract    # every skill under a folder
```

Verdicts use the quarantine discipline:

- **FAIL** (exit 2): a core field missing, the name not matching the folder,
  the manifest missing or failing verification, a declared execute path that
  does not exist, or a declared write scope the prose contradicts on its
  face.
- **REVIEW** (exit 1): an optional block absent (tests, triggers,
  compatibility), or an amends pin that no longer matches the base skill.
- **PASS** (exit 0): the contract is complete and consistent with the files
  on disk.

## The reference corpus

The standard was built by unifying what a working library of 24 skills had
already bolted on by hand: a catalog card, an improvement record, and a hash
manifest, three partial sidecars that wanted to be one contract. All 24
skills in that corpus now carry contract v2 sidecars and pass the validator:
24 PASS, 0 REVIEW, 0 FAIL.

## License

MIT. Written In The Genome.


## Citation and related works

Skill Contract, by Jequan Davis, Written In The Genome. Archived on Zenodo. Cite all versions (concept DOI, always resolves to the latest): https://doi.org/10.5281/zenodo.25650340. The v1.0.1 deposit: https://doi.org/10.5281/zenodo.25650341.

Its validator extends the Skill Intake Quarantine scanner, the gate these skills pass through: https://doi.org/10.5281/zenodo.25650338.
