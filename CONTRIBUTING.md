# Contributing

Thank you for looking at SessTrace. Small, clear changes are welcome.

## Before a change

- Run the tests: `python -m unittest` from the repository root (no installation needed; the standard library is enough).
- Keep the package to the standard library. A dependency would have to be justified by a clear need.
- Keep every change covered by a test.

## The frozen records

The files under `checks/external_targets`, `checks/phase2`, `checks/phase3`, `checks/phase3b`, `checks/phase3c`,
`checks/records`, `checks/release_test_20261117` and `checks/runner_check_20261118`, and the reference output under
`src/sesstrace/lab/reference` and `src/sesstrace/lab/metadata`, are a frozen record of published runs. Their hashes are
part of the evidence and are checked by the test suite. Do not edit them. A new run is recorded under a new folder.

## The container runners

`checks/run/` drives the public-software checks and needs a Linux machine with a container engine. A change there is
validated by running the checks on such a machine, not only by the unit tests. State clearly, in the pull request and in
the changelog, whether a runner change was validated on a container engine or only against the stand-in in
`tools/dry_run_runners.sh`.

## Reporting a security problem

Please report a suspected vulnerability in SessTrace privately, as described in [SECURITY.md](SECURITY.md), rather than
in a public issue.

## Commits

Describe what changed and why. Keep the subject short. The changelog records each released change.
