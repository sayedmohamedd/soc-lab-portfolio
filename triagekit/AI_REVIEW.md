# Code review log

This file records how the code was reviewed and what the review found.

## Method
1. Every function was read line by line against the requirement it serves.
2. Expected outputs (`expected/`) were written by hand from the sample data before the toolkit was run.
3. After the first run, all outputs were compared with the expected files and the full suite was run.
4. Bugs were then injected on purpose, one at a time, to prove the tests can fail. Each change was
   reverted with `git checkout` and the suite was run again (66 passed).

## Break-and-restore experiments (real results)
| Injected change | Result |
|---|---|
| Plain `\b\d{1,3}(\.\d{1,3}){3}\b` instead of the IPv4 pattern with lookarounds | whole-pipeline report test failed (`10.1.2.3` found inside `10.1.2.3.4`) |
| CSV neutralisation switched off | report test failed (`=SUM(1+2) lab note` was written as a formula) |
| Threshold `>=` changed to `>` | `test_threshold_exactly_at_and_one_below` failed |
| Cache disabled | `test_repeated_ip_is_looked_up_once_through_the_cache` failed |
| Retry limit ignored | `test_retries_are_bounded_and_the_failure_is_recorded` failed |

## Honest note
All five failures above were injected by the review itself. On the real code the first run matched the
expected files and the suite passed, so no natural bug was caught by the tests in this version.

## Checks done on the generated and typed code
- No secret, key or real data in the code, tests, data or Git history (`git log -p` searched for `key`, `token`, `password=`).
- No function can block, disable, isolate or delete anything (test `test_no_source_file_can_block_disable_isolate_or_delete`).
- Wording uses lead, evidence and recommend; "malicious" and "blocked" never appear as a conclusion.
- Only documentation IP ranges and example domains appear in the data.
- Live enrichment was only exercised with fake responses; no real API call was made.
