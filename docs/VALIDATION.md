# How well does `tree` work?

`scripts/validate.sh` clones real releases and compares the verdict with `validation.tsv`. CI repeats it every Monday.

Result on 1 January 2027, 12 fix commits, 11 vulnerabilities:

| Set | Cases | Right | REVIEW | Missed | False alarms |
|---|---|---|---|---|---|
| tuned | 34 | 30 | 4 | 0 | 0 |
| holdout | 15 | 14 | 1 | 0 | 0 |

- **tuned**: these releases were used while the matcher was written, so the number flatters the tool.
- **holdout**: looked at only after the matcher worked. One rule (fixes that replace one long line) was added afterwards, for cJSON; cJSON is therefore in the tuned set.
- **REVIEW** means "the place was found, but somebody changed it". All five come from code that was rewritten after or before the fix.

## Calibration, and a false alarm the table does not show

On the same day a scan of qtbase, which carries the newest PCRE2, reported two fixes as missing. PCRE2 had rewritten these places after the fix, so even the original project was reported. 49 cases were too few to show this.

`scripts/calibrate.sh` now compares every fix in `signatures/watchlist.txt` with the newest code of its own project and refuses a fix that is reported there. It removed 2 of 59. CI runs it every Monday. Patches that you add yourself or take from OSV are not calibrated: check a hit against the newest upstream code first.

What these numbers do not say:

- 49 cases are few. They are well known C and Python projects.
- Java, C#, Go, Rust, PHP, Ruby and JavaScript use the same method, but only unit tests cover them so far.
- False alarms were counted on these projects and these patches only.

Add a case: put the release in `validation.tsv`, the fix commit in `validation-fixes.tsv`, and run the script.
