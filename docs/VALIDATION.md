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

`scripts/calibrate.sh` now compares every fix in `signatures/watchlist.txt` with the newest code of its own project and refuses a fix that is reported there. It removed 2 of 59 at first. Since 0.3.0 it also checks the other direction: the code just before the fix must be reported. Of 76 new fixes 7 were reported by their own project or could not be used, and 5 more were blind; one of the old list was blind too. 112 are left. CI runs it every Monday. Patches that you add yourself or take from OSV are not calibrated: check a hit against the newest upstream code first.

## A finding is not a vulnerability: one worked example

A scan of 104 public projects on 1 January 2027 listed 8 with at least one missing fix. One of them carries a libpng without the fix for an out-of-bounds write in ARM code, compiles that code, and calls it with data from a file. That looks like a real hole. It was built for ARM and run with 80 images, with and without the fix: the output is equal, and the stray write ends at most 21 bytes before the row, inside the 32 bytes of padding that libpng keeps there. So the copy is old, updating it is right, but there is no proof of harm in that program. Do this work before you call something a vulnerability.

## The checks of settings

`config` and `ai` were run on 12 public projects (among them nginx, HAProxy, ingress-nginx, h5bp's nginx settings, vLLM, Ollama, Dify). Outside tests and examples: nginx and HAProxy files 0 alarms of medium or higher, AI 142, of which 135 are `trust_remote_code` inside vLLM, which is true but expected for a program whose job is to load models. Only these projects were counted, and nobody has measured yet what the rules miss.

What these numbers do not say:

- 49 cases are few. They are well known C and Python projects.
- Java, C#, Go, Rust, PHP, Ruby and JavaScript use the same method, but only unit tests cover them so far.
- False alarms were counted on these projects and these patches only.

Add a case: put the release in `validation.tsv`, the fix commit in `validation-fixes.tsv`, and run the script.
