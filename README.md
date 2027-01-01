# stalecopy

Finds **copied source code that misses a known security fix**.

Projects often carry a copy of zlib, expat, libwebp, cJSON or `requests` in their own tree. No lock file names that copy, so most dependency scanners do not see it, and it stays old. stalecopy takes the fix commit of a CVE and looks for places where the old code is still there and the fix is not.

```console
$ stalecopy pull CVE-2022-37434
$ stalecopy tree libgit2-1.5.0
MISSING_FIX  CVE-2022-37434     deps/zlib/inflate.c:767
              1 of 1 hunks without the fix, 0 fixed, 0 changed by others; patch CVE-2022-37434__madler_zlib__eff308af425b.patch
```

One static program for Linux, Windows and macOS. No dependencies. It only reads, and never runs anything from the tree it scans.

## Use

```bash
go install github.com/Phuc1/stalecopy/cmd/stalecopy@latest

stalecopy pull @signatures/watchlist.txt   # fix commits of often copied libraries
stalecopy tree  path/to/project            # copied code, works offline
stalecopy deps  path/to/project            # lock files, asks osv.dev
stalecopy host                             # Debian, Ubuntu, Alpine, Rocky, AlmaLinux packages
```

You can put your own patch in `signatures/`, for example `MYBUG-1__fix.patch` from `git format-patch -1`. That answers "which of our repositories still have this bug?".

Docker Desktop: see the first lines of `compose.yaml`. `tree` runs without network, as an unprivileged user, with the source mounted read only.

GitHub Actions:

```yaml
- uses: Phuc1/stalecopy@<commit>
  with: {path: ., fail-on: missing}
```

## Verdicts

| Verdict | Meaning |
|---|---|
| `MISSING_FIX` | the old code is there, the fix is not |
| `PARTIAL_FIX` | some parts of the patch are there, some are not |
| `REVIEW` | same place, but changed by somebody: a person has to look |
| `FIXED` | the fix is there (shown with `-all`) |

Exit code 0: nothing found. 1: something found. 2: error, the answer is not complete.

`NOT CHECKED` at the end lists everything that was left out. Read it before you trust an empty result.

## Limits

- **A finding is not yet a vulnerability.** The code may be unused or not compiled. Check that it can be reached before you report anything.
- If a project rewrites a place after the fix, an up to date copy can be reported as `MISSING_FIX`. The built-in list is checked for this every week, your own patches are not.
- Lines are compared after comments and white space are removed. Renamed variables or a different line wrap end in `REVIEW` or in nothing.
- Very small fixes with no distinctive line around them cannot be searched for. They are named under `NOT CHECKED`.
- `pull CVE-...` needs a link to the fix commit in the OSV record, and many records have none or name a release commit. Then give it yourself: `pull CVE-2021-3520=lz4/lz4@8301a21773ef61656225e264f4f06ae14462bca7`. The built-in watch list does this.
- `host` has no data for Windows and macOS. It prints the version and says so. RPM systems other than Rocky and AlmaLinux are not mapped yet.
- Measured results, also the weak points: [docs/VALIDATION.md](docs/VALIDATION.md).

## Related tools

- [osv-scanner](https://github.com/google/osv-scanner), Trivy, Grype: packages with a version. Use them first; `deps` and `host` here are a small built-in check, not a replacement.
- [Vanir](https://github.com/google/vanir): the same idea with ready signatures, made for Android, C/C++ and Java.
- [Vendetect](https://github.com/trailofbits/vendetect): finds where copied code comes from.

stalecopy is for the case in between: any fix commit, several languages, one small program in CI.

## Roadmap

1. Windows: compare the build number with Microsoft's monthly security data.
2. macOS and Homebrew packages.
3. Compare tokens instead of lines, to survive a new line wrap.
4. Measured cases for Java, C#, JavaScript and Go.

Apache-2.0. Written with the help of an AI assistant (Claude).
