# Changelog

Every version names what changed. Images carry the full version as their only tag; Docker Hub keeps the newest 3.

## 0.5.0 (2027-01-01)

- After an attack: `hunt` looks for web shells, disguised programs, libraries that were changed after signing, changed Debian and Ubuntu files, strange jobs, encrypted documents and dangerous objects in a Kubernetes export. It does not need to decode hidden code.
- `baseline` and `compare` show every difference to a clean state, also of things that no rule knows.
- `logs` finds password sprays, passwords in wrong hands, tokens for everybody, records read one by one and visitors around the CDN. It reads IIS, nginx, Apache, Cloudflare JSON lines and Microsoft Entra sign-ins.
- `quarantine` moves a found file away after a yes for each file, `restore` puts it back.
- The report lists what to do, in order, in English or Vietnamese (`-lang vi`).

## 0.4.0 (2027-01-01)

- The report says how to fix: the link to the fix commit and the `git apply` command for your folder.
- Shorter report: more than 40 lines about fixes that can only be searched in part are now one line.
- README rewritten: what it scans and why, separate steps for Windows, macOS and Linux, how to fix, new vulnerabilities, CPU and memory, AI. Also in Vietnamese.
- New: how the matching works, how to contribute, issue forms.
- The release downloads each program again and runs it on Linux, Windows and macOS.
- A weekly job lists fixes that the built-in list does not have yet.

## 0.3.0 (2027-01-01)

- One command is enough: `docker run --rm -v "${PWD}:/src:ro" dphphuc/stalecopy:0.3.0`. The list of fixes is part of the program and the fix commits are downloaded on first use.
- 56 more fixes, 112 in all: stb, miniaudio, dr_libs, lodepng, tinyxml2, Mbed TLS 3.6, DOMPurify, moment, lodash, Newtonsoft.Json.
- Every fix in the list is now tested in both directions: the code just before the fix must be reported, the newest code must not. One old entry was blind and is gone.
- `scan` no longer gives up when one part has no network. It prints the rest, names the missing part and ends with exit code 2.
- The same place is listed once, not once per built file of a patch.
- Images: tested before and after the push. No `latest` any more.

## 0.2.0 (2027-01-01)

- New commands `scan`, `config`, `ai`, `edge`.
- `deps` and `host` read .NET; `deps` also reads Maven, Gradle, jar, yarn, pnpm and Pipfile.lock.

## 0.1.0 (2027-01-01)

- First version: `pull`, `tree`, `deps`, `host`.
