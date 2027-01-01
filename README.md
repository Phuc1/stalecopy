# stalecopy

Finds **code that misses a known security fix**, above all copied source code that other scanners do not see, and a few settings that open a hole: nginx, HAProxy, AI servers, a site behind Cloudflare.

Projects often carry a copy of zlib, expat, libwebp, cJSON or `requests` in their own tree. No lock file names that copy, so most dependency scanners do not see it, and it stays old. stalecopy takes the fix commit of a CVE and looks for places where the old code is still there and the fix is not.

```console
$ docker run --rm -v "${PWD}:/src:ro" dphphuc/stalecopy:0.3.0
MISSING_FIX  CVE-2022-37434     deps/zlib/inflate.c:767
              1 of 1 hunks without the fix, 0 fixed, 0 changed by others; patch CVE-2022-37434__madler_zlib__eff308af425b.patch
```

One static program for Linux, Windows and macOS. No dependencies. It only reads, and never runs anything from the tree it scans.

## Run it with Docker

Go to the folder you want to check, then run **one line**. It is the same on Linux, macOS, WSL and in Windows PowerShell:

```bash
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.3.0
```

In the old Windows command prompt (cmd.exe) write `%cd%` instead of `${PWD}`.

What to expect:

- **There is no port and no web page.** It is a command: it prints the report and ends. In Docker Desktop the container is gone afterwards, that is normal.
- Your folder is mounted read only (`:ro`). Nothing in it is changed or uploaded. Package names and versions go to osv.dev, file contents do not.
- The first run downloads about 110 small fix commits from github.com. The volume `stalecopy-sigs` keeps them, so later runs are fast.
- Exit code: `0` nothing found, `1` something found, `2` a part could not be checked. Show it with `echo $?` (bash) or `echo $LASTEXITCODE` (PowerShell).

| I want to | Put this after the image name |
|---|---|
| check everything (the default) | `scan` |
| only copied source code | `tree` |
| only packages: npm, Python, .NET, Java, Go ... | `deps` |
| only nginx and HAProxy files | `config` |
| only model files, MCP servers, AI settings | `ai` |
| a JSON report | `scan -format json > report.json` |
| a report for GitHub code scanning | `scan -format sarif > report.sarif` |
| never fail a build | `scan -fail-on never` |
| see all options | `help` |

More ways to run it:

```bash
# No network at all: download the fixes once, then cut the network.
docker run --rm -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.3.0 pull
docker run --rm --network none -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.3.0 tree

# As strict as possible: no rights, no writable file system.
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.3.0

# Compose, after cloning this repository. SRC is the folder to check.
SRC=/path/to/project docker compose run --rm scan

# Build the image yourself and run the same tests as the release.
docker build -t stalecopy:dev . && scripts/test-image.sh stalecopy:dev
```

PowerShell for the Compose line: `$env:SRC="C:/work/project"; docker compose run --rm scan`

### Versions

Images have the full version as their only tag, for example `0.3.0`. There is no `latest`, so you always know what you run. [CHANGELOG.md](CHANGELOG.md) says what each version changes. Docker Hub keeps the **newest 3 versions**; older programs stay on the GitHub releases page. To update, change the number; to remove everything: `docker volume rm stalecopy-sigs` and `docker image rm dphphuc/stalecopy:0.3.0`.

No image is pushed before [`scripts/test-image.sh`](scripts/test-image.sh) passes, and the pushed image is pulled and tested again.

## Run it without Docker

Take the program for your system from the releases page, compare it with `SHA256SUMS`, or build it with Go:

```bash
go install github.com/Phuc1/stalecopy/cmd/stalecopy@latest
stalecopy scan path/to/project
```

| Command | Looks at | Network |
|---|---|---|
| `tree` | copied source code against fix commits | no |
| `deps` | npm, yarn, pnpm, Python, Go, Rust, PHP, Ruby, Maven, Gradle, `.jar`/`.war`, and **.NET**: `*.deps.json`, `packages.lock.json`, `project.assets.json`, `*.csproj`, `Directory.Packages.props`, `packages.config`, shared runtimes | osv.dev |
| `config` | nginx and HAProxy files: client address that anybody can forge, rate limit by a header, old TLS, path traversal by `alias`, backend certificate not checked, load balancing traps | no |
| `ai` | model files that run code when loaded (pickle, `.pt`), `trust_remote_code`, MCP servers without a fixed version or with a secret in the file, AI server images without a version, open Ollama | no |
| `host` | Debian, Ubuntu, Alpine, Rocky, AlmaLinux packages, installed .NET runtimes | osv.dev |
| `edge` | your own domain behind Cloudflare | your site |

### .NET

Scan the **publish folder**, not only the source: `App.deps.json` names everything that ships, also indirect packages and, for a self-contained program, the runtime itself. Versions without support are reported, because an empty result for them would be wrong: no fixes means no new advisories either.

### A domain behind Cloudflare

```console
$ stalecopy edge shop.example.com                 # prints a TXT record to add
$ stalecopy edge -token TOKEN -origin 203.0.113.7 shop.example.com
HIGH    edge-origin-open  shop.example.com
        origin answers https directly with 200: WAF, rate limits and bot rules of the CDN can be walked around
```

It works only after a DNS record proves that the domain is yours. It sends about six ordinary requests and no attack strings. Run it from a network that is not on the allow list of the origin. Before you test more than this, read [Cloudflare's rules](https://developers.cloudflare.com/fundamentals/reference/scans-penetration/).

### Your own fixes

Put a patch from `git format-patch -1` into a folder, for example `fixes/MYBUG-1__fix.patch`, and run `stalecopy tree -sigs fixes path/to/project`. That answers "which of our repositories still have this bug?". `stalecopy pull -sigs fixes CVE-2022-37434` adds the fix commit of a CVE. With `-sigs` the built-in list is not used.

GitHub Actions:

```yaml
- uses: Phuc1/stalecopy@<commit>
  with: {path: ., command: scan, fail-on: missing}
```

`command: tree` is the default and needs only the patches.

## Verdicts

| Verdict | Meaning |
|---|---|
| `MISSING_FIX` | the old code is there, the fix is not |
| `PARTIAL_FIX` | some parts of the patch are there, some are not |
| `REVIEW` | same place, but changed by somebody: a person has to look |
| `FIXED` | the fix is there (shown with `-all`) |

### What the rules mean

Findings of `config`, `ai`, `edge` and .NET support carry `HIGH`, `MEDIUM`, `LOW` or `INFO` and a fix. `HIGH` and `MEDIUM` change the exit code. In tests, examples and documentation they become `INFO` (shown with `-all`), except model files that run code and secrets in MCP files.

Exit code 0: nothing found. 1: something found. 2: error, the answer is not complete.

`NOT CHECKED` at the end lists everything that was left out. Read it before you trust an empty result.

## Limits

- **A finding is not yet a vulnerability.** The code may be unused or not compiled. Check that it can be reached before you report anything.
- If a project rewrites a place after the fix, an up to date copy can be reported as `MISSING_FIX`. The built-in list is checked for this every week, your own patches are not.
- Lines are compared after comments and white space are removed. Renamed variables or a different line wrap end in `REVIEW` or in nothing.
- Very small fixes with no distinctive line around them cannot be searched for. They are named under `NOT CHECKED`.
- `pull CVE-...` needs a link to the fix commit in the OSV record, and many records have none or name a release commit. Then give it yourself: `pull CVE-2021-3520=lz4/lz4@8301a21773ef61656225e264f4f06ae14462bca7`. The built-in watch list does this.
- `host` has no data for Windows and macOS. It prints the version and says so. RPM systems other than Rocky and AlmaLinux are not mapped yet.
- `ai` looks for known tricks. **No finding does not make a model file safe**: a pickle can hide a call in ways that no list of names covers. Prefer safetensors.
- `config` reads files one by one. Values from `include`, Lua, a template engine or an ingress controller are not followed.
- `edge` sees only what your network sees, and only the address that you give. It cannot prove that no other way to the origin exists.
- .NET Framework 4.x is patched by Windows Update and is not checked.
- Measured results, also the weak points: [docs/VALIDATION.md](docs/VALIDATION.md).

## Related tools

- [osv-scanner](https://github.com/google/osv-scanner), Trivy, Grype: packages with a version. Use them first; `deps` and `host` here are a small built-in check, not a replacement.
- [Vanir](https://github.com/google/vanir): the same idea with ready signatures, made for Android, C/C++ and Java.
- [Vendetect](https://github.com/trailofbits/vendetect): finds where copied code comes from.

stalecopy is for the case in between: any fix commit, several languages, one small program in CI.

## Roadmap

1. Windows and .NET Framework: compare the build number with Microsoft's monthly security data.
2. macOS and Homebrew packages.
3. Compare tokens instead of lines, to survive a new line wrap.
4. Measured cases for Java, C#, JavaScript and Go.
5. Kubernetes: ingress annotations and Gateway API routes.

Apache-2.0. Written with the help of an AI assistant (Claude).
