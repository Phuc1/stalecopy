# stalecopy

**Finds old, unpatched code inside your project and tells you how to fix it. After an attack, it looks for what the attacker left behind and which passwords are in wrong hands.**

[Tiếng Việt](README.vi.md) · [How it works](docs/HOW-IT-WORKS.md) · [Measured results](docs/VALIDATION.md) · [Changelog](CHANGELOG.md) · [Contribute](CONTRIBUTING.md)

## What is the problem?

Many projects copy a library into their own tree: zlib, libpng, stb, cJSON, Mbed TLS, DOMPurify. When the original gets a security fix, nobody updates the copy. No lock file names it, so most scanners do not see it, and attackers can read the public fix and look for programs that still have the hole.

stalecopy takes the **fix commit** of a known vulnerability and looks for places where the old code is still there and the fix is not.

## What does it scan, and what does it look for?

You give it **a folder with source code or a published program**. It reads the files and never changes, runs or uploads them.

| It reads | It looks for | Example of a finding |
|---|---|---|
| source files: C, C++, C#, Java, JavaScript, Python, Go, Rust, PHP, Ruby | copied code without one of 112 known fixes. The list today is mostly C, C++ and JavaScript, with a little Python and C#; for other languages add your own fixes | `MISSING_FIX CVE-2022-37434 deps/zlib/inflate.c:767` |
| lock files and programs: npm, yarn, pnpm, Python, .NET, Maven, Gradle, jar, Go, Rust, PHP, Ruby | packages with a known vulnerability, and .NET versions without support | .NET 8.0.20 has CVE-2025-55315 |
| nginx and HAProxy files | settings that open a hole | the client can forge its own address |
| model files, MCP files, AI servers | files that run code when loaded, servers without a fixed version | `ai-pickle-runs-code model.pkl` |
| a web server, a disk or a Kubernetes export after an attack (`hunt`) | web shells, disguised or changed programs, encrypted files, strange jobs | `hunt-signature-broken bin/System.Helper.dll` |
| access and sign-in logs (`logs`) | stolen passwords and mass reading, which a firewall lets through | `logs-password-known` |
| your own domain behind Cloudflare (separate command) | a way around the firewall | the origin server answers directly |

**Who is it for?** Developers and small teams who want to know what to update. Companies that ask "which of our 200 repositories still has this bug?". People who send upstream fixes to open source projects.

**What it is not.** It is not a pentest tool: it attacks nothing and contains no exploits. It does not find unknown bugs. It does not change your files: it prints the fix, you decide. Only `quarantine` moves files, and it asks for each one. No finding does not mean secure.

## Run it: choose your system

There is **no port and no web page**. It is a command: it prints a report and ends. The first run downloads about 110 small fix commits from github.com, later runs reuse them.

### Windows

With Docker Desktop, in **PowerShell**:

```powershell
cd C:\work\my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0
```

Without Docker:

```powershell
Invoke-WebRequest https://github.com/Phuc1/stalecopy/releases/download/v0.5.0/stalecopy_windows_amd64.exe -OutFile stalecopy.exe
(Get-FileHash .\stalecopy.exe).Hash      # compare with SHA256SUMS on the release page
.\stalecopy.exe scan C:\work\my-project
echo $LASTEXITCODE
```

In the old command prompt (cmd.exe) write `%cd%` instead of `${PWD}`. The program is not signed with a Windows certificate, so SmartScreen may ask, and company computers may block it. Then use Docker.

### macOS

With Docker Desktop, in **Terminal**:

```bash
cd ~/my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0
```

Without Docker (Apple silicon; for Intel write `amd64`):

```bash
curl -fL -o stalecopy https://github.com/Phuc1/stalecopy/releases/download/v0.5.0/stalecopy_darwin_arm64
shasum -a 256 stalecopy      # compare with SHA256SUMS on the release page
chmod +x stalecopy
./stalecopy scan ~/my-project ; echo "exit code $?"
```

If you downloaded it with a browser, macOS blocks it because it is not notarized: `xattr -d com.apple.quarantine stalecopy`.

### Linux and WSL

With Docker:

```bash
cd ~/my-project
docker run --rm -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0
```

Without Docker (for ARM write `arm64`):

```bash
curl -fL -o stalecopy https://github.com/Phuc1/stalecopy/releases/download/v0.5.0/stalecopy_linux_amd64
sha256sum stalecopy          # compare with SHA256SUMS on the release page
chmod +x stalecopy
./stalecopy scan ~/my-project ; echo "exit code $?"
./stalecopy host             # also check the packages of this computer
```

### Commands

Put one of these after the image name or after the program name:

| Command | What it does | Network |
|---|---|---|
| `scan` | all four checks below in one report (the default in Docker) | github.com the first time, osv.dev |
| `tree` | copied source code | github.com the first time |
| `deps` | packages and .NET | osv.dev |
| `config` | nginx and HAProxy | none |
| `ai` | model files, MCP servers, AI servers | none |
| `host` | packages of the computer: Debian, Ubuntu, Alpine, Rocky, AlmaLinux, and .NET runtimes | osv.dev |
| `edge` | your own domain behind Cloudflare | your site |
| `hunt` | traces of an attack in a folder, a mounted disk or a Kubernetes export | none |
| `baseline`, `compare` | remember a clean folder, show every difference later | none |
| `logs` | stolen passwords and mass reading in log files | none, with `-cdn cloudflare` their address list |
| `quarantine`, `restore` | move a found file away after your yes, put it back | none |
| `pull` | only download the fixes, for computers without network | github.com |

Useful options: `-format json`, `-format sarif`, `-o FILE`, `-fail-on never`. They come before the path. `help` shows all.

Exit code `0`: nothing found. `1`: something found. `2`: a part could not be checked, read `NOT CHECKED` in the report.

## Found something. How do I fix it?

```console
MISSING_FIX  CVE-2022-37434     deps/zlib/inflate.c:767
              fix: update the library, or save https://github.com/madler/zlib/commit/eff308af425b.patch as fix.patch
                   and run: git apply --directory=deps/zlib --include=deps/zlib/inflate.c fix.patch
```

1. **Best:** replace the whole copy with the newest release of the library.
2. **Quick:** save the link as `fix.patch` and run the printed command in your project. `git apply` refuses when the code is too different, it does not guess.
3. Build, run your tests, and scan again. The line must be gone (`-all` shows it as `FIXED`).

This was tried on real old copies: zlib inside libgit2 1.5.0 and cJSON inside civetweb.

**A finding is not proof of an attack.** The code may be unused. Before you report something to another project, check that it is compiled and that an attacker can reach it.

## Attacked, or not sure? Start here

Modern attackers hide: a program inside a library with a Microsoft name, a page that is encrypted and unpacks itself in memory, a valid password instead of a hole. **stalecopy does not try to decode hidden code.** It asks questions that hiding does not answer:

| Hiding place | Question | Command |
|---|---|---|
| code inside a signed DLL or EXE | does the content still fit its own signature? | `hunt` |
| `svchost.exe`, `WmiPrvSE.exe` with a false name | does it lie where Windows keeps it? | `hunt` |
| packed or encrypted web page | why does it unpack and run something, and why is it in an upload folder? | `hunt` |
| changed Linux library, `ld.so.preload` | does it equal the file that the package installed? | `hunt` |
| anything unknown | **was it there when the folder was clean?** | `baseline`, `compare` |
| Kubernetes: new admin rights, a pod that owns the node | who is allowed to do everything? | `hunt` on an export |
| encrypted documents | do many files no longer begin like their type? | `hunt` |
| a stolen but correct password | does this account suddenly come from six countries, or read 500 records an hour? | `logs` |

```bash
# 1. Look. On the server itself, or better: with its disk mounted on a clean computer.
stalecopy hunt -format json -o report.json /var/www
stalecopy hunt /var/www                       # the same for people, with the steps to take (-lang vi: Vietnamese)

# 2. Compare with the release that you deployed. This finds what no rule knows.
stalecopy compare -to ./clean-release -ignore Upload,logs /var/www

# 3. Read the logs: IIS, nginx, Apache, Cloudflare (JSON lines), Microsoft Entra sign-ins (CSV)
stalecopy logs -cdn cloudflare access.log InteractiveSignIns.csv

# 4. Act. It asks for each file, keeps a copy with time and hash, and can put it back.
stalecopy quarantine -case ../evidence report.json
stalecopy restore    -case ../evidence 1

# Kubernetes
kubectl get pods,ds,deploy,sts,cronjobs,clusterrolebindings,rolebindings,mutatingwebhookconfigurations -A -o json > k8s.json
stalecopy hunt k8s.json
```

With Docker the folder is read only, so `hunt`, `compare` and `logs` work, `quarantine` needs the program itself: `docker run --rm -v "${PWD}:/src:ro" dphphuc/stalecopy:0.5.0 hunt`

**Why did the firewall not stop it?** Because a login with a real password is a correct login. A WAF judges one request, and each one was allowed. What helps: a second factor that cannot be phished, sign-in only from known devices, sessions bound to the device, and limits for what one account may read. `logs` finds the behaviour afterwards; the protection belongs into the login and the program. More: [docs/ATTACKED.md](docs/ATTACKED.md).

## What about new vulnerabilities?

| Kind | When is it found? |
|---|---|
| new vulnerability in a package (`deps`, `host`) | as soon as osv.dev has it: every run asks there |
| new fix for a copied library (`tree`) | after it is in the list. Add it yourself the same day: `stalecopy pull -sigs fixes CVE-2027-12345`, then `stalecopy tree -sigs fixes .` |
| the built-in list | a weekly job asks osv.dev for fixes that are missing; a person reads each one, tests it in both directions, and it ships with the next version |
| a bug that nobody knows yet | never. Use fuzzing, code review and a pentest for that |

## Does my computer need to be strong? Do I need an AI API?

No and no. It compares text, there is no model inside. Measured on 1 January 2027, 112 fixes, one CPU core:

| Project | Source files | Time | Memory |
|---|---|---|---|
| raylib | 379 | 2.0 s | 39 MB |
| Mastodon | 4,292 | 1.6 s | 18 MB |
| FFmpeg | 4,914 | 2.0 s | 24 MB |
| Godot (432 MB) | 9,257 | 5.3 s | 58 MB |

Godot also passed in a container limited to 1 CPU and 256 MB. Limit it yourself with `--cpus 1 --memory 256m`.

**AI is optional and helps after the scan**, with the question "can an attacker reach this code?". There is no API key in this tool, and it sends nothing to an AI service. Write a report with `-format json -o report.json` and give it to the assistant that you already use (Claude, ChatGPT, Gemini, or a coding agent that can read the repository):

> Here is a stalecopy report. For each MISSING_FIX: is the file compiled in this project, which input reaches the line, and can somebody outside control that input? Quote the lines you rely on. Say "not reachable" or "unknown" where that is the case.

Check the answer yourself, and do not upload code that your company does not allow to leave. Direct support for an API with your own key is on the roadmap.

## More ways to run it

```bash
# No network at all: download the fixes once, then cut the network.
docker run --rm -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0 pull
docker run --rm --network none -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0 tree

# As strict as possible: no rights, no writable file system.
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v "${PWD}:/src:ro" -v stalecopy-sigs:/sigs dphphuc/stalecopy:0.5.0

# Compose, after cloning this repository. SRC is the folder to check.
SRC=/path/to/project docker compose run --rm scan

# With Go, or as an own image with the tests of the release.
go install github.com/Phuc1/stalecopy/cmd/stalecopy@v0.5.0
docker build -t stalecopy:dev . && scripts/test-image.sh stalecopy:dev
```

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

### Versions

Images have the full version as their only tag. There is no `latest`, so you always know what you run. Docker Hub keeps the **newest 3 versions**; older programs stay on the GitHub releases page. No image is pushed before [`scripts/test-image.sh`](scripts/test-image.sh) passes, and the pushed image is pulled and tested again. The programs are tested on Linux, Windows and macOS.

Remove everything: `docker volume rm stalecopy-sigs` and `docker image rm dphphuc/stalecopy:0.5.0`.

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
- **The built-in list is not complete.** On 1 January 2027 osv.dev knew 58 more vulnerabilities of the libraries in the list, most of them in libexpat, and for many it names no fix commit. Each one needs a person who finds the commit. This is the easiest way to help.
- If a project rewrites a place after the fix, an up to date copy can be reported as `MISSING_FIX`. The built-in list is checked for this every week, your own patches are not.
- Lines are compared after comments and white space are removed. Renamed variables or a different line wrap end in `REVIEW` or in nothing.
- Very small fixes with no distinctive line around them cannot be searched for. They are named under `NOT CHECKED`.
- `pull CVE-...` needs a link to the fix commit in the OSV record, and many records have none or name a release commit. Then give it yourself: `pull CVE-2021-3520=lz4/lz4@8301a21773ef61656225e264f4f06ae14462bca7`. The built-in watch list does this.
- `host` has no data for Windows and macOS. It prints the version and says so. RPM systems other than Rocky and AlmaLinux are not mapped yet.
- `ai` looks for known tricks. **No finding does not make a model file safe**: a pickle can hide a call in ways that no list of names covers. Prefer safetensors.
- `config` reads files one by one. Values from `include`, Lua, a template engine or an ingress controller are not followed.
- `edge` sees only what your network sees, and only the address that you give. It cannot prove that no other way to the origin exists.
- **`hunt` without a finding does not mean clean.** It does not see code that lives only in memory, drivers and firmware, NTFS alternate streams, or a new trick in a place with no rule. It checks that a signature fits the file, not who signed it. The comparison with package files works on Debian and Ubuntu only. It does not replace an EDR or incident responders.
- `compare` is only as good as the clean state. Make the baseline from the release, not from a server that may already be taken, and keep it on another machine.
- `logs` finds patterns with fixed limits. A slow, careful attacker stays below them.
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
6. Optional: ask an AI service about reachability, with your own key, off by default, sending only the lines around a finding.

## License and contributing

[Apache-2.0](LICENSE): everybody may use, change and sell it, also companies, and contributors give a patent license with their code. Help is welcome, above all from people who know C, .NET, Java or a library in the list: [CONTRIBUTING.md](CONTRIBUTING.md).

A security problem in stalecopy itself: [report it privately](https://github.com/Phuc1/stalecopy/security/advisories/new), not as an issue.

Maintainer: [Phuc1](https://github.com/Phuc1). Written with the help of an AI assistant (Claude).
