# Contributing

You do not need to be a security expert. Useful things, easiest first:

1. **Tell us about a wrong answer.** A false alarm or a missed copy: name the project, the commit and the line.
2. **Add a fix.** One line in `signatures/watchlist.txt`: `CVE-...=owner/repo@<40 digit commit>  # library`. Good candidates are small libraries that people copy. Then run `scripts/calibrate.sh`; it must end with `0 to remove`.
3. **Add a measured case** in `docs/validation.tsv`: a real release that has, or does not have, a fix. Java, C#, JavaScript and Go are missing.
4. **Code.** See the roadmap in the README. Open an issue first when it is more than a small change.

## Rules

- `gofmt`, `go vet ./...` and `go test ./...` are clean. New behaviour comes with a test that fails without it.
- No dependencies outside the Go standard library. That keeps our own supply chain empty.
- The program only reads. It never runs, changes or uploads what it scans.
- An answer that is not complete must say so (`NOT CHECKED`, exit code 2).
- No exploits, and no findings about other projects that are not public there yet. They belong to that project's security channel. A problem in stalecopy itself: [SECURITY.md](SECURITY.md).
- AI assistants are welcome. Say so in the pull request, and only send what you have read and run yourself.

## Sign your commits off

Use `git commit -s`. The line `Signed-off-by: Name <mail>` says that you may give this code under Apache-2.0 ([Developer Certificate of Origin](https://developercertificate.org/)). There is no other contract to sign, and you keep the copyright of your work.

## Who decides

One maintainer at the moment, [Phuc1](https://github.com/Phuc1). People with several good contributions are asked to become maintainers with write access. Changes to the matcher need the results of `scripts/validate.sh` and `scripts/calibrate.sh`, whoever writes them.

Be polite and talk about the code, not about the person. The maintainer removes insults and spam.
