# After an attack

What the commands `hunt`, `compare`, `logs` and `quarantine` look for, why, and what they miss. The patterns come from real attacks; no customer data, names or addresses are in this repository.

## A typical chain, and where it shows

| Step of the attacker | What the firewall sees | What remains |
|---|---|---|
| tries a list of names from 100 addresses, mostly Tor | single failed logins | `logs-password-spray`: one program, many addresses |
| signs in with a password that leaked elsewhere | a correct login | `logs-password-known`: accepted from countries where the account never was |
| uploads a page through an allowed function | a normal upload | `hunt-script-in-upload`, `logs-page-in-upload-ran` |
| hides a second page between the real ones | nothing | `hunt-web-shell`, `logs-page-with-one-visitor`, `compare` |
| becomes SYSTEM and starts a job every day | nothing | `hunt-scheduled-job`, `hunt-false-system-name`, `hunt-program-in-open-folder` |
| puts code into a library | nothing | `hunt-signature-broken`, `hunt-system-file-changed`, `compare` |
| takes a token for every user | correct requests | `logs-token-for-everybody` |
| reads all records, one by one | correct requests | `logs-records-one-by-one` |
| asks for a new password for everybody | correct requests | `logs-reset-for-everybody` |
| goes to the server directly | nothing, it is not on the way | `logs-around-the-cdn`, `edge` |
| encrypts the files | nothing | `hunt-files-encrypted`, `hunt-ransom-note` |

## Order of work

1. Cut the network, do not switch off. 2. Save evidence. 3. Look (`hunt`, `compare`, `logs`). 4. Close the way in. 5. Move strange files away, or better build the machine again. 6. Revoke sessions and tokens, **then** change passwords, from a clean computer. 7. Watch: `compare` every night.

The commands print the steps that fit the findings, in English or with `-lang vi` in Vietnamese. They do not cut networks, change passwords or delete anything. Those decisions need a person who knows the system.

## Why quarantine is careful

It moves only files from a report of `hunt` or `compare`, only after a yes for each file (`-yes` answers for all), only when the file is still the one that was scanned, never through links or out of the scanned folder. The copy is checked before the original goes. Changed system files and libraries are not moved, because the system needs a file in that place. Everything can be put back with `restore`.

## Measured on 1 January 2027

- `hunt` on 55 public projects (43 applications and libraries, 12 server programs, among them WordPress, Moodle, Nextcloud, Joomla, phpMyAdmin): 1 finding of medium or higher, a test picture of GLPI that really contains PHP.
- A real signed Windows program of 80 MB: no finding. The same program with one changed bit: `hunt-signature-broken`.
- On every change, GitHub's Windows machine compares the result with `Get-AuthenticodeSignature` for 1,546 programs of PowerShell 7 and Git: the same answer for all of them. It taught us one thing: `git-bash.exe` of Git for Windows was changed after it was signed, Windows calls it not signed. Such files get the separate LOW rule `hunt-signature-destroyed`, or MEDIUM when they name Microsoft as their maker.
- Time: 53,298 files (6.3 GB) in 3.6 seconds on 2 cores once the disk has them in memory. The first run needs as long as the disk needs to read them (5 minutes on that machine).
- Changed Debian files: same result as `dpkg --verify` for the three packages that were compared.
- A sign-in log with 42,923 lines: 0.5 seconds.

Not measured: how many real web shells and real malware the rules miss. The tests use harmless samples. The rules for web requests were tested with made-up logs only.

## Kubernetes

Export and scan, see the README. The audit log tells who created an object; the export does not. Objects in `kube-system` that own the node are listed as LOW, because network plugins need it: read them once and know them.
