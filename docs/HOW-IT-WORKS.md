# How it works

No model, no guessing by version number. Everything below is in `internal/patch` and `internal/match`.

## From a fix commit to a signature

1. Take the commit that fixes a vulnerability, as a patch file.
2. Keep the changed places (hunks) in source files. Remove comments and white space, so that a reformatted copy still matches.
3. Each hunk has two sides: **old** (the context and the deleted lines) and **new** (the context and the added lines).
4. Lines that prove nothing, such as `}` or `return 0;`, do not count as evidence. A hunk without enough distinctive lines is not used, and the report says so.

## Searching a project

1. **Index.** All distinctive lines of all hunks go into one hash table, per language family.
2. **Filter.** Each source file is read once. For each line the table says which hunks contain it. Hunks with too few shared lines are dropped. Almost every file ends here, that is why it is fast.
3. **Place.** Shared lines vote for the offset at which the hunk would lie in the file. The 8 best places are looked at.
4. **Compare.** At each place the old and the new side are aligned with the code (longest common subsequence, with a preference for unbroken runs). If git named the function of the hunk and the file has that function, other functions are ignored.
5. **Decide.** At least 70% of the surrounding lines must be found again.

| Old lines | New lines | Verdict |
|---|---|---|
| there | not there | `MISSING_FIX` |
| gone | there | `FIXED` |
| some hunks each | | `PARTIAL_FIX` |
| similar place, neither side clear | | `REVIEW` |

Time grows with the amount of source code. Memory holds the signatures and a few files at a time, not the project.

## How we know that a signature is good

Every fix in the list is tested against its own project, every week:

- the code **just before** the fix must give `MISSING_FIX`, otherwise the signature is blind
- the **newest** code must not give it, otherwise the project has changed the place since and up to date copies would raise a false alarm

On top of that, 49 cases of real releases are compared with the expected answer: [VALIDATION.md](VALIDATION.md).

## The other checks

- `deps`, `host`: read names and versions from lock files, .NET files, jar files and package databases, and ask [osv.dev](https://osv.dev). CVEs in the CISA list of exploited vulnerabilities are marked.
- `config`: parses nginx and HAProxy files and applies fixed rules.
- `ai`: reads the instructions of pickle files without running them, and lists the functions they would call. Fixed rules for MCP and server settings.
- `edge`: asks for a DNS record as proof that the domain is yours, then sends about six ordinary requests.

## What it cannot do

It knows only fixes that exist. It does not know whether the code is compiled or reachable. Renamed variables and heavily changed copies end in `REVIEW` or in nothing.
