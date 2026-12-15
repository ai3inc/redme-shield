# Contributing

Thank you for looking at Redme Shield.

## Issues are welcome

- **Bugs, false positives, a crawler that was refused, a framework that does not mount cleanly, unclear
  documentation:** open an issue at https://github.com/ai3inc/redme-shield/issues. Include the engine (Node.js,
  Python, Go, PHP or Ruby) and version, how the engine is mounted, the proxy / CDN in front of the app, and what
  `npx redme-shield doctor` prints (it never prints a secret). The documentation is the short
  [README.md](README.md), the [full guide](docs/guide.md) and their translations in `docs/`.
- **Security vulnerabilities:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- Never paste secrets, real customer data or unredacted production logs into an issue.

## Pull requests are not accepted for now

The three engines are kept behaviour-identical (shared test vectors, one generated decoy table and crawler
snapshot), and every change goes through a security and performance review before release. Until that process can
take outside patches, pull requests are closed without merging. If you have a fix, describe it in an issue — a
failing test case or a short diff in the issue text is the most useful form.

## Running the checks yourself

```bash
npm test                                              # Node.js engine and CLI
python3 -m unittest discover -s tests -p "test_*.py"  # Python engine
cd go && go vet ./... && go test -race ./...          # Go engine
python3 bench/check.py                                # performance gate
python3 bench/plans_check.py                            # the help of the five command lines shows the plans of the README table
node bench/pack_check.mjs                             # npm tarball allow-list
python3 bench/wheel_check.py --no-isolation            # wheel and sdist allow-lists (first: pip install --require-hashes -r tools/release-requirements.txt)
python3 tools/gen_crawlers.py --check                 # the three engines embed the same crawler snapshot
```

No test needs a credential or reaches another machine. One Node.js test (the WebSocket handshake adapter) opens a
listening socket on the loopback address for a moment; no other test opens a network connection.

## Releases

A release is made by the maintainers from a tagged commit on `main` whose CI is green. The tags `vX.Y.Z` (npm, PyPI)
and `go/vX.Y.Z` (the Go module lives in the `go/` folder, so its tag carries that prefix) are pushed together, in one
`git push`; tags cannot be moved or removed (a repository rule), and a Go tag cannot be undone once the Go module proxy
has seen it, so a fix is a new patch release. The Python distribution is published by the workflow `publish-pypi.yml`.
It runs only when a maintainer starts it by hand (Actions, "Publish to PyPI", Run workflow) with the release tag chosen
as the workflow's ref — a tag, not a branch — and typed again as the input; the commit of that tag must be on `main` and
carry the same version in `pyproject.toml`, `package.json` and the engine. The build job installs the build tools from
`tools/release-requirements.txt` (hashes only), builds the wheel and the sdist, runs `bench/wheel_check.py` and
`twine check --strict`, and prints the sha256 of every file and of the wheel's content. The publish job runs in the
protected `pypi` environment (a required reviewer approves; only `v*` tags may deploy), is the only job that can ask for
an OpenID Connect token, receives exactly the files of the build job and uploads them through PyPI Trusted Publishing
with attestations — there is no upload token to leak. Every action in the workflow is pinned to a commit. The npm tarball
is checked with `node bench/pack_check.mjs` and published from a clean checkout of the tag.
