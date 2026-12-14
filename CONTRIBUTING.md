# Contributing

Thank you for looking at Redme Shield.

## Issues are welcome

- **Bugs, false positives, a crawler that was refused, a framework that does not mount cleanly, unclear
  documentation:** open an issue at https://github.com/ai3inc/redme-shield/issues. Include the engine (Node.js,
  Python or Go) and version, how the engine is mounted, the proxy / CDN in front of the app, and what
  `npx redme-shield doctor` prints (it never prints a secret).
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
node bench/pack_check.mjs                             # npm tarball allow-list
python3 tools/gen_crawlers.py --check                 # the three engines embed the same crawler snapshot
```

No test opens a network connection or needs a credential.
