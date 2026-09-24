# Compare protected artifact sizes locally

## Optional runtime comparison for trusted Node scripts

```sh
node bin/compare-runtime.js --trusted-code original.cjs protected.cjs
```

This executes both scripts three times in separate Node processes, alternates order, compares exact stdout/stderr hashes and reports a median process-time ratio only when the baseline is stable and every candidate run matches. Nonzero exits, timeouts or mismatches fail with exit code 2; input errors use 1. Output capture is limited to 1 MiB and each run has a five-second timeout. Reports contain hashes rather than raw script output.

**Not a security sandbox:** run only reviewed code you trust. Scripts inherit your user privileges, environment and working directory and may access files or networks. Use disposable isolated environments for unfamiliar vendor output. A timeout is not process-tree isolation. Timing includes Node startup, so it is unsuitable as a browser performance claim or a precise microbenchmark. Exact output agreement covers only the exercised behavior; add real application assertions. Empty-output scripts can match without exercising useful behavior.

Record vendor/version/preset separately. The supplied equivalent/broken test fixtures test the harness, not any vendor's obfuscation quality. Run the harness regression suite with `npm run test:evaluation` from the package directory.

From the package directory:

```sh
node bin/compare-builds.js original.js jso-output.js competitor-output.js --max-gzip-ratio 2
```

Reports raw bytes, gzip level-9 bytes, ratios and SHA-256 identities as JSON. Candidates are identified by their argument order; source contents and file paths are not included in the report. No code is executed or uploaded. Exit codes: 0 comparison complete/budget passed, 2 budget exceeded, 1 invalid input or file error.

Use the same original input and record the vendor version, edition and configuration alongside the report. A gzip ratio of 2 allows twice the baseline gzip size. Budgets are your project policy, not a security score. Node/zlib versions are recorded because compression results can vary across runtimes.

This does not check application behavior, browser compatibility, latency, source maps or protection strength. Run your normal application tests against each protected build before release. Do not publish private source maps or secret-bearing configuration with your comparison.
