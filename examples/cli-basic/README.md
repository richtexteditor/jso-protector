# A protected JavaScript release with GitHub Actions

This small, inspectable project builds an HTML page and a JavaScript public API,
protects them with the hosted service, tests the protected output, then checks
artifact hashes and source-map absence. It is a starting point, not a benchmark.

## Run from this repository

Use Node.js 22 and run these commands inside this directory:

```sh
npm install
npm run build
npm run preflight
```

The local dependency points to the CLI two directories above. These steps build
and inspect the sample without calling the protection API. Preflight may report
missing credentials before you configure them.

Set `JSO_API_KEY` and `JSO_API_PASSWORD` using credentials for your own account,
then run `npm run release`. The balanced preset requires an eligible paid plan
and allowance. Selected JavaScript is uploaded to the hosted service. Do not
put credentials in source files, shell transcripts or screenshots.

## Publish your own example repository

Copy this example's files into a repository you control. Replace the local
`jso-protector` dependency in package.json with the public package:

```sh
npm pkg delete devDependencies.jso-protector
npm install --save-dev --save-exact javascriptobfuscator-com
```

Remove the repository-relative `$schema` field from jso.config.json, or point it
to `./node_modules/javascriptobfuscator-com/jso.config.schema.json`. Commit
package.json and package-lock.json. Ignore node_modules, dist and dist-protected.

Download the workflow from the
[GitHub Actions generator](https://javascriptobfuscator.com/docs/npmcli.aspx#ci-generator)
and place it at `.github/workflows/protected-release.yml`. Keep this example's
config, which reserves its public API names. Add the two API credentials as
GitHub Actions secrets. Trigger **protected-release** manually in Actions.

The workflow uploads an artifact only after protection, smoke tests and hash
verification succeed. It does not deploy. Use its protected artifact as the
input to a separate deployment step, never the original dist directory.

## What the smoke test proves

It reads only dist-protected, checks the HTML script reference, executes the
trusted build output in Node with a minimal window global, and calls the public
API. Missing output, renamed/missing APIs, exceptions and wrong results fail.
The test intentionally does not load dist when protected output is absent.

This is not a real browser test. For a production app add browser tests for DOM
behavior, lazy routes, storage, network requests and target browsers. Do not
reuse node:vm to execute untrusted uploads; it is not a security boundary.

## Troubleshooting

- Missing artifact: fix protection; do not weaken the smoke test or deploy dist.
- Public API missing: review reservedNames and test your integration contracts.
- Authentication/allowance error: confirm the key belongs to the intended account.
- Source-map audit fails: remove release maps and stale sourceMappingURL comments.
- A workflow retry may consume allowance again. Inspect usage after ambiguous
  network errors rather than automatically retrying the entire protection job.
