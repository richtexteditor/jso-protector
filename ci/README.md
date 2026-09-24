# Protected GitHub releases

Start with `github-actions.yml`: build, protect through the hosted API, test the
protected application, verify its manifest and source-map policy, then upload.
It is manually triggered and does not deploy or publish anything automatically.

## Setup

1. Install `javascriptobfuscator-com` as an exact dev dependency using
   `npm install --save-dev --save-exact javascriptobfuscator-com`. Commit the
   package manifest and lockfile. The package supplies the `jso-protector` binary;
   the workflow uses that installed binary, never an implicit `npx` download.
2. Copy `jso.config.example.json` to your project as `jso.config.json`. Set
   `input` to `dist` and `output` to `dist-protected` for this template, or update
   every workflow path together. Select first-party chunks explicitly. Review
   exclusions: excluded JavaScript may be copied unchanged as an asset.
3. Store `JSO_API_KEY` and `JSO_API_PASSWORD` as GitHub Actions secrets for the
   paid/evaluation account you intend to use. Never put credentials in config.
4. Define `build` and `smoke:protected` scripts in your project's `package.json`.
   The latter must serve/import `dist-protected`, not `dist` or a development
   server. It receives `JSO_PROTECTED_DIR=dist-protected`. For a browser app,
   exercise startup, navigation, lazy chunks and important public APIs with
   your existing browser test runner. Do not rebuild during this smoke test.
5. Copy `github-actions.yml` to `.github/workflows/protected-release.yml` and
   trigger it with Actions > protected-release > Run workflow.

The workflow stops on missing credentials, missing smoke script, API errors,
smoke failures, manifest mismatches, exposed source maps or missing artifacts.
Verification runs after smoke tests so tests cannot silently modify protected
files before upload. Manifest verification proves integrity, not application
correctness or that every copied vendor file was obfuscated.

## Deployment and operations

Deploy only the successful `protected-dist` artifact. Do not fall back to `dist`
or use `continue-on-error` on protection/testing steps. Add your deployment step
after verification, or use a dependent job that downloads this exact artifact.
Pin third-party Actions to reviewed commit SHAs for production use.

The job is capped at 20 minutes and protection at 10 minutes. There is no blanket
retry: after an ambiguous network failure, inspect account usage before rerunning
because a request may already have consumed quota. This template does not claim
idempotent billing or automatic quota reconciliation.

This is hosted protection: selected source files leave the runner. Confirm the
service's current retention policy before uploading proprietary code. Do not
cache credentials or uploaded source. The artifact contains the report and
manifest; restrict artifact access and review those files before sharing them.
GitHub retains this template's artifacts for seven days.

If protection succeeds but the application fails, inspect the protected-build
test failure and reduce risky rename/transform settings. If authentication or
quota fails, verify that the API key belongs to the intended account; payment
email and application account email need not match.

References: [workflow permissions and timeouts](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax),
[artifact upload failure behavior](https://github.com/actions/upload-artifact).
