# Working on this fork

- Keep fork maintenance on separate branches. Start upstream contributions from the upstream base and include only the requested changes.
- Never push to upstream, publish a release, merge a PR or grant access to another repository without explicit approval.
- Keep credentials, local logs, private repository information and deployment details out of commits and PRs. Use synthetic examples.
- For Rust changes, run the checks in .github/workflows/rust.yml, cargo test --lib --all-features and the relevant integration tests. Check source compatibility and test platform-specific flags on supported and unsupported targets.
- Before proposing changes upstream, report exact check results for the tested commit. A cancelled job is not a pass. Separate runner shortages from build or test failures.
- Write upstream documentation and PR descriptions in English. Keep review feedback specific and actionable.

## Review guidelines

- Look for regressions in public Rust structs, mobile builds, adapter cleanup, routing and configuration precedence.
- Flag workflow changes that expose secrets, grant unnecessary write permissions, retry failed tests, or publish automatically.
- Verify that retry logic is bounded and only runs on trusted fork commits.
