# AGENTS.md

Guidance for coding agents working in this repository. `README.md` covers deployment,
OAuth application registration and certificate layout; this file covers what is needed
to change the code.

## Commands

The toolchain comes from pixi (Rustup, OpenSSL, Python). Always go through `pixi run`
so the pinned Rust from `rust-toolchain.toml` and the environment's OpenSSL are used.

Every build of the `keyhoster` crate, including `cargo test` and `cargo clippy`,
needs a policy file because `build.rs` compiles it into the binary. `policy.toml` is
gitignored, so set `KEYHOSTER_POLICY` to an example policy in development:

```sh
KEYHOSTER_POLICY=policy.example.toml pixi run test      # whole workspace
KEYHOSTER_POLICY=policy.example.toml pixi run lint      # clippy, -D warnings
pixi run fmt
KEYHOSTER_POLICY=policy.example.toml pixi run verify    # fmt check, check, clippy, tests
```

Strict clippy lints live in `[workspace.lints]` in the root `Cargo.toml` and apply to
both crates: no `unwrap`, `expect`, `panic!`, indexing or slicing, unchecked arithmetic,
narrowing casts, wildcard enum arms or `#[allow]`. `clippy.toml` relaxes only the
panic-style lints, and only in test code.

A single test (pixi appends arguments to the task's command):

```sh
KEYHOSTER_POLICY=policy.example.toml pixi run test --test authorization <test_name>
```

The SDK builds without a policy: `pixi run test:sdk`, and
`pixi run check:sdk:types` checks it with default features off.

Live Cosmian probe (`examples/cosmian_probe.rs`) against a throwaway container:
`test:certificates <dir>`, then `test:cosmian:start`, `test:cosmian`,
`test:cosmian:stop`, each with `KEYHOSTER_TEST_CERT_DIR=<dir>`. Always run the stop
task afterwards, including when the probe fails.

## Architecture

Workspace of three crates:

- `keyhoster` (root): one binary with three subcommands in `src/main.rs`: `serve`
  (the HTTP service), `pull` (developer CLI, a thin wrapper over the SDK) and
  `provision` (operator import into Cosmian).
- `keyhoster_sdk`: the reusable client. OAuth login (`auth.rs`: GitLab PKCE with a
  loopback callback, GitHub device flow), the retrieval client, wire types and the
  `.env` merge and atomic write (`environment_file.rs`). Its `client` feature gates
  every network and filesystem dependency. With default features off it exposes only
  `LoginConfig` and the wire types, which is how `keyhoster_policy` consumes it.
- `keyhoster_policy`: the hosting policy, shared by the server and `build.rs`.

### Compiled policy

At build time `build.rs` parses the TOML policy and writes it to
`OUT_DIR/policy.json`; `embedded_policy()` in `src/lib.rs` reads it back at runtime.
`Policy` and the SDK's `LoginConfig` are validated wrappers: their only constructors
are `new` and a `Deserialize` impl that calls it, so an invalid value cannot exist.
Tests and other callers build the raw `PolicyDefinition` or `Provider` and pass it to
`new`. The policy selects the identity provider (`[auth]`, tagged by `provider`) and
maps project IDs to environment sets, each with a minimum `AccessLevel`
(Developer 30, Maintainer 40 or Owner 50; anything else fails to parse) and
variable-to-Cosmian-object-ID mappings. Validation rejects duplicate projects, sets and
variables, and any object ID reused across sets. There is no runtime policy loading:
changing the policy means rebuilding.

### Retrieval path

`src/server.rs` exposes `GET /v1/projects/{id}/sets/{name}`. Order matters and is
security relevant: parse the bearer token, authenticate it with the provider, look up
the project and set in the policy, authorize current membership or permission, and only
then fetch each object from Cosmian. `src/authorization.rs` is the provider enum that
dispatches to `gitlab.rs` or `github.rs`. Nothing is cached: every pull rechecks access.
GitHub authorization also checks that the repository's numeric ID still matches the
policy's `owner/repository` path.

`src/cosmian.rs` speaks KMIP 2.1 JSON-TTLV over mTLS using `cosmian_kmip` types
(Get for retrieval, Import plus an access grant for provisioning). KMIP errors can
carry key material, so failures are logged with operation context only, and
`main.rs` caps tracing at `info` for the same reason. Secret values and tokens are
held in `Zeroizing` and must never be logged or given a `Debug` impl.

### Tests

`tests/authorization.rs` drives the real Axum router with `tower::ServiceExt::oneshot`.
`tests/support/mod.rs` spawns local HTTP fixtures that impersonate the GitLab, GitHub
and Cosmian KMIP endpoints (using Cosmian's own TTLV codec) and counts KMS calls, so
tests can assert that a denied request never reached Cosmian. Fixture behavior is
keyed by the bearer token value. `keyhoster_sdk/tests/environment.rs` covers the
`.env` merge and write rules.
