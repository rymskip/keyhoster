# AGENTS.md

Guidance for coding agents working in this repository. `README.md` covers deployment,
OAuth application registration and certificate layout; this file covers what is needed
to change the code.

## Commands

The toolchain comes from pixi (Rustup, OpenSSL, Python). Always go through `pixi run`
so the pinned Rust from `rust-toolchain.toml` and the environment's OpenSSL are used.

```sh
pixi run test      # whole workspace
pixi run lint      # clippy, -D warnings
pixi run fmt
pixi run verify    # fmt check, check, clippy, tests
```

Strict clippy lints live in `[workspace.lints]` in the root `Cargo.toml` and apply to
both crates: no `unwrap`, `expect`, `panic!`, indexing or slicing, unchecked arithmetic,
narrowing casts, wildcard enum arms or `#[allow]`. `clippy.toml` relaxes only the
panic-style lints, and only in test code.

A single test (pixi appends arguments to the task's command):

```sh
pixi run test --test authorization <test_name>
```

`pixi run test:sdk` tests the SDK alone, and `pixi run check:sdk:types` checks it
with default features off.

Live Cosmian probe (`examples/cosmian_probe.rs`) against a throwaway container:
`test:certificates <dir>`, then `test:cosmian:start`, `test:cosmian`,
`test:cosmian:stop`, each with `KEYHOSTER_TEST_CERT_DIR=<dir>`. Always run the stop
task afterwards, including when the probe fails.

## Architecture

Workspace of two crates:

- `keyhoster` (root): one binary in `src/main.rs`. With no subcommand (or `tui`) it
  opens the terminal UI; `serve` is the HTTP service, `pull` the developer CLI (a thin
  wrapper over the SDK) and `provision` the operator import into Cosmian. Settings that
  are fixed for a process (provider, Cosmian identity, reader, policy object ID) come
  from env-backed clap arguments.
- `keyhoster_sdk`: the reusable client. OAuth login (`auth.rs`: GitLab PKCE with a
  loopback callback, GitHub device flow), the retrieval client, the `/v1/login`
  config fetch, wire types and the `.env` merge and atomic write
  (`environment_file.rs`). Login reports what the user must open through an
  `on_prompt` callback and stops when a caller-supplied future resolves, so it never
  writes to the terminal itself. Its `client` feature gates every network and
  filesystem dependency; with default features off it exposes only `LoginConfig`,
  `ProviderKind` and the wire types.

### Runtime policy

The policy (`src/policy.rs`) maps project IDs to environment sets, each with a minimum
`AccessLevel` (Developer 30, Maintainer 40 or Owner 50; anything else fails to parse)
and variable-to-Cosmian-object-ID mappings. It is stored as JSON in one Cosmian
SecretData object and read through `PolicyStore` (`src/policy_store.rs`).
`Policy::new(definition, ProviderKind)` is the only constructor, so an invalid policy
cannot exist; GitHub deployments additionally require `owner/repository` paths.
Validation rejects duplicate projects, sets and variables, and any object ID reused
anywhere, including in `retired_objects`. Empty projects and sets are valid editing
states; the server treats a set without variables as not hosted.

`PolicyStore::save` takes the revision the edit is based on and refuses with
`PolicyError::Conflict` if the stored revision moved. Deletes move object IDs into
`retired_objects` before destroying the objects, and adding a variable reserves its new
object ID there before importing the value, so an interrupted operation leaves
something cleanup can finish rather than an orphan. `LoginConfig` is likewise valid by
construction and is built from env at `serve` startup.

### Retrieval path

`src/server.rs` exposes `GET /v1/login` (public provider settings) and
`GET /v1/projects/{id}/sets/{name}`. Order matters and is security relevant: parse the
bearer token, authenticate it with the provider, load the policy from Cosmian, look up
the project and set, authorize current membership or permission, and only then fetch
each value object. `src/authorization.rs` is the provider enum that
dispatches to `gitlab.rs` or `github.rs`. Nothing is cached: every pull rechecks access.
GitHub authorization also checks that the repository's numeric ID still matches the
policy's `owner/repository` path.

`src/cosmian.rs` speaks KMIP 2.1 JSON-TTLV over mTLS using `cosmian_kmip` types: Get,
GetAttributes (existence without the value), Import (`store`) and an access grant,
Locate paged by `offset_items`, and Revoke then Destroy with `remove`. Cosmian answers a missing object with HTTP 422 and an
`Object_Not_Found` or `Item_Not_Found` body; `find`/`exists` turn that into absence and
destroying a missing object succeeds. KMIP errors can carry key material, so only that
reason prefix is inspected, failures are logged with operation context only, and
`main.rs` caps tracing at `info` for the same reason.

### Local environments and import

`src/local_environment.rs` is the developer's side: a `.env` file or a Cosmian instance
holding one SecretData object per variable, its identifier the variable's name.
`LocalTarget` names one; `open()` loads the identity, and the opened
`LocalEnvironment` reads it as a source, reads it as a pull destination (a missing file
holds nothing) and writes a pulled set. `src/provision.rs` splits an import in two:
`plan` compares the source with what is stored and returns an `ImportPlan` the TUI
lets the operator review, `apply` refuses a plan made against an older policy
revision, reserves new object IDs in `retired_objects`, stores and grants each value,
then lists the new variables.

### Terminal UI

`src/tui/`: `app.rs` is a state machine whose `handle` turns keys into an optional
`Effect` (start a `Job` or cancel the running one) without doing I/O, so tests drive it
directly. `jobs.rs` runs one job at a time on a tokio task and reports `JobEvent`s;
operator jobs reload the policy and object statuses when they end, whatever the
outcome. `ui.rs` renders, `form.rs` holds form fields (secrets masked) and the key
mapping, and `log.rs` routes tracing into the log pane while the alternate screen is
active. On quit, a running job is cancelled if it can be and awaited before exit. Secret values and tokens are
held in `Zeroizing` and must never be logged or given a `Debug` impl.

### Tests

`tests/authorization.rs` drives the real Axum router with `tower::ServiceExt::oneshot`.
`tests/support/mod.rs` spawns local HTTP fixtures that impersonate the GitLab, GitHub
and Cosmian KMIP endpoints (using Cosmian's own TTLV codec). The KMS fixture serves the
policy object from `FixtureState::policy` and counts policy and value reads separately,
so tests can assert that a denied request never read a value. Fixture behavior is
keyed by the bearer token value. `tests/local_environment.rs` runs an in-memory KMS
answering Get, Import, Locate and grants, for Cosmian local environments and for
`plan`/`apply`. `tests/tui.rs` drives `App` with keys and renders to
ratatui's `TestBackend`. `keyhoster_sdk/tests/environment.rs` covers the
`.env` merge and write rules.
