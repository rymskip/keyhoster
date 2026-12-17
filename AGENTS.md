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
  wrapper over the SDK) and `provision` the operator import: new variables into the
  policy, values through the server. Settings that are fixed for a process (provider,
  Cosmian identity, reader, operator, policy object ID) come from env-backed clap
  arguments.
- `keyhoster_sdk`: the reusable client. OAuth login (`auth.rs`: GitLab PKCE with a
  loopback callback, GitHub device flow), the retrieval and store client, the
  `/v1/login` config fetch, wire types and the `.env` merge and atomic write
  (`environment_file.rs`). Login reports what the user must open through an
  `on_prompt` callback and stops when a caller-supplied future resolves, so it never
  writes to the terminal itself. Its `client` feature gates every network and
  filesystem dependency; with default features off it exposes only `LoginConfig`,
  `ProviderKind` and the wire types.

### Runtime policy

The policy (`src/policy.rs`) maps project IDs to environment sets, each with a minimum
`AccessLevel` to retrieve it and one to store its values (Developer 30, Maintainer 40
or Owner 50; anything else fails to parse; the write role defaults to Owner and is
never below the read role), and variable-to-Cosmian-object-ID mappings. It is stored as JSON in one Cosmian
SecretData object and read through `PolicyStore` (`src/policy_store.rs`).
`Policy::new(definition, ProviderKind)` is the only constructor, so an invalid policy
cannot exist; GitHub deployments additionally require `owner/repository` paths.
Validation rejects duplicate projects, sets and variables, and any object ID reused
anywhere, including in `retired_objects`. Empty projects and sets are valid editing
states; the server treats a set without variables as not hosted.

`PolicyStore::save` takes the revision the edit is based on and refuses with
`PolicyError::Conflict` if the stored revision moved. Deletes move object IDs into
`retired_objects` before destroying the objects, so an interrupted delete leaves
something cleanup can finish rather than an orphan. A variable is listed before its
value is stored, since the server stores only listed variables; until then its set's
retrieval answers `409`.

### Ownership

Cosmian lets only an object's owner replace it; grants allow reading and destroying,
never replacing. So the operator identity owns the policy and grants the server
(`KEYHOSTER_READER`) `Grant::Read` on it, and the server owns every value it stores and
grants the operator (`KEYHOSTER_OPERATOR`) `Grant::Manage` (read, check, revoke,
destroy). The server can never change who may read or write; the operator never writes
a value directly, only through the server's store route. `LoginConfig` is likewise valid by
construction and is built from env at `serve` startup.

### Retrieval path

`src/server.rs` exposes `GET /v1/login` (public provider settings),
`POST /v1/projects/{id}/sets/{name}/read`, which returns only the variables the request
names that the set lists, and `PUT /v1/projects/{id}/sets/{name}`, which stores new
values for variables the set lists after authorizing the set's write role. A store is
validated whole before its first write; a failure part way logs which values landed.
After writing it rereads the policy and answers `409` when the set no longer lists a
variable it wrote as it was. Of those, it destroys each value no set references any
longer, since a delete racing it would otherwise leave an object nothing lists; a
renamed or moved variable keeps its object. A failed grant after a successful import is left for a retry: the
value is listed and readable, and destroying it would lose it. Order matters and is security relevant: parse the
bearer token, authenticate it with the provider, load the policy from Cosmian, look up
the project and set, authorize current membership or permission, and only then fetch
each value object. `src/authorization.rs` is the provider enum that
dispatches to `gitlab.rs` or `github.rs`. Nothing is cached: every pull rechecks access.
GitHub authorization also checks that the repository's numeric ID still matches the
policy's `owner/repository` path.

`src/cosmian.rs` speaks KMIP 2.1 JSON-TTLV over mTLS using `cosmian_kmip` types: Get,
GetAttributes (existence without the value), Import (`store`) and an access grant,
with TLS session resumption off because Cosmian fails every resumed handshake,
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
holds nothing) and writes a pulled set. `src/provision.rs` splits an import:
`plan` compares the source with what is stored and returns an `ImportPlan` the TUI
lets the operator review; `stage` refuses a plan made against an older policy
revision and lists the new variables; the returned `StagedValues::store` sends the
values through the server.

### Terminal UI

`src/tui/`: `app.rs` is a state machine whose `handle` turns keys into an optional
`Effect` (start a `Job` or cancel the running one) without doing I/O, so tests drive it
directly. `jobs.rs` runs one job at a time on a tokio task and reports `JobEvent`s;
operator jobs reload the policy and object statuses when they end, whatever the
outcome. `ui.rs` renders, `form.rs` holds form fields (secrets masked) and the key
mapping, and `log.rs` routes tracing into the log pane while the alternate screen is
active. Value writes sign in to the server once per TUI session (`config::Session`);
a `401` forgets the token so the next write signs in again. On quit, a running job is
cancelled if it can be and awaited before exit. Secret values and tokens are
held in `Zeroizing` and must never be logged or given a `Debug` impl.

### Tests

`tests/authorization.rs` drives the real Axum router with `tower::ServiceExt::oneshot`.
`tests/support/mod.rs` spawns local HTTP fixtures that impersonate the GitLab, GitHub
and Cosmian KMIP endpoints (using Cosmian's own TTLV codec). The KMS fixture serves the
policy object from `FixtureState::policy`, counts policy and value reads separately,
so tests can assert that a denied request never read a value, and records imports and
grants made through the store route. Fixture behavior is
keyed by the bearer token value. `tests/local_environment.rs` runs an in-memory KMS
answering Get, Import, Locate and grants, for Cosmian local environments and for
`plan`/`stage`. `tests/tui.rs` drives `App` with keys and renders to
ratatui's `TestBackend`. `keyhoster_sdk/tests/environment.rs` covers the
`.env` merge and write rules.
