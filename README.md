# Keyhoster

Share repository development environments between machines. GitLab or GitHub authenticates
the developer; Keyhoster checks their current effective project membership before
retrieving that project's configured variables from Cosmian KMS.

## Authorization

Each deployment selects its identity provider with `KEYHOSTER_PROVIDER`. Project IDs and
stored objects are scoped to that provider. The CLI consumes the reusable `keyhoster_sdk`
workspace crate for authentication, retrieval, and environment-file writes.

Each environment set belongs to one numeric GitLab project ID. Every retrieval:

1. Validates the OAuth token with `/oauth/token/info`, including its application,
   `read_api` scope, expiration, and user ID.
2. Confirms the account is active through `/api/v4/user`.
3. Reads `/api/v4/projects/:id/members/all/:user_id` with that same token.
4. Requires active, unexpired membership at the configured minimum role.
5. Reads the current policy from Cosmian and retrieves only the object IDs of the
   variables the request names that the set lists; the set's others never leave the server.

Effective membership includes direct, inherited, and invited-group access.
Developer (`30`) is the minimum supported role; a set can require Maintainer
(`40`) or Owner (`50`). Protected-branch push and merge permissions are separate
from repository contributor access. GitLab failures deny retrieval. Membership
is not cached. Revocation affects subsequent pulls, not downloaded values.

For GitHub, Keyhoster validates the app-issued token with
`POST /applications/:client_id/token`, checks the authenticated `/user`, and reads
the current repository's `permissions`. Write (`push`), Maintain, and Admin map
to levels `30`, `40`, and `50`. GitHub policies include both the numeric repository
ID and `owner/repository` path; a path reassigned to another ID is denied. Archived
or disabled repositories and missing permissions are denied.

GitHub uses a device-enabled OAuth app with expiring tokens. The client requests
`repo` and `offline_access`. The `repo` scope grants broader repository access
than GitLab's `read_api`; it is required for this OAuth private-repository flow.
The application's secret is held only by the server, read from the file named by
`GITHUB_CLIENT_SECRET_PATH`. It is not part of the SDK or the policy.

## Policy

The policy maps project IDs to environment sets, each with a minimum role and variable
names mapped to Cosmian object IDs. It contains no secrets and is not compiled in: it is
stored as one object in Cosmian (`KEYHOSTER_POLICY_OBJECT`, default `keyhoster/policy`)
and edited with the terminal UI. The server reads it with its reader identity on every
request, so edits apply to the next pull without a restart or rebuild.

Every save increments the policy's revision, and a save based on an older revision is
refused, so a stale editor cannot silently overwrite newer edits. Deleting a variable,
set or project first moves its object IDs to the policy's retired list, then destroys
the objects and removes them from the list; an interrupted delete is retried from the
Keys screen. New variables get a fresh `keyhoster/<uuid>` object ID, so renaming a
variable never moves its value.

A deployment built before the policy moved to Cosmian can import its `policy.toml`
once into an empty store from the Keys screen (`i`). The `[auth]` block is ignored, but
its provider must match `KEYHOSTER_PROVIDER`. `policy.example.toml` and
`policy.github.example.toml` are seeds in the same format.

Settings fixed for the life of a process come from the environment:

| Variable | Used by | Meaning |
| --- | --- | --- |
| `KEYHOSTER_PROVIDER` | serve, provision, TUI | `gitlab` or `github` |
| `KEYHOSTER_OPERATOR` | serve | the operator's Cosmian identity, granted reading and destroying the values the server stores |
| `GITLAB_URL`, `GITLAB_CLIENT_ID` | serve | GitLab OAuth application |
| `GITHUB_WEB_URL`, `GITHUB_API_URL`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET_PATH` | serve | GitHub OAuth application |
| `COSMIAN_KMS_URL`, `COSMIAN_CLIENT_CERT_PATH`, `COSMIAN_CLIENT_KEY_PATH`, `COSMIAN_CA_PATH` | serve, provision, TUI | Cosmian mTLS identity |
| `KEYHOSTER_READER` | provision, TUI | the server's Cosmian identity, granted reading the policy |
| `KEYHOSTER_POLICY_OBJECT` | serve, provision, TUI | policy object ID |
| `KEYHOSTER_URL` | pull, provision, TUI | Keyhoster server |
| `LOCAL_COSMIAN_KMS_URL`, `LOCAL_COSMIAN_CLIENT_CERT_PATH`, `LOCAL_COSMIAN_CLIENT_KEY_PATH`, `LOCAL_COSMIAN_CA_PATH` | pull, provision, TUI | your own Cosmian instance, used in place of a `.env` file |
| `KEYHOSTER_LISTEN` | serve | listen address |

Both providers sign in with the device authorization grant: the client prints a
code, and the user enters it on the provider's page in any browser, on any device.
Nothing listens on the developer's machine, so signing in from a server over SSH
needs no port forward, and the workstation holds no application secret.

For GitLab (17.9 or later), register a **non-confidential** OAuth application with
`read_api` and turn on its device authorization grant. GitLab requires a redirect URI
when the application is created; the device grant never uses it.

For GitHub, register an OAuth app and enable device authorization and expiring access
tokens. Each GitHub project in the policy needs the repository's numeric ID and its
`owner/repository` path.

## Terminal UI

Running `keyhoster` without a subcommand (or `keyhoster tui`) opens the terminal UI:

- **Keys**: browse projects, sets and variables with each value's storage status. Add,
  edit and delete projects, sets and variables, set each set's read and write roles,
  set or replace a value, and reveal one value at a time (hidden again as soon as the
  selection moves). Needs the operator settings above; without them only Pull is
  available. Values are stored through the server, so the first one in a session
  signs in.
- **Import**: read a `.env` file or a Cosmian instance, then review what it holds
  before anything is written. Every variable the source holds is listed as add, replace
  or unchanged; untick the ones to leave out. Variables the set does not list yet are
  added to it with new object IDs; listed ones the source lacks are kept.
- **Pull**: sign in and pull an environment set into a `.env` file or a Cosmian
  instance. The preview lists variable names as new, changed or unchanged before
  anything is written; values are never displayed.

The Cosmian fields of both forms start from the `LOCAL_COSMIAN_*` settings. Leave the
Cosmian URL blank to use the `.env` path instead.

Values are typed into masked fields and can be pasted. Log output goes to the UI's log
pane, capped at `info` like the CLI.

## Pull an environment

Any build works; the client fetches the server's public login settings from
`GET /v1/login`:

```sh
KEYHOSTER_URL=https://keys.example.com pixi run pull -- \
  --project 123456 --variables DATABASE_URL,API_KEY \
  --template /path/to/repository/.env.example --output /path/to/repository/.env
```

`--variables` names what the pull asks for, as a comma-separated list or the path of
a `.csv` file of names; the set's other variables are never sent. The default set is
`development`. The client opens the provider's device verification page and prints
the code to enter there, then sends the access token to Keyhoster over HTTPS. The
OAuth library handles pending authorization, rate limiting, and expiry. Tokens are
not persisted.

Template values are merged with existing local values, then retrieved values
replace their named entries. Other local values remain intact. The file is
written atomically with private permissions; comments and ordering are normalized.
Symlink destinations are refused. A failed pull does not rewrite the file.

## Cosmian instances as local environments

A project can keep its local values in a Cosmian instance of its own in place of a
`.env` file: one SecretData object per variable, raw UTF-8 bytes, its unique
identifier the variable's name. Name the instance with the `LOCAL_COSMIAN_*` settings
or the `--local-kms-url`, `--local-kms-cert`, `--local-kms-key` and `--local-kms-ca`
flags; all four or none.

```sh
LOCAL_COSMIAN_KMS_URL=https://localhost:9998 \
LOCAL_COSMIAN_CLIENT_CERT_PATH=/path/to/operator.crt \
LOCAL_COSMIAN_CLIENT_KEY_PATH=/path/to/operator.key \
LOCAL_COSMIAN_CA_PATH=/path/to/ca.crt \
KEYHOSTER_URL=https://keys.example.com pixi run pull -- --project 123456
```

A pull replaces the objects it names and leaves the instance's other objects alone. A
template only fills a `.env` file, so it cannot be combined with a Cosmian destination.
Read as a source, the instance yields every SecretData object whose identifier is a
valid variable name; others, such as Keyhoster's own `keyhoster/…` objects, are skipped.

## Provision variables

Use an operator's Cosmian certificate, separate from Keyhoster's own identity, to list
new variables in the policy; the values go through the server, after signing in, as
the server's own objects. The terminal UI's Import screen does the same interactively.

```sh
KEYHOSTER_URL=https://keys.example.com \
KEYHOSTER_PROVIDER=gitlab \
KEYHOSTER_READER=keyhoster \
COSMIAN_KMS_URL=https://localhost:9998 \
COSMIAN_CLIENT_CERT_PATH=/path/to/operator.crt \
COSMIAN_CLIENT_KEY_PATH=/path/to/operator.key \
COSMIAN_CA_PATH=/path/to/ca.crt \
  pixi run provision -- --project 123456 --source /path/to/repository/.env
```

Pass the `LOCAL_COSMIAN_*` settings in place of `--source` to read a Cosmian instance.
Without `--adopt`, only policy-listed variables are imported and the source must hold
every one. With it, the source's other variables are added to the set too, and listed
ones it lacks are kept and named. Values already stored unchanged are not rewritten.
Storing needs the set's write role.

New variables are listed in the set before their values are stored. A run that fails
in between leaves them listed without a value; the set's retrieval answers `409`
until rerunning the import stores them. An import reviewed against one policy
revision is refused if the policy changed before it is applied.

Cosmian lets only an object's owner replace it, so the server owns the values and the
operator owns the policy. The server can read the policy but never change who may read
or write a set; the operator can read and destroy values but replaces them only
through the server.

## Run the server

```sh
KEYHOSTER_PROVIDER=gitlab \
KEYHOSTER_OPERATOR=operator \
GITLAB_CLIENT_ID=registered-application-id \
COSMIAN_KMS_URL=https://kms.example.internal:9998 \
COSMIAN_CLIENT_CERT_PATH=/path/to/keyhoster.crt \
COSMIAN_CLIENT_KEY_PATH=/path/to/keyhoster.key \
COSMIAN_CA_PATH=/path/to/ca.crt \
  pixi run dev
```

Keyhoster listens on `127.0.0.1:8080`; set `KEYHOSTER_LISTEN` for a container.
`GET /healthz` checks the process. `GET /v1/login` returns the provider settings
clients sign in with (public data only). `POST /v1/projects/{id}/sets/{name}/read`, with
`{"variables": ["NAME"]}`, returns the values of the named variables the set lists and
requires `Authorization: Bearer <provider OAuth access token>`.
`PUT /v1/projects/{id}/sets/{name}`, with
`{"variables": {"NAME": "value"}}`, replaces the values of variables the set lists and
needs the set's write role; a variable the set does not list is refused, and nothing
is written unless the whole request is valid. Responses use `no-store`. Until a
policy is saved, requests answer `503`. There is no public KMIP proxy. Audit logs
record user ID, username, project, set and the variables stored, without values or
tokens.

## Compose deployment

Use `compose.yml` as a Docker Compose resource. It runs the published image
`ghcr.io/rymskip/keyhoster:latest`, built from `main` by `.github/workflows/image.yml`;
set `KEYHOSTER_IMAGE` to pin another tag (each commit is tagged `sha-<short hash>`).
Set `KEYHOSTER_PROVIDER` and, for
GitLab, `GITLAB_CLIENT_ID` (plus `GITLAB_URL` for a
self-managed instance). `KEYHOSTER_OPERATOR` names the operator's certificate CN,
`operator` unless set. The image contains no policy; edit it from the terminal UI.

The image's health check runs `keyhoster health`, which requests `/healthz` from the
server on `KEYHOSTER_LISTEN`. It reports whether Keyhoster is serving, not whether Cosmian
or the provider answers.

Assign an HTTPS domain to Keyhoster's port `8080`. Cosmian has no public domain; it
publishes port `9998` on the host's loopback only, as `KEYHOSTER_KMS_PORT` (default
`9798`), for the operator to reach through an SSH tunnel. Its `/data` volume persists the
KMS database and audit log. Keyhoster authenticates to it with mTLS; provider
authentication happens at Keyhoster.

For GitHub, additionally apply `compose.github.yml`, set `GITHUB_CLIENT_ID` and
`GITHUB_CLIENT_SECRET_FILE` to a privately stored app-secret file readable by UID
`65532`. The secret is mounted read-only and is never passed as a build argument.

Generate the identities on a workstation, into a directory that does not exist yet:

```sh
pixi run certificates /path/to/keyhoster-certs
```

They are valid for 825 days (`--days`). Mount certificates from `KEYHOSTER_CERT_DIR`.
A deploy tool that resolves a volume path's variable to its default when the compose
is saved reads them from `./certs` beside the compose file. A missing file is mounted
as an empty directory:

- `server.crt` and `server.key`: Cosmian server identity, valid for DNS name `kms`.
- `ca.crt`: trusted CA for the server and both clients.
- `keyhoster.crt` and `keyhoster.key`: the server's identity, with CN `keyhoster`.
- Operator certificate and key (CN `operator`): retained on the workstation for
  editing the policy.

Keyhoster runs as UID/GID `65532`. Its mounted key must be readable by
that identity, for example group-owned by `65532` with mode `0640`. The CA private
key and operator identity are not mounted into either service. Manage keys through
an operator-only connection to the internal KMS. Configure the reverse proxy to
avoid caching environment responses or logging authorization headers.

## Verification

```sh
pixi run verify
```

Tests drive the actual Axum retrieval and store routes against HTTP GitLab and GitHub
fixtures and Cosmian-compatible KMIP messages, using Cosmian's official typed codec.
They cover read and write role checks, cross-project denial, stores refused whole, invalid authentication, access changes with
an existing token, stable GitHub repository identity, upstream failures, policy edits
taking effect without a restart, and safe local file writes. TUI tests drive the
key handling and render to a test terminal to check values stay masked. Live provider
OAuth requires configured applications.

`pixi run test:sdk` exercises the SDK without Cosmian;
`pixi run check:sdk:types` checks its protocol-only feature configuration.
See `keyhoster_sdk/README.md` for the library API. The crates are not published to
crates.io.

The live Cosmian probe uses a throwaway container with operator, reader, and
ungranted client identities. Choose a fresh certificate directory whose parent
exists, then run:

```sh
pixi run test:certificates /tmp/keyhoster-proof-certs
KEYHOSTER_TEST_CERT_DIR=/tmp/keyhoster-proof-certs pixi run test:cosmian:start
KEYHOSTER_TEST_CERT_DIR=/tmp/keyhoster-proof-certs pixi run test:cosmian
KEYHOSTER_TEST_CERT_DIR=/tmp/keyhoster-proof-certs pixi run test:cosmian:stop
```

The probe checks policy storage (create, revision conflicts, reader access, outsider
denial), provisioning, mTLS retrieval, denial for an ungranted identity,
duplicate-variable rejection, replacing a stored value, writing a Cosmian local
environment, reading it back through `Locate` and adopting it, and destroying objects
including retired-object cleanup. The container's database is ephemeral. Always stop
the proof stack after testing, including when the probe fails.
`KEYHOSTER_TEST_KMS_PORT` overrides the test port `19998`.
