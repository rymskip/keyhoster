# Keyhoster

Share repository development environments between machines. GitLab or GitHub authenticates
the developer; Keyhoster checks their current effective project membership before
retrieving that project's configured variables from Cosmian KMS.

## Authorization

Each deployment selects its identity provider in `[auth]`. Project IDs and stored
objects are scoped to that provider. The CLI consumes the reusable `keyhoster_sdk`
workspace crate for authentication, retrieval, and environment-file writes.

Each environment set belongs to one numeric GitLab project ID. Every retrieval:

1. Validates the OAuth token with `/oauth/token/info`, including its application,
   `read_api` scope, expiration, and user ID.
2. Confirms the account is active through `/api/v4/user`.
3. Reads `/api/v4/projects/:id/members/all/:user_id` with that same token.
4. Requires active, unexpired membership at the configured minimum role.
5. Retrieves only the compiled set's Cosmian object IDs.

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
`GITHUB_CLIENT_SECRET_PATH`. It is not part of the SDK or compiled policy.

## Build policy

Pixi supplies Rustup, OpenSSL, and Python. Rust's version and components are
pinned in `rust-toolchain.toml`, honored by local tasks and the container build.
Certificate generation uses the environment's OpenSSL configuration and modules.
Activation creates Rustup proxies inside the environment, so Cargo and rustc do
not depend on a global installation.

Create `policy.toml` using `policy.example.toml`. Register a **public** GitLab OAuth
application with `read_api` and the exact loopback redirect URI in the policy.
PKCE does not require a client secret. Supply the application ID, project IDs,
environment sets, minimum roles, and object mappings.

For GitHub, use `policy.github.example.toml`, register an OAuth app, and enable
device authorization and expiring access tokens. Set the web URL, API URL, client
ID, and each repository's ID and path. No callback listener or application secret
is needed on the developer's machine for GitHub device login.

```sh
KEYHOSTER_POLICY=/path/to/policy.toml pixi run build
```

The build validates and embeds the policy. Missing policy, empty mappings,
duplicate projects or variables, and object IDs shared across environment sets
fail the build. Values, certificates, and private keys are runtime resources.
`KEYHOSTER_POLICY` selects any external policy file; its default is `policy.toml`.
The source contains no consumer-specific policy.

## Pull an environment

Use a binary built with the server's OAuth policy:

```sh
KEYHOSTER_URL=https://keys.example.com pixi run pull -- \
  --project 123456 --template /path/to/repository/.env.example \
  --output /path/to/repository/.env
```

The default set is `development`. For GitLab, the client opens the browser, verifies
the loopback callback's CSRF state, exchanges the code using PKCE, and sends the
access token to Keyhoster over HTTPS. Tokens are not persisted.

For GitHub, the client opens the device verification page and prints the code to
enter. The OAuth library handles pending authorization, rate limiting, and expiry.

Template values are merged with existing local values, then retrieved values
replace their named entries. Other local values remain intact. The file is
written atomically with private permissions; comments and ordering are normalized.
Symlink destinations are refused. A failed pull does not rewrite the file.

## Provision variables

Use an operator's Cosmian certificate, separate from Keyhoster's reader identity:

```sh
COSMIAN_KMS_URL=https://localhost:9998 \
COSMIAN_CLIENT_CERT_PATH=/path/to/operator.crt \
COSMIAN_CLIENT_KEY_PATH=/path/to/operator.key \
COSMIAN_CA_PATH=/path/to/ca.crt \
  pixi run provision -- --project 123456 --source /path/to/repository/.env \
  --reader keyhoster
```

Only policy-listed variables are imported, one SecretData object per variable.
All required values are checked before import begins. Imports replace their
configured object IDs and grant the named reader access. If an import or grant
fails, the command fails; rerunning repairs any partial provisioning.

## Run the server

```sh
COSMIAN_KMS_URL=https://kms.example.internal:9998 \
COSMIAN_CLIENT_CERT_PATH=/path/to/keyhoster.crt \
COSMIAN_CLIENT_KEY_PATH=/path/to/keyhoster.key \
COSMIAN_CA_PATH=/path/to/ca.crt \
  pixi run dev
```

Keyhoster listens on `127.0.0.1:8080`; set `KEYHOSTER_LISTEN` for a container.
`GET /healthz` checks the process. `GET /v1/projects/{id}/sets/{name}` requires
`Authorization: Bearer <provider OAuth access token>`. Responses use `no-store`.
There is no public KMIP proxy or provisioning endpoint. Audit logs record user ID,
username, project, and set without values or tokens.

## Coolify deployment

Use `compose.yml` as a Docker Compose resource from the private repository.
Provide the configured policy in the build context, either as `policy.toml` or
under `policies/`, and select it using `KEYHOSTER_POLICY_FILE`. Local policies are
not committed unless deliberately placed under `policies/`.

Assign an HTTPS domain to Keyhoster's port `8080`. Cosmian has no published port
or public domain. Its `/data` volume persists the KMS database and audit log.
Keyhoster authenticates to it with mTLS; provider authentication happens at Keyhoster.

For GitHub, additionally apply `compose.github.yml`, set
`GITHUB_CLIENT_SECRET_FILE` to a privately stored app-secret file readable by UID
`65532`, and build with the GitHub policy. The secret is mounted read-only and is
never passed as a build argument.

Mount certificates from `KEYHOSTER_CERT_DIR`:

- `server.crt` and `server.key`: Cosmian server identity, valid for DNS name `kms`.
- `ca.crt`: trusted CA for the server and both clients.
- `keyhoster.crt` and `keyhoster.key`: reader identity with CN `keyhoster`.
- Operator certificate and key: retained separately for provisioning.

Keyhoster runs as UID/GID `65532`. Its mounted reader key must be readable by
that identity, for example group-owned by `65532` with mode `0640`. The CA private
key and operator identity are not mounted into either service. Provision through
an operator-only connection to the internal KMS. Configure the reverse proxy to
avoid caching environment responses or logging authorization headers.

## Verification

```sh
KEYHOSTER_POLICY=policy.example.toml pixi run verify
```

Tests drive the actual Axum retrieval route against HTTP GitLab and GitHub fixtures and
Cosmian-compatible KMIP messages, using Cosmian's official typed codec. They cover
role checks, cross-project denial, invalid authentication, access changes with
an existing token, stable GitHub repository identity, upstream failures, and safe
local file writes. Live provider OAuth requires configured applications.

`pixi run test:sdk` exercises the SDK without a build policy or Cosmian;
`pixi run check:sdk:types` checks its protocol-only feature configuration.
See `keyhoster_sdk/README.md` for the library API. Publication is disabled while
the repository is private.

The live Cosmian probe uses a throwaway container with operator, reader, and
ungranted client identities. Choose a fresh certificate directory whose parent
exists, then run:

```sh
pixi run test:certificates /tmp/keyhoster-proof-certs
KEYHOSTER_TEST_CERT_DIR=/tmp/keyhoster-proof-certs pixi run test:cosmian:start
KEYHOSTER_POLICY=policy.example.toml \
KEYHOSTER_TEST_CERT_DIR=/tmp/keyhoster-proof-certs pixi run test:cosmian
KEYHOSTER_TEST_CERT_DIR=/tmp/keyhoster-proof-certs pixi run test:cosmian:stop
```

The probe checks provisioning, mTLS retrieval, denial for an ungranted identity,
duplicate-variable rejection, and replacing a stored value. The container's
database is ephemeral. Always stop the proof stack after testing, including when
the probe fails. `KEYHOSTER_TEST_KMS_PORT` overrides the test port `19998`.
