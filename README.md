# Kalip

Kalip is a small HTTP config rendering service.

It maps the first URL path segment to a configured Git repository, clones that
repository over SSH, maps the remaining URL path to a file in the checkout, and
dispatches the file to a renderer plugin. The initial renderer set supports:

- `.jsonnet` — evaluates Jsonnet, injects optional decrypted SOPS data, and
  merges per-module sibling secrets when present.
- `.json` — returns the JSON file from the repository as-is.
- `.yaml` / `.yml` — validates and normalizes one typed YAML document, then
  merges an optional file-specific SOPS secret overlay.

HTTPS termination is intentionally out of scope. Kalip only speaks HTTP and is
expected to sit behind a reverse proxy.

## Quick start

You need Docker, or Go 1.27.5 or newer plus `git` and `sops`.

1. Build the images:

   ```sh
   git clone https://github.com/carlos-sarmiento/kalip.git
   cd kalip
   docker build -t kalip .
   docker build -f Dockerfile.init -t kalip-init .
   ```

   Published images are `ghcr.io/carlos-sarmiento/kalip:latest` and
   `ghcr.io/carlos-sarmiento/kalip-init:latest`. Without Docker, build the
   binaries with `go build ./cmd/kalip ./cmd/kalip-init`.

2. Copy [`config.example.yaml`](config.example.yaml) to `config.yaml` and
   set `repositories.agents.url` to a Git repository Kalip can read. The
   example defines two path-scoped credentials whose token values come from
   `KALIP_DEMO_APP_TOKEN` and `KALIP_EXAMPLE_MCP_TOKEN`.

3. Run it with an SSH key that can read the repository:

   ```sh
   docker run --rm -p 8080:8080 \
     -v "$PWD/config.yaml:/etc/kalip/config.yaml:ro" \
     -v "$HOME/.ssh/kalip_deploy_key:/run/secrets/ssh_key:ro" \
     -e KALIP_SSH_PRIVATE_KEY_FILE=/run/secrets/ssh_key \
     -e KALIP_DEMO_APP_TOKEN=demo-token \
     -e KALIP_EXAMPLE_MCP_TOKEN=mcp-token \
     kalip
   ```

   A public HTTPS repository needs no key. Add `-e SOPS_AGE_KEY=...` when the
   repository holds SOPS-encrypted files.

4. Fetch a rendered file. The URL is `/configs/<repository>/<path in repo>`.
   With the example configuration, `demo-token` may read everything under
   `demo-app/` in the `agents` repository, so a file committed there as
   `demo-app/config.yaml` is served at:

   ```sh
   curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/-/healthz
   TOKEN=demo-token
   curl -fsS -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:8080/configs/agents/demo-app/config.yaml
   ```

Kalip only speaks plain HTTP. Put it behind a reverse proxy that terminates
TLS before exposing it to other hosts.

## Request flow

```text
GET /<repo-name>/path/in/repo/file.jsonnet
  -> require a bearer credential authorized for the canonical request path
  -> map <repo-name> through config.yaml
  -> clone/update that Git repository
  -> resolve the remaining path inside the checkout
  -> select renderer by extension
  -> load optional adjacent SOPS data when the renderer needs it
  -> render/read file
  -> return response
```

## Configuration

Kalip is configured with a YAML file. The default path is
`/etc/kalip/config.yaml`; override it with `-config /path/to/config.yaml`.

Bearer secrets are loaded from environment variables. New deployments should
define path-scoped `credentials` in YAML. `KALIP_TOKEN` remains a legacy global
fallback only when the `credentials` map is absent or empty.

Example `config.yaml`:

```yaml
addr: ":8080"
workDir: /var/lib/kalip
credentials:
  demo-app:
    tokenEnv: KALIP_DEMO_APP_TOKEN
    paths:
      - /agents/demo-app/
  example-mcp:
    tokenEnv: KALIP_EXAMPLE_MCP_TOKEN
    paths:
      - /agents/example-mcp/config.yaml
repositories:
  agents:
    url: ssh://git@example.com/org/service-configs.git
    ref: main
  apps:
    url: ssh://git@example.com/org/apps.git
```

Fields:

- `addr` — optional, default `:8080`.
- `workDir` — optional, default `/tmp/kalip` in the code. Repositories are
  checked out under `<workDir>/repos/<repo-name>`. **When using the container image,**
  **explicitly set `workDir: /var/lib/kalip` in your config** — the image prepares
  `/var/lib/kalip` with appropriate permissions; relying on the code default
  `/tmp/kalip` bypasses that.
- `vaultNames` — optional adjacent vault filenames. Defaults to:
  `vault.sops.json`, `vault.sops.yaml`, `vault.sops.yml`, `secrets.sops.json`,
  `secrets.sops.yaml`, `secrets.sops.yml` (see `config.example.yaml`).
- `credentials` — optional map of named path-scoped bearer credentials. When
  present, every entry requires:
  - `tokenEnv` — environment variable containing the bearer secret. Environment
    variable names must use letters, digits, and underscores and cannot begin
    with a digit.
  - `paths` — one or more canonical absolute URL paths. A path ending in `/`
    authorizes that complete subtree. A path without a trailing `/` authorizes
    only that exact file. Root scope `/`, traversal segments, repeated slashes,
    and other non-canonical forms are rejected at startup.
- `repositories` — required map from URL path segment to Git repository config.
  - `url` — required Git remote URL. Validated at config load: allowed forms
    are `ssh://`, `https://`, `git://`, and the scp-like shorthand
    `user@host:path`; the `ext::` transport, `file://` URLs, and bare local
    paths are rejected.
  - `ref` — optional branch, tag, or commit-ish to fetch and check out.
    Validated at config load as a conservative refname: no leading `-`, no
    whitespace or control characters, no `..`, and none of the characters git
    forbids in refnames.

If `credentials` is configured, every referenced token environment variable is
required even when `KALIP_TOKEN` is also present. Kalip fails startup rather
than silently falling back to the global token. This makes scope migrations
fail closed.

On each request, and every minute in the background, Kalip syncs the checkout
deterministically. The background sync also clones each repository at
startup, before the first request. With a `ref`
configured, it runs `git fetch origin -- <ref>` followed by
`git reset --hard FETCH_HEAD`. With no `ref`, it fetches and hard-resets to the
remote's default branch (`origin/<default>`). Any local modifications to the
checkout are discarded on every sync; force-pushed upstreams and switching a
repository between `ref` and no-`ref` recover automatically. A missing,
partial, or corrupt checkout is detected and re-cloned without operator action.

If the Git server is unreachable, Kalip keeps serving from the checkout on
disk, provided that checkout was last successfully synced to the currently
configured `url` and `ref`. Responses may then be stale. Kalip logs
`git remote unavailable; serving last synced checkout` and skips further
fetches for 30 seconds, so an outage does not make every request wait.
Each fetch against an existing checkout is limited to 10 seconds. With no
previously synced checkout (first run, or after the `url` or `ref` changed),
an unreachable server still fails the request with `502`. Checkouts survive a
container restart but not a recreate unless they are on persistent storage.
With the container image, mount a named volume at `/var/lib/kalip/repos`:

```sh
docker run -v kalip-repos:/var/lib/kalip/repos ...
```

The image ships that directory with mode `1777`, so Docker initializes a new
named volume writable by any runtime UID. Mount only this directory, not all of
`/var/lib/kalip`, which also holds the SSH private key written by the
entrypoint. Keep the runtime UID stable across recreations: checkouts are
owned by the UID that created them.

Responses served from a stale checkout carry the `X-Kalip-Stale: true` header,
and `/-/status` reports the repository as `stale` (see
[Health check](#health-check)).

Every response Kalip produces, errors included, carries `X-Kalip: 1`. Clients
use it to tell an answer from Kalip, which every instance gives identically,
from an error raised in front of an instance that is down.

The runtime environment must also provide:

- `git`
- `sops`
- `age`, when using SOPS age recipients and for runtime key/debug tooling
- SSH configuration/private key able to read the configured repositories
- whatever SOPS key material is required to decrypt the vaults

The published container image includes `git`, `openssh-client`, `sops`, and
`age`. Jsonnet evaluation is compiled into Kalip through the Go Jsonnet library,
so the image does not need the `jsonnet` CLI.

The image defaults to running as UID/GID `10001`, but it is safe to override the
runtime user ID. `/var/lib/kalip` is writable by arbitrary container users so
`workDir: /var/lib/kalip` works in orchestrators that assign random UIDs.

## Consumer init binary

`kalip-init` is a separate, static helper that downloads rendered configuration
and installs it locally. It runs once at startup; it is not a watcher or a
runtime dependency on Kalip.

The common single-file case uses exactly three environment variables:

- `KALIP_INIT_URL` — the complete rendered-file URL.
- `KALIP_INIT_DESTINATION` — the absolute local file path to install.
- `KALIP_INIT_TOKEN_FILE` — the absolute path to the bearer credential file.

All three variables are required in simple mode. For example:

```sh
export KALIP_INIT_URL=https://kalip.example.test/configs/agents/service/config.yaml
export KALIP_INIT_DESTINATION=/run/service/config.yaml
export KALIP_INIT_TOKEN_FILE=/run/secrets/kalip-config-token
kalip-init
```

Bare `kalip-init` is the preferred interface. `kalip-init fetch` remains an
equivalent compatibility alias. When none of the four supported environment
variables is present, the helper explicitly warns that no configuration file was
downloaded from Kalip and that the service may be unconfigured and fail to
start, then exits successfully. This lets an entrypoint invoke it
unconditionally before starting the service. If any supported variable is
present, the helper treats that as an explicit trigger: partial, mixed, invalid,
fetch, or installation failures remain fatal and never treat a stale file as a
fallback.

Kalip can run as several interchangeable instances behind one DNS name.
`kalip-init` resolves every address for the URL's host and tries them in random
order, keeping the host name for TLS verification:

- A connection failure, a timeout, a `5xx`, or any non-`2xx` response without
  Kalip's `X-Kalip` header (for example a reverse proxy's `404` for an instance
  that is down) moves on to the next address, with a warning.
- A `4xx` from Kalip itself, such as `401` or `404`, is the same on every
  instance and fails immediately.
- A response from a stale checkout (`X-Kalip-Stale: true`) is kept while the
  remaining addresses are tried for a fresh one. If none is fresh, `kalip-init`
  installs the stale file and prints a warning naming the URL, so the degraded
  state shows up in the consumer's logs.

Each address gets its own 35-second budget, and connecting to one is limited to
5 seconds. With an HTTP proxy configured for the URL, the request goes through
the proxy without trying individual addresses.

`kalip-init` does not start or replace the service process. Process startup and
the final service `exec` belong exclusively to the consumer entrypoint.

For multiple files or credentials, set only `KALIP_INIT_CONFIG_FILE` to the
absolute path of a manifest:

```yaml
version: 1
baseURL: https://kalip.example.test
destinationRoot: /run/service
credentials:
  default:
    tokenFile: /run/secrets/kalip-config-token
  policy:
    tokenFile: /run/secrets/kalip-policy-token
files:
  - path: /configs/agents/service/config.yaml
    destination: config.yaml
    credential: default
  - path: /configs/agents/service/policy.json
    destination: policy.json
    credential: policy
```

Manifest mode is mutually exclusive with the three simple-mode variables. The
manifest contains credential file paths, never bearer values. File paths under
`files` must be canonical Kalip paths, and destinations must be relative to
`destinationRoot`.

Downloaded files default to `0660`, giving the runtime owner and group read and
write access. Pass `--mode 0600` or `--mode 0640` to the bare command when the
consumer needs a stricter file mode; other modes are rejected.
Newly created destination directories use `0770`. The process must run with the
UID and GID that should own new files. Credential files are
read without following symlinks in any path component and are never modified.
Manifest file paths have the same no-symlink requirement. Both must be regular
files; FIFOs and devices are rejected without blocking startup.

Hosts that run a service outside Docker, for example a systemd unit with
`ExecStartPre=/usr/local/bin/kalip-init`, can build the static binary with
`CGO_ENABLED=0 go build -trimpath -o kalip-init ./cmd/kalip-init`, or copy it
out of the image with `docker cp`.

The published helper image can be used directly as an init container or as a
Dockerfile source stage. Copying the binary into the consumer image and invoking
it unconditionally from the consumer entrypoint keeps startup ordering and
failure behavior inside one container without coupling `kalip-init` to the
service process:

```dockerfile
FROM ghcr.io/carlos-sarmiento/kalip-init:latest AS kalip-init

FROM <existing-runtime-image>
COPY --from=kalip-init \
  /usr/local/bin/kalip-init /usr/local/bin/kalip-init
COPY service-entrypoint.sh /usr/local/bin/service-entrypoint
ENTRYPOINT ["/usr/local/bin/service-entrypoint"]
CMD ["/usr/local/bin/service", "--config", "/run/service/config.yaml"]
```

The entrypoint only needs to run the helper and then replace itself with the
service; it does not inspect or validate any Kalip environment variables:

```sh
#!/bin/sh
set -eu
/usr/local/bin/kalip-init --mode 0600
exec "$@"
```

Keep the consumer's existing runtime image, `USER`, health check, ports, and
other runtime settings. If the image already has an entrypoint script, invoke
`kalip-init` near its start and preserve the rest of its setup behavior. The
final `exec` remains the consumer entrypoint's responsibility so the service
receives signals directly and becomes PID 1.

The stage name in the example is optional; this equivalent copy is also valid:

```dockerfile
COPY --from=ghcr.io/carlos-sarmiento/kalip-init:latest \
  /usr/local/bin/kalip-init /usr/local/bin/kalip-init
```

Do not run `kalip-init` in a Dockerfile `RUN` step. Rendering requires the
runtime credential and must happen at container startup.

Build the consumer image with `docker build --pull` (or the equivalent
`pull: true` builder setting) to pick up a newer `kalip-init:latest`. The helper
image also runs directly with no command; `fetch` remains a compatibility alias.

At runtime, simple mode needs only the three variables and a read-only token
mount. The token file must contain only the token bytes, with no trailing
newline:

```yaml
environment:
  KALIP_INIT_URL: https://kalip.example.test/configs/agents/service/config.yaml
  KALIP_INIT_DESTINATION: /run/service/config.yaml
  KALIP_INIT_TOKEN_FILE: /run/secrets/kalip-config-token
volumes:
  - ./kalip-config-token:/run/secrets/kalip-config-token:ro
```

For manifest mode, mount the manifest and token files read-only and set only:

```yaml
environment:
  KALIP_INIT_CONFIG_FILE: /run/kalip-init/manifest.yaml
volumes:
  - ./kalip-init.yaml:/run/kalip-init/manifest.yaml:ro
  - ./kalip-config-token:/run/secrets/kalip-config-token:ro
  - ./kalip-policy-token:/run/secrets/kalip-policy-token:ro
```

The simple-mode variables must be absent in manifest mode, not present with
empty values. Likewise, `KALIP_INIT_CONFIG_FILE` must be absent in simple mode.
This matters when a base image or shared deployment template declares empty
environment variables.

Use the helper image directly as an init container only when the orchestrator
can mount one writable configuration volume into both containers and can block
the service until the init container exits successfully. Run the helper with
`fetch`, mount credentials and the manifest read-only, and mount the destination
volume read-write. The direct image defaults to UID/GID `65532:65532`; override
that runtime identity when the application uses another UID/GID. The application
container must mount the resulting configuration volume and must not start when
the init container fails.

### One-pass integration checklist

Use this sequence when replacing application-specific Kalip download code:

1. Inspect the consumer's actual Dockerfile, image metadata, startup scripts,
   runtime UID/GID, configuration path, parser, and local configuration mutation
   tools. Record the current `ENTRYPOINT` and `CMD` before changing either.
2. Copy `/usr/local/bin/kalip-init` from
   `ghcr.io/carlos-sarmiento/kalip-init:latest` in the consumer Dockerfile.
3. Invoke bare `kalip-init` unconditionally from the consumer entrypoint, then
   `exec` the service normally. The entrypoint must not inspect `KALIP_INIT_*`
   variables or duplicate the helper's mode selection and validation.
4. Use simple mode for one file and one credential. Use manifest mode only for
   multiple files or credentials. Remove every variable from the unused mode;
   do not leave empty placeholders.
5. Create a dedicated Kalip credential for the consumer and authorize the exact
   canonical rendered path. Use a trailing-slash subtree grant only when the
   manifest genuinely downloads that whole subtree. Never use the legacy global
   token for a new consumer.
6. Mount each bearer credential as a read-only regular file containing no
   whitespace. Do not put bearer values in environment variables, URLs, image
   layers, command-line arguments, logs, or committed files.
7. Run `kalip-init` as the same UID and GID that should own the installed
   configuration. Ensure the destination parent is writable by that identity.
8. Configure the application to read the same file named by
   `KALIP_INIT_DESTINATION` (or the manifest destination), and keep its normal
   parser as the final schema/startup check. An invalid installed document must
   still make the application exit.
9. Remove the consumer's old downloader and any automatic stale-file fallback.
   When remote configuration is selected, failure must stop startup.
10. Block application tools that mutate or provision local configuration while
   remote mode is active. Application code may make that ownership decision;
   the entrypoint must not duplicate Kalip's environment detection.
11. Remove the retired local configuration mount only after the Kalip render,
    scoped credential, and compatible consumer image are ready. Keep rollback an
    explicit deployment action, never an automatic runtime fallback.
12. Document that a rendered configuration change takes effect on the next
   service restart. Do not add polling or live reload around `kalip-init`.

Before shipping a consumer migration, test one successful startup plus refused
redirect, unauthorized response, unavailable Kalip, invalid application
configuration, and unreadable credential cases. Verify that failure never
starts the service, the credential mount remains read-only, and the installed
file is owned by the intended UID/GID with the expected mode (`0660` by default
or the stricter mode explicitly selected by the consumer). Build with pull
enabled, inspect the resulting image to confirm the intended entrypoint and
command, and run the consumer's normal test, lint, and image-build gates.

Deliver cross-repository migrations in dependency order: compatible consumer
image, configuration repository content and encrypted overlay, Kalip repository
and scoped-credential wiring, then consumer deployment wiring. Do not switch a
consumer until Kalip serves its exact path and the authorization boundary has
been verified with unauthenticated denial, unrelated-credential denial, and
successful dedicated-credential rendering.

Outside loopback testing, source URLs must use HTTPS. URL credentials, query
strings, fragments, redirects, empty responses, responses over 1 MiB, and token
files containing whitespace are rejected. Every destination parent component is
opened without following symlinks; a symlinked destination root or nested parent
fails startup instead of redirecting the write. Downloads use a finite timeout
and same-directory temporary files followed by flush, descriptor-relative atomic
replacement, and directory synchronization. The helper never logs bearer values
or response bodies.

### SSH authentication

For SSH repository URLs, the container entrypoint can provision authentication
in two ways.

#### File-mounted SSH key (recommended)

Mount the private key as a file and point Kalip to it:

```sh
docker run \
  -e KALIP_TOKEN=... \
  -v /path/to/kalip_ssh_key:/run/secrets/ssh_key:ro \
  -e KALIP_SSH_PRIVATE_KEY_FILE=/run/secrets/ssh_key \
  kalip
```

The entrypoint creates a runtime passwd/group identity so OpenSSH works when
the container runs as an arbitrary UID (such as `10001`). The key file must be
readable by that UID and mode `0600` or better.

If `GIT_SSH_COMMAND` is not already set, the entrypoint exports a default one
that uses the key, stores known hosts at `/var/lib/kalip/ssh/known_hosts`
(or the path specified by `KALIP_SSH_KNOWN_HOSTS_FILE`), and enables
`StrictHostKeyChecking=accept-new`.

If `GIT_SSH_COMMAND` is already set, the entrypoint skips command generation
and uses your existing command unchanged.

#### Environment variable SSH key (fallback; not recommended)

Alternatively, pass the key via `GIT_SSH_PRIVATE_KEY`:

```sh
docker run \
  -e KALIP_TOKEN=... \
  -e GIT_SSH_PRIVATE_KEY="$(cat ./kalip_ssh_key)" \
  kalip
```

**Warning:** This approach leaks the key into shell history (`$(cat ...)`) and
into the orchestrator's inspect output (`docker inspect`, `kubectl describe pod`).
The entrypoint does unset `GIT_SSH_PRIVATE_KEY` before starting Kalip, but the
key remains visible to privileged processes until that unset. The file-mount
approach is preferred.

When `GIT_SSH_PRIVATE_KEY` is set, the entrypoint writes it to
`/var/lib/kalip/ssh/private_key` (or the path specified by
`KALIP_SSH_PRIVATE_KEY_FILE`), sets mode `0600`, and unsets the env var.

#### Host key verification

The default `StrictHostKeyChecking=accept-new` is **trust-on-first-use (TOFU),**
not pinned verification. The first connection to each Git host is trusted without
verification and cached in `known_hosts`; subsequent mismatches fail.

For high-assurance environments, pre-seed and pin host keys:

```sh
# On a secure machine, collect the host keys:
ssh-keyscan -t rsa git.example.com > /tmp/known_hosts

# Mount the trusted hosts file and override the SSH command:
docker run \
  -e KALIP_TOKEN=... \
  -v /tmp/known_hosts:/run/secrets/ssh_known_hosts:ro \
  -e GIT_SSH_COMMAND="ssh -i /run/secrets/ssh_key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/run/secrets/ssh_known_hosts" \
  kalip
```

This ensures that only pre-approved host keys are accepted and any key mismatch
is treated as a fatal error.

## URL mapping

Given this configuration:

```yaml
repositories:
  agents:
    url: ssh://git@example.com/org/service-configs.git
```

A request to `/configs/agents/env/prod/app.jsonnet` renders
`env/prod/app.jsonnet` from the `agents` repository. This
`/configs/<repository>/<path>` form is canonical; new consumers should use
it. The original `/<repository>/<path>` form
(`/agents/env/prod/app.jsonnet`) is still served while existing consumers
migrate. Both forms name the same file. Credential `paths` are always written
without the `/configs` prefix (`/agents/env/prod/app.jsonnet`), so one
credential covers both. A credential path starting with `/configs/` would never
match, so Kalip rejects it at startup and names the correct path.

The repository names `configs`, `mcp`, and `api` (in any case) are reserved
for Kalip's own routes, and configuration naming them fails at startup.

Upgrading a deployment that already uses one of those names: rename the
repository key (for example `configs` to `agents`), change every credential
`paths` entry under it to the new name, and point consumers at
`/configs/<new-name>/...` in the same rollout. Kalip refuses to start until the
rename is done, so an old name can never silently shadow a route.

## Vault lookup

Vaults and module secrets are optional. Missing files are not an error; missing
vaults are passed to Jsonnet as empty objects, and modules without sibling
secrets are loaded unchanged.

For a request to `/configs/agents/env/prod/app.jsonnet`, Kalip checks
`env/prod` in the `agents` repository in this order:

1. file-specific vaults:
   - `app.sops.json`
   - `app.vault.sops.json`
   - `app.sops.yaml`
   - `app.vault.sops.yaml`
   - `app.sops.yml`
   - `app.vault.sops.yml`
2. configured generic vault names, such as `vault.sops.yaml`

When a vault exists, Kalip runs:

```sh
sops --decrypt --output-type json <vault>
```

The resulting JSON value is passed to Jsonnet as external code named `vault`.
Renderers that do not need vault data, such as the JSON renderer, do not attempt
decryption.

YAML uses a separate file-specific overlay contract described below. Configured
generic vault names such as `vault.sops.yaml` are never merged into YAML output.

Kalip does not manage SOPS keys. The Kalip process must run in an environment
where `sops --decrypt` already works for the repository files. For example, when
using SOPS with age, pass the age identity to Kalip with one of SOPS' normal
mechanisms, such as:

```sh
export SOPS_AGE_KEY_FILE=/run/secrets/sops-age-key.txt
# or
export SOPS_AGE_KEY='AGE-SECRET-KEY-...'
```

Other SOPS backends, such as GPG, AWS KMS, GCP KMS, Azure Key Vault, or Vault,
work the same way: configure SOPS credentials in the Kalip runtime environment,
then Kalip invokes the local `sops` binary.

For Jsonnet modules, Kalip also checks each loaded `.jsonnet` or `.libsonnet`
file for a sibling secrets file:

1. `<filename>.secrets.sops.json`, such as `app.jsonnet.secrets.sops.json` or `shared.libsonnet.secrets.sops.json`
2. `<stem>.secrets.sops.json`, such as `app.secrets.sops.json` or `shared.secrets.sops.json`

Those module secrets are decrypted by Kalip and exposed inside that module as
`kalip.secrets` only when a sibling secrets file exists. When a sibling secrets
file exists and the module output is an object, Kalip recursively merges the
secrets into the module output while preserving Jsonnet object fields and
methods. Objects inside arrays are merged positionally, so the first object in
the public array is merged with the first object in the secrets array, the
second with the second, and so on. Modules without a sibling secrets file are
loaded unchanged, which keeps existing object libraries compatible. Raw import
forms (`importstr`/`importbin`) always return the original file bytes and do not
expose decrypted module secrets. Non-object module outputs, such as functions,
are returned unchanged. Symlinked secrets are ignored, and candidates are
resolved inside the module's directory before decryption.

## Jsonnet usage

Example `app.jsonnet`:

```jsonnet
local vault = std.extVar('vault');
{
  database: {
    host: vault.database.host,
    username: vault.database.username,
  },
}
```

Per-module secrets can be kept next to the Jsonnet file and do not require
Jsonnet to run SOPS:

```text
env/prod/app.jsonnet
env/prod/app.jsonnet.secrets.sops.json
env/prod/database.libsonnet
env/prod/database.libsonnet.secrets.sops.json
```

Example `database.libsonnet`:

```jsonnet
{
  database: {
    host: 'db.internal',
    username: kalip.secrets.username,
  },
}
```

If `database.libsonnet.secrets.sops.json` decrypts to:

```json
{
  "database": {
    "password": "secret"
  }
}
```

then importing `database.libsonnet` returns the public object with the decrypted
password merged into `database`. The reserved `kalip.withSecrets(value)` helper
is also available if a module needs to explicitly merge a nested object.

### Creating encrypted secrets files

Create encrypted SOPS files in the repository using normal SOPS tooling. One
common age-based setup is:

```yaml
# .sops.yaml
creation_rules:
  - path_regex: '.*\.sops\.json$'
    age: age1exampleexampleexampleexampleexampleexampleexampleexample
```

Then create a plaintext JSON file outside the repository or in a temporary location:

```json
{
  "database": {
    "password": "super-secret"
  }
}
```

Encrypt it into the sibling file Kalip will discover:

```sh
sops --encrypt \
  --filename-override env/prod/database.libsonnet.secrets.sops.json \
  --input-type json \
  --output-type json \
  --output env/prod/database.libsonnet.secrets.sops.json \
  /tmp/database.secrets.json
```

Commit only the encrypted `*.secrets.sops.json` file, not the plaintext source.
To verify what Kalip will see:

```sh
sops --decrypt --output-type json env/prod/database.libsonnet.secrets.sops.json
```

At runtime, make sure the same decryption material is available to Kalip, for
example by mounting an age key file and setting `SOPS_AGE_KEY_FILE` in the
service environment.

Request:

```sh
curl \
  -H "Authorization: Bearer $KALIP_TOKEN" \
  http://localhost:8080/configs/agents/env/prod/app.jsonnet
```

## YAML secret overlays

Kalip serves `.yaml` and `.yml` case-insensitively as structural, typed data.
The public file must contain exactly one non-empty YAML document. Duplicate
mapping keys and malformed documents are rejected.

Public YAML mappings can inherit another repo-contained YAML mapping with a
relative include:

```yaml
<<: !kalip/include ../common.yaml
service:
  name: specialized
```

Includes are resolved relative to the including file, may be nested, and must
remain within the repository after symlink resolution. Include cycles fail.
Local values merge over the included mapping using the same language as secret
overlays: mappings merge recursively, scalars replace scalars, and colliding
arrays require `!kalip/append-array`, `!kalip/merge-positional-array`, or
`!kalip/overwrite-array` on the inherited array. Only the requested file's
sibling secret overlay is loaded; included files do not load their own
overlays.

An inherited array tagged `!kalip/append-array` grows instead of colliding:

```yaml
# packages.yaml
formulae: !kalip/append-array
  - git
  - jq
```

```yaml
# agent/packages.yaml
<<: !kalip/include ../packages.yaml
formulae:
  - ripgrep
```

renders `formulae` as `git`, `jq`, `ripgrep`. Inherited elements come first, in
order, followed by the overriding elements, in order. Duplicates are kept, as
with Jsonnet's `a + b`. The merged array keeps the directive, so each level of
a nested include chain appends after the levels it includes, and the requested
file's secret overlay appends last. The overriding array does not need its own
tag. A tag only on the overriding array does not select a policy; the
collision still fails.

An overriding public config can replace an inherited mapping instead of
deep-merging it by tagging the overriding value:

```yaml
<<: !kalip/include ../common.yaml
mcp:
  servers: !kalip/overwrite-map
    narrow:
      url: https://narrow.example.test/mcp
```

`!kalip/overwrite-map` is valid only on an overriding mapping during public
include merging. Kalip removes the directive from rendered output.

An overriding mapping can remove an inherited key, with everything under it,
by giving it the value `!kalip/delete`:

```yaml
<<: !kalip/include ../common.yaml
debugListener: !kalip/delete
mcp:
  servers:
    legacy: !kalip/delete
```

`!kalip/delete` takes no value and is valid only as the value of a key that
exists in the inherited mapping; deleting a missing key fails, as does a
delete in an array, inside `!kalip/overwrite-map`, under a key that is new at
that level, or of an anchored or aliased node. Merging consumes every delete,
so a delete left in a file with nothing to merge over is an error. The same
directive deletes keys in [agent SOPS edit patches](#agent-sops-editing). A
SOPS overlay is plain JSON and cannot carry it.

The root `__substitutions` mapping defines final string substitutions:

```yaml
__substitutions:
  agent: alice
message: Hello ${agent}
```

After includes, secret overlays, and merge directives have been processed,
Kalip replaces each defined `${key}` token in YAML string values with its
string value. Substitution is single-pass and verbatim: replacement text is not
recursively expanded or parsed as YAML. Mapping keys and undefined tokens are
left unchanged. Kalip removes `__substitutions` immediately before encoding,
so it never appears in rendered output.

A public YAML file can have one file-specific sibling SOPS overlay. For
`env/prod/service.yaml`, Kalip recognizes:

1. `env/prod/service.secrets.sops.yaml` (canonical and recommended)
2. `env/prod/service.secrets.sops.yml`
3. `env/prod/service.secrets.sops.json`

If more than one candidate exists, rendering fails as ambiguous. Symlinked
candidates are ignored under the same containment policy as existing vaults.
When no candidate exists, Kalip validates and normalizes the public document
without invoking SOPS.

Kalip asks SOPS for JSON output and merges that typed result into the public
YAML node tree. Overlay data is therefore limited to JSON-compatible objects
with string keys, arrays, strings, numbers, booleans, and null. It cannot carry
YAML tags, aliases, merge keys, timestamps, or rendering directives.

Mappings merge recursively. Overlay scalars replace public scalars while
retaining their overlay type, and overlay-only keys are appended. A new array
at a previously absent public path is inserted directly and needs no marker.

Array-on-array collisions fail unless the public array selects exactly one
policy: `!kalip/merge-positional-array`, `!kalip/overwrite-array`, or
`!kalip/append-array`. Use positional merge when array indices are stable:

```yaml
# service.yaml
accounts: !kalip/merge-positional-array
  - name: primary
  - name: secondary
```

If `service.secrets.sops.yaml` decrypts to this logical shape:

```yaml
accounts:
  - credential: first-placeholder
  - credential: second-placeholder
```

the arrays must have equal lengths, and Kalip recursively merges item zero with
item zero, item one with item one, and so on. A nested array collision needs its
own directive.

Use full replacement when the overlay owns the complete array:

```yaml
allowedNetworks: !kalip/overwrite-array
  - 10.0.0.0/8
```

The overlay array may have a different length in this mode.

Use append when the overlay adds elements after the public ones:

```yaml
trustedKeys: !kalip/append-array
  - public-key
```

The overlay's elements follow the public elements in order, duplicates
included, and the arrays may have any lengths. Kalip strips every array
directive tag from successful output, including output rendered without an
overlay. Structural collisions between a mapping, array, and scalar fail
closed; scalar-to-scalar replacement is the only cross-tag replacement.

Untouched public anchors and aliases are preserved. Kalip rejects a merge at
an alias or within an anchor target referenced by an alias so an overlay cannot
mutate multiple locations indirectly.

Example request:

```sh
curl \
  -H "Authorization: Bearer $KALIP_TOKEN" \
  http://localhost:8080/configs/agents/env/prod/service.yaml
```

## Agent SOPS editing

Kalip can apply a patch to an existing SOPS file for an agent that does not
hold the age key, and return the re-encrypted file. Kalip only reads: it
writes nothing outside a private temporary directory, never commits or
pushes, and cannot create or delete files. The agent commits the returned file
through its usual review flow.

An edit:

1. syncs the repository and reads the file **as committed at HEAD** (from the
   object database, never the work tree). A stale checkout (remote down) is
   refused, as are missing paths, directories, symlinks, and submodules;
2. decrypts it with `sops` and merges the patch over the decrypted tree with
   the YAML merge language above, in patch mode;
3. turns the difference into a minimal list of `sops set` and `sops unset`
   operations on a private copy, so every untouched value keeps its exact
   ciphertext and only changed values, `sops.lastmodified`, and `sops.mac`
   change in the Git diff;
4. decrypts the result again and refuses to return it unless it matches the
   merged tree.

Patch mode differs from include merging in one way: the decrypted base is
plain data, so an array collision takes its policy from the **patch** array
(`!kalip/append-array`, `!kalip/overwrite-array`, or
`!kalip/merge-positional-array`). `!kalip/overwrite-map` and `!kalip/delete`
work as above. `!kalip/include`, anchors, aliases, merge keys, and non-JSON
scalars (timestamps, binary, custom tags, NaN) are rejected, as are integers
beyond +/-2^53 (SOPS stores numbers as float64), empty new arrays (SOPS cannot
create them), the top-level `sops` key, and changed keys that are empty or
contain quotes, backslashes, or control characters. A patch may need at most
128 SOPS operations. Patches are limited to 256 KiB and files to 1 MiB.

Every scalar the patch supplies is re-encrypted and reported as set, even when
it equals the current value, so neither `changed`, the change list, nor the
returned bytes reveal whether a guessed secret was right. Only a patch that
supplies no values (for example `db: {}`) returns the original bytes with
`changed: false`.

Every edit needs a Nebartva grant for that one file: type `kalip.sops_edit`,
payload `{"repository": "<name>", "path": "<repo-relative path>"}`. Standing
grants are allowed. Grant validation accepts only configured repositories and
canonical relative `.yaml`, `.yml`, or `.json` paths outside `.git`.

Two routes serve edits, both authenticated by the Nebartva request
attestation (other credentials on the request are refused):

- `POST /mcp`: an MCP endpoint with one tool, `edit_sops_file`
  (`repository`, `path`, `patch`), plus the companion agent skill
  ([`skills/kalip/SKILL.md`](skills/kalip/SKILL.md)) served as
  `skill://kalip/SKILL.md` through `skills/list` and `resources/read`.
  Discovery calls need no grant.
- `POST /api/sops-edit/<repository>/<path>`: the patch is the request body and
  the response body is the encrypted file, with `Kalip-Base-Commit`,
  `Kalip-Changed`, `Kalip-SHA256`, and `Kalip-Changes` headers. Change lists
  name paths only, never values.

Enable it with a `sopsEdit` block. It is off when the block is absent, and
startup fails when the block is incomplete or a token variable is unset:

```yaml
sopsEdit:
  nebartva:
    authorityURL: https://nebartva.example
    serviceID: kalip
    serviceTokenEnv: KALIP_NEBARTVA_SERVICE_TOKEN
    validationTokenEnv: KALIP_NEBARTVA_VALIDATION_TOKEN
    timeout: 5s # optional
    caFile: /etc/kalip/nebartva-ca.pem # optional PEM bundle for the authority
```

Register Kalip with Nebartva with its validation callback at
`/.well-known/nebartva/validate` and revocations at
`/.well-known/nebartva/revocations`. The `sops` binary and the age identity
come from the server environment (`SOPS_AGE_KEY`), as for rendering.

Request attestation and grants come from
[Nebartva](https://github.com/carlos-sarmiento/nebartva); Kalip uses its public
`nebartvaresource` Go module.

## Local rendering

The `render` command evaluates a file directly from an existing local checkout.
It performs no Git clone, fetch, or reset, and writes the rendered document to
standard output. Jsonnet files use the same vault discovery, SOPS decryption,
repo-contained importer, and per-module secret merging as the HTTP service.
YAML files use the same typed parser, file-specific overlay discovery, merge
rules, directives, limits, and redaction path as HTTP rendering. Rendered output
can contain plaintext secrets; do not redirect it into the repository or send
it to untrusted logs.

Render using SOPS credentials already present in the environment:

```sh
kalip render \
  --repo-root ./service-configs \
  demo-app/config.jsonnet
```

To inject an age identity through standard input, pass `-` to
`--sops-age-key-file`:

```sh
secret-command | kalip render \
  --repo-root ./service-configs \
  --sops-age-key-file - \
  demo-app/config.jsonnet
```

The age identity can instead come from a text file inside the repository. A
relative key path is resolved against `--repo-root` and cannot escape it:

```sh
kalip render \
  --repo-root ./service-configs \
  --sops-age-key-file .local/sops-age-key.txt \
  demo-app/config.jsonnet
```

The supplied value is passed only to `sops` as `SOPS_AGE_KEY`; Kalip does not
add it to its own environment or place it in command-line arguments. Keep local
key files ignored and never commit them. When a repo-local key file is used,
Kalip also excludes that file from Jsonnet imports so the rendered template
cannot read it with `importstr` or `importbin`.

## Health check

`GET /-/healthz` returns `204 No Content` and does not require authentication.
It is a liveness check only. It keeps returning `204` while the Git server is
unreachable, so container health checks and routers keep sending traffic to
instances that can still serve their last synced checkout.

`GET /-/status` reports repository sync health for monitoring. It does not
require authentication and exposes only repository names, states, and times,
never URLs or error details. It returns `200 OK` when every repository is `ok`
and `503 Service Unavailable` otherwise:

```json
{
  "status": "degraded",
  "repositories": [
    {
      "name": "agents",
      "state": "stale",
      "lastSuccessfulSync": "2026-10-16T12:00:00Z",
      "lastAttempt": "2026-10-16T12:05:00Z"
    }
  ]
}
```

| State     | Meaning                                                            |
| --------- | ------------------------------------------------------------------ |
| `ok`      | The last sync reached the Git server and succeeded.                |
| `stale`   | The Git server is unreachable; the last synced checkout is served. |
| `error`   | The last sync failed and there is no checkout to serve.            |
| `pending` | No sync has finished since startup.                                |

`lastSuccessfulSync` survives restarts, so it shows how old a stale checkout
is. Do not use `/-/status` as a load-balancer health check: a Git outage marks
every instance degraded at once, and removing them all would turn the outage
into a full Kalip outage. Alert on it instead.

## OpenAPI document

`GET /.well-known/openapi.json` (and `HEAD`) serves the OpenAPI 3.1 document
for `/-/healthz`, `/-/status` and the file route without authentication, with
`Cache-Control: public, max-age=300`. Other methods answer `405`, as on every
Kalip path, and nearby paths are ordinary file paths that need a token.

## Development

```sh
go vet ./...
go test ./...
go run ./cmd/kalip -config config.example.yaml
```

Some tests drive the real `git`, `sops`, and `age` binaries and are skipped
when those are not installed. CI runs `go vet`, `go test`, and `govulncheck`,
and builds both images, on every pull request.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Kalip is free software under the
[GNU Affero General Public License v3.0](LICENSE).

## Plugin shape

Renderers implement the internal `render.Renderer` interface:

```go
type Renderer interface {
    Name() string
    Matches(relPath string) bool
    NeedsVault() bool
    Render(ctx context.Context, req Request) (Response, error)
}
```

New formats should be added as renderers and registered at startup.
