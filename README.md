# Kalip

Kalip is a small HTTP config rendering service.

It maps the first URL path segment to a configured Git repository, clones that repository over SSH, maps the remaining URL path to a file in the checkout, and dispatches the file to a renderer plugin. The initial renderer set supports:

- `.jsonnet` — evaluates Jsonnet and injects an optional decrypted SOPS vault as `std.extVar("vault")`.
- `.json` — returns the JSON file from the repository as-is.

HTTPS termination is intentionally out of scope. Kalip only speaks HTTP and is expected to sit behind a reverse proxy.

## Request flow

```text
GET /<repo-name>/path/in/repo/file.jsonnet
  -> require Authorization: Bearer <KALIP_TOKEN>
  -> map <repo-name> through config.yaml
  -> clone/update that Git repository
  -> resolve the remaining path inside the checkout
  -> select renderer by extension
  -> load optional adjacent SOPS vault when the renderer needs one
  -> render/read file
  -> return response
```

## Configuration

Kalip is configured with a YAML file. The default path is `/etc/kalip/config.yaml`; override it with `-config /path/to/config.yaml`.

The bearer token is the only environment-variable exception:

- `KALIP_TOKEN` — required. Bearer token required for file requests.

Example `config.yaml`:

```yaml
addr: ":8080"
workDir: /var/lib/kalip
vaultNames:
  - vault.sops.json
  - vault.sops.yaml
  - vault.sops.yml
  - secrets.sops.json
  - secrets.sops.yaml
  - secrets.sops.yml
repositories:
  configs:
    url: ssh://git@example.com/org/configs.git
    ref: main
  apps:
    url: ssh://git@example.com/org/apps.git
```

Fields:

- `addr` — optional, default `:8080`.
- `workDir` — optional, default `/tmp/kalip`. Repositories are checked out under `<workDir>/repos/<repo-name>`.
- `vaultNames` — optional adjacent vault filenames. Defaults to the names shown above.
- `repositories` — required map from URL path segment to Git repository config.
  - `url` — required Git SSH URL.
  - `ref` — optional branch, tag, or commit-ish to fetch and check out. If omitted, Kalip pulls the repository's default checked-out branch with `git pull --ff-only`.

The runtime environment must also provide:

- `git`
- `sops`
- SSH configuration/private key able to read the configured repositories
- whatever SOPS key material is required to decrypt the vaults

## URL mapping

Given this configuration:

```yaml
repositories:
  configs:
    url: ssh://git@example.com/org/configs.git
```

A request to `/configs/env/prod/app.jsonnet` renders `env/prod/app.jsonnet` from the `configs` repository.

## Vault lookup

Vaults are optional. Missing vaults are not an error; Jsonnet receives an empty object.

For a request to `/configs/env/prod/app.jsonnet`, Kalip checks `env/prod` in the `configs` repository in this order:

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

The resulting JSON value is passed to Jsonnet as external code named `vault`. Renderers that do not need vault data, such as the JSON renderer, do not attempt decryption.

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

Request:

```sh
curl \
  -H "Authorization: Bearer $KALIP_TOKEN" \
  http://localhost:8080/configs/env/prod/app.jsonnet
```

## Health check

`GET /-/healthz` returns `204 No Content` and does not require authentication.

## Development

```sh
go test ./...
go run ./cmd/kalip -config config.example.yaml
```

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
