---
name: kalip
description: Edit existing SOPS-encrypted config files through Kalip without holding the age key.
---

# Editing SOPS files through Kalip

Kalip holds the age key for its configuration repositories. It can apply a
patch to an existing SOPS file and give you back the re-encrypted file. You
commit that file yourself.

Kalip reads the file **as committed at the latest commit** of its configured
branch, not your working copy. It writes nothing, commits nothing, pushes
nothing, and cannot create or delete files.

## Grant

Each file needs its own Nebartva grant:

- service: `kalip`
- type: `kalip.sops_edit`
- payload: `{"repository": "<kalip repository>", "path": "<repo-relative path>"}`

Standing grants are allowed. A call without a matching grant fails with
`grant_required` and names the exact payload to request.

## Patches

A patch is one YAML mapping in the Kalip merge language, the same language
used by `!kalip/include` and secret overlays:

- Mappings merge recursively; a key you leave out is untouched.
- Scalars replace scalars.
- New keys are added, including whole new subtrees and arrays.
- `key: !kalip/delete` removes an existing key (and everything under it). It
  fails if the key does not exist.
- An existing array cannot be merged implicitly. Tag the patch array:
  `!kalip/append-array`, `!kalip/overwrite-array`, or
  `!kalip/merge-positional-array` (same length, items merged by position).
- `!kalip/overwrite-map` replaces an existing mapping instead of merging.
- A value cannot change kind (map, array, scalar) implicitly. Delete it in
  one edit and add it back in the next, or replace the whole parent array with
  `!kalip/overwrite-array`.

Values must be JSON-compatible: no anchors, aliases, merge keys (`<<`),
timestamps (quote dates), binary, or custom tags. Integers beyond +/-2^53 must
be quoted strings. Keys used in a change cannot be empty or contain quotes,
backslashes, or control characters. SOPS cannot create an empty array.

Example:

```yaml
database:
  password: new-value
api:
  old_token: !kalip/delete
allowedNetworks: !kalip/append-array
  - 10.1.0.0/16
```

## Two ways to call

**MCP** (`/mcp`): tool `edit_sops_file` with `repository`, `path`, and
`patch`. The result's `structuredContent.content` is the whole encrypted file;
write it byte-for-byte. Prefer the HTTP route when you can write a response
straight to disk: copying a large file through a model is error-prone.

**HTTP** (`POST /api/sops-edit/<repository>/<path>`), body = the patch. The
request must carry a Nebartva request attestation; this example uses the
`nebartva-http` client from [Nebartva](https://github.com/carlos-sarmiento/nebartva)
and a Kalip instance at `kalip.example.com`:

```sh
F=svc/config.secrets.sops.yaml
nebartva-http --service kalip \
  --url "https://kalip.example.com/api/sops-edit/agents/$F" \
  --content-type application/yaml --body-file patch.yaml \
  > "$F.new"
```

Response headers: `Kalip-Base-Commit`, `Kalip-Changed`, `Kalip-SHA256`,
`Kalip-Changes` (JSON list of `{action, path}`; never values).

## After the edit

1. Check that your checkout is at `base_commit` (or that the file has not
   changed since). If it has, rerun the patch rather than merging by hand.
2. Write the content over the file and check its sha256. You cannot decrypt
   it (you have no key), so review the diff instead: only the changed values,
   `sops.lastmodified`, and `sops.mac` should differ.
3. Commit and open a PR as usual.

Every value you send is re-encrypted and listed as `set`, even if it already
had that value, so send only the keys you mean to change. `changed: false`
means the patch supplied no values; the original file is returned unchanged.
