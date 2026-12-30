# Copies of other repositories

| Folder | Repository | Tag |
|---|---|---|
| `authzen-rust` | <https://github.com/samuelwd/authzen-rust> | `v0.2.0` |
| `audit-log` | <https://github.com/samuelwd/audit-log-rust> | `v0.2.1` |

`authzen-rust` has the types and routes of the OpenID AuthZEN Authorization API 1.0 for `xacml-rust-server`, and a conformance suite for its tests. `audit-log` writes the [audit log](../docs/audit-log.md) of `xacml-rust-server` to files, syslog, and SIEMs. `cargo test` and `cargo clippy` in this repository don't check them.

Don't change the files here.

To take another version, with `$authzen` and `$audit` as the paths of clones:

```sh
rm -r vendor/authzen-rust
mkdir vendor/authzen-rust
git -C "$authzen" archive <tag> Cargo.toml LICENSE NOTICE README.md rustfmt.toml docs/fips.md docs/guide.md docs/reference.md crates |
  tar -x -C vendor/authzen-rust

rm -r vendor/audit-log
mkdir vendor/audit-log
git -C "$audit" archive <tag> \
  Cargo.toml CHANGELOG.md LICENSE NOTICE README.md SECURITY.md benches docs examples src tests |
  tar -x -C vendor/audit-log
```

Then change the tag in the table.
