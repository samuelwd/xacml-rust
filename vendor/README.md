# Copies of other repositories

| Folder | Repository | Commit |
|---|---|---|
| `authzen-rust` | <https://github.com/samuelwd/authzen-rust> | `4ecbc3cbf9a22ea0262c04e18095cc5288325a07` |
| `audit-log` | <https://github.com/samuelwd/authzen-rust>, folder `crates/audit-log` | `eaf4f06500eb0e5e18f9c47d3a8f4c2355b64538` |

`authzen-rust` has the types and routes of the OpenID AuthZEN Authorization API 1.0 for `xacml-rust-server`, and a conformance suite for its tests. `audit-log` writes the [audit log](../docs/audit-log.md) of `xacml-rust-server` to files, syslog, and SIEMs. `cargo test` and `cargo clippy` in this repository don't check them.

Don't change the files here. Once these crates are on crates.io, the published ones replace the copies.

To take another commit, with `$repository` as the path of a clone:

```sh
rm -r vendor/authzen-rust
mkdir vendor/authzen-rust
git -C "$repository" archive <commit> Cargo.toml LICENSE NOTICE README.md rustfmt.toml docs/guide.md docs/reference.md crates |
  tar -x -C vendor/authzen-rust

rm -r vendor/audit-log
mkdir vendor/audit-log
git -C "$repository" archive <commit>:crates/audit-log \
  Cargo.toml CHANGELOG.md LICENSE NOTICE README.md SECURITY.md benches docs examples src tests |
  tar -x -C vendor/audit-log
```

Then change the commit in the table.
