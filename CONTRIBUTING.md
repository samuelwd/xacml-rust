# Contributing

Report bugs in the [issue tracker](https://github.com/samuelwd/xacml-rust/issues). Include the crate version, a minimal policy and request, and the expected and actual decision. If xacml-rust returns `Permit` where it should deny, follow the [security policy](SECURITY.md) instead of opening an issue.

Before you start a large change, open an issue to agree on the approach.

## Pull requests

1. Add a test that fails without your change.
2. If the change affects a decision, cite the section of the XACML specification that defines the result.
3. If the behavior differs from the specification, add the difference to [Conformance](docs/conformance.md).
4. Run all the checks:

   ```sh
   sh scripts/check.sh
   ```

[Testing](docs/testing.md) has the commands for the OASIS suite, the fuzz targets, and the time and memory tests.

## License

Contributions are licensed under the [Apache License 2.0](LICENSE).
