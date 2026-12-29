# Benchmarks

xacml-rust compared with [AuthzForce Core](https://github.com/authzforce/core) 21.1.0 (Java), in process and without HTTP. [HTTP server](#http-server) has the figures over HTTP. The [cases](#cases) are described after the results.

Each cell has the median, with the 99th percentile (p99) in parentheses. The speedup is the AuthzForce Core median divided by the xacml-rust median, rounded down.

- [Results](#results)
- [HTTP server](#http-server)
- [Cases](#cases)
- [Method without HTTP](#method-without-http)
- [Run the benchmark](#run-the-benchmark)

## Results

### Build a request and evaluate it

Includes building the request from plain values in Rust or Java:

| Case | xacml-rust | AuthzForce Core | Speedup |
|---|---|---|---|
| `team-permit` | 0.66 µs (0.74) | 1.90 µs (3.02) | 2.8x |
| `team-deny` | 0.63 µs (0.73) | 1.63 µs (2.81) | 2.5x |
| `bag-10000` | 63.3 µs (119) | 1.22 ms (2.01) | 19.2x |
| `policies-1000` | 0.86 µs (0.94) | 226 µs (332) | 262x |
| `teams-1000x1000` | 15.2 µs (30.1) | 537 µs (902) | 35.3x |

### Parse an XML request and evaluate it

| Case | xacml-rust | AuthzForce Core | Speedup |
|---|---|---|---|
| `team-permit` | 1.27 µs (1.35) | 57.8 µs (96.9) | 45.5x |
| `team-permit-prefixed` | 1.48 µs (1.56) | 60.2 µs (102) | 40.6x |
| `team-deny` | 1.15 µs (1.29) | 53.1 µs (99.8) | 46.1x |
| `bag-10000` | 245 µs (410) | 21.9 ms (28.0) | 89.3x |
| `bag-10000-prefixed` | 272 µs (431) | 23.0 ms (29.9) | 84.5x |
| `policies-1000` | 1.47 µs (2.54) | 306 µs (533) | 208x |
| `teams-1000x1000` | 34.1 µs (64.1) | 2.79 ms (5.06) | 81.8x |

All of these requests go through the [single-pass parser](speed-improvements.md#single-pass-xml-parser). Requests with `<Content>`, comments between elements, or a second namespace on an element fall back to the full parser, which is slower.

### Parse a JSON request and evaluate it

With the Cargo feature `json`. The requests use the general form of the [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html), with a `Category` array and a `DataType` for each attribute, which AuthzForce Core requires. As in its command-line program, the AuthzForce Core times include the check against the JSON schema:

| Case | xacml-rust | AuthzForce Core | Speedup |
|---|---|---|---|
| `team-permit` | 2.90 µs (3.17) | 49.3 µs (74.0) | 17.0x |
| `team-deny` | 2.60 µs (4.23) | 44.8 µs (76.5) | 17.2x |
| `bag-10000` | 616 µs (871) | 23.4 ms (40.5) | 37.9x |
| `policies-1000` | 3.08 µs (5.32) | 279 µs (396) | 90.5x |
| `teams-1000x1000` | 72.2 µs (117) | 2.85 ms (4.57) | 39.4x |

### Evaluate a request that's already built

"Reused" evaluates the same `Request` many times. "New" evaluates each `Request` once:

| Case | xacml-rust, reused | xacml-rust, new | AuthzForce Core, reused |
|---|---|---|---|
| `team-permit` | 0.33 µs (0.38) | 0.34 µs (0.41) | 0.47 µs (0.82) |
| `team-deny` | 0.33 µs (0.62) | 0.33 µs (0.39) | 0.46 µs (0.92) |
| `bag-10000` | 0.34 µs (0.40) | 14.1 µs (26.9) | 0.47 µs (0.68) |
| `policies-1000` | 0.49 µs (0.55) | 0.52 µs (0.86) | 220 µs (318) |
| `teams-1000x1000` | 7.97 µs (14.7) | 9.91 µs (18.6) | 432 µs (779) |

The speedup over AuthzForce Core is smallest here: 1.3x to 1.4x for `team-permit`, `team-deny`, and `bag-10000` with a reused `Request`.

For `bag-10000`, a new `Request` takes 14.1 µs because its bag is scanned linearly. After 16 searches, the next one builds a [hash index](speed-improvements.md#hash-index-for-large-bags) that stays with the `Request`, and an evaluation takes 0.34 µs. Reuse the `Request` if you evaluate the same large bag repeatedly.

AuthzForce Core prepares the bag while it builds the request, which this table leaves out. Its 0.47 µs is comparable with the 0.34 µs for a reused `Request`, but not with the 14.1 µs for a new one. To compare the whole cost, use [Build a request and evaluate it](#build-a-request-and-evaluate-it).

### Evaluate an XPath expression

An `AttributeSelector` in a rule that permits if the expression selects at least one node, in XPath 1.0. AuthzForce Core wasn't measured. "Parse" is the time to parse the XML request with its `<Content>`:

| `Path` | Content | Evaluate | Parse |
|---|---|---|---|
| `o:order/o:item/@sku` | 1 order | 0.62 µs | 4.75 µs |
| `/o:order/o:status/text()` | 1 order | 0.55 µs | 4.78 µs |
| `o:order/o:item[2]/o:price` | 1 order | 0.66 µs | 4.78 µs |
| `//o:price` | 1 order | 0.76 µs | 4.77 µs |
| `//order[status='open']/total` | 2,000 orders | 253 µs | 1.14 ms |
| `/orders/order[total]/@id` | 2,000 orders | 165 µs | 1.14 ms |
| `//total` | 2,000 orders | 182 µs | 1.14 ms |
| `//status/../@id` | 2,000 orders | 224 µs | 1.14 ms |

The content is 173 bytes of XML for 1 order, and 128 KB for 2,000 orders. Each figure is the fastest of 25 measurements, as the median of three rounds. The program for this table isn't in this repository.

### Load policies

Median of 20 loads for xacml-rust, in each of three rounds, and of 21 for AuthzForce Core:

| Case | xacml-rust | AuthzForce Core |
|---|---|---|
| `team-permit` | 8 µs | 28.8 ms |
| `team-deny` | 8 µs | 30.7 ms |
| `bag-10000` | 8 µs | 26.8 ms |
| `policies-1000` | 9.92 ms | 387 ms |
| `teams-1000x1000` | 7.77 ms | 381 ms |

For 1,000 policies, the time includes building the [policy index](speed-improvements.md#policy-index).

The first load in the Java process took 0.9 to 2.7 s, because it also initializes the engine.

### Peak memory

Peak resident memory of the process (`VmHWM`):

| Case | xacml-rust | AuthzForce Core | AuthzForce Core, live heap |
|---|---|---|---|
| `team-permit` | 4.3 MiB | 428 MiB | 17 MiB |
| `team-deny` | 4.3 MiB | 357 MiB | 17 MiB |
| `bag-10000` | 6.2 MiB | 336 MiB | 23 MiB |
| `policies-1000` | 14.6 MiB | 840 MiB | 40 MiB |
| `teams-1000x1000` | 12.4 MiB | 727 MiB | 36 MiB |

The two peaks aren't measured at the same point. xacml-rust is measured after the loads and one evaluation. AuthzForce Core is measured after all the timings, and its peak includes the JVM and heap that the JVM hasn't returned. "Live heap" is the heap in use after a garbage collection.

## HTTP server

[`xacml-rust-server`](server.md) 0.1.0 and [AuthzForce's HTTP server](https://github.com/authzforce/restful-pdp) (image `authzforce/authzen-pdp` 0.2.0, with `authzforce-ce-restful-pdp-jaxrs` 7.1.0 and AuthzForce Core 21.0.1), each on one CPU of an Intel Xeon Platinum 8375C at 2.9 GHz with Linux 6.18. The figures are for the server and the engine together: HTTP, parsing, and evaluation.

Requests per second with 32 connections:

| API | Request body | xacml-rust-server | AuthzForce | Speedup | xacml-rust-server, with audit log |
|---|---|---|---|---|---|
| XACML/XML | 1,174 bytes | 33,673 | 3,907 | 8.6x | 16,936 |
| XACML/JSON | 807 bytes | 30,645 | 7,820 | 3.9x | 15,961 |
| AuthZEN | 156 bytes | 25,035 | 13,525 | 1.8x | 14,455 |

CPU time per request, in µs, at that rate:

| API | xacml-rust-server | AuthzForce | xacml-rust-server, with audit log |
|---|---|---|---|
| XACML/XML | 29.6 | 256 | 59.0 |
| XACML/JSON | 32.4 | 128 | 62.6 |
| AuthZEN | 39.9 | 73.9 | 69.1 |

In process, xacml-rust parses and evaluates such a request in [1 to 3 µs](#parse-an-xml-request-and-evaluate-it), so HTTP accounts for most of the time with small policies.

Latency in ms, from the client, at 250 requests per second with 16 connections:

| API | xacml-rust-server median | AuthzForce median | xacml-rust-server p99 | AuthzForce p99 |
|---|---|---|---|---|
| XACML/XML | 0.10 | 0.35 | 0.78 | 1.22 |
| XACML/JSON | 0.10 | 0.21 | 0.44 | 0.52 |
| AuthZEN | 0.11 | 0.15 | 0.54 | 0.64 |

With the audit log, the medians were 0.11 to 0.12 ms. The p99 differed between rounds by up to 2.6 times for `xacml-rust-server` and 2.1 times for AuthzForce.

At the end of the run, `xacml-rust-server` used 2.8 MiB of memory, and 6.6 MiB with the audit log. AuthzForce used 468 MiB for XACML, and 440 MiB for AuthZEN.

- **Request:** `alice` of the team `payments` reads `record-1`, with the policy of [`team-permit`](#cases). The decision is `Permit`. The JSON request has the general form with a `Category` array. The AuthZEN request has the team in `properties`. For AuthzForce the team is beside `id`, as in a draft of the specification, in 141 bytes.
- **Audit log:** a JSON record for each decision, to a destination of the type [`file`](audit-log.md#destinations). None was dropped: 1,861,716 records for 1,861,618 responses. The others are for requests that were still open when a round ended. AuthzForce was measured without an audit log.
- **Settings:** the defaults of both servers. `xacml-rust-server` also had `--authzen` and `--insecure-listen`. AuthzForce checks each XML and JSON request against a schema by default. Neither logged its requests.
- **Load:** [oha](https://github.com/hatoo/oha) 1.17.0 on the two CPUs of the other core, over a Docker network, without TLS: `oha -z 8s -c 32 -m POST -T <media type> -D <body> <URL>`. For the latencies, `-c 16 -q 250 --latency-correction` in place of `-c 32`.
- **Isolation:** each server had 2 GB of memory, and the other servers were paused. Other programs used at most 0.19 of the four CPUs. AuthzForce had a process for XACML and one for AuthZEN, on Java 17.0.10 with the settings of its image (`-Xms1024m -Xmx2048m`).
- **Warm-up:** before the first round, each server got requests for each API until the rates of three loads in a row were within 5% of each other. AuthzForce needed 110 seconds for XML, then 50 seconds for JSON in the same process, and 90 seconds for AuthZEN, in loads of 10 seconds. Its rate for XML rose from 773 to 3,968 requests per second in that time, so a shorter warm-up gives it lower figures. `xacml-rust-server` needed 9 seconds for each API, in loads of 3 seconds.
- **Rounds:** three of 8 seconds for each figure, on December 25, 2026, with the server at commit `b548d8c`. The tables have the median of the three. The requests per second of the three rounds differed by at most 3%.
- Before the run, each server had to permit this request and deny the one of another team, for each API.

TLS, authentication, several CPUs, and large policies weren't measured over HTTP.

## Cases

| Case | Policies | Request |
|---|---|---|
| `team-permit` | 1 policy that permits one team to read | 5 teams, 1 of which matches |
| `team-deny` | The same policy | 3 teams, none of which matches |
| `bag-10000` | 1 policy that looks for one team | 10,000 teams, none of which matches |
| `policies-1000` | 1,000 policies, each with a different `resource-id` in its target | 5 teams and 1 document, so 1 policy applies |
| `teams-1000x1000` | 1,000 policies, each with a different team in its rule | 1,000 teams, 1 of which matches |

`team-permit-prefixed` and `bag-10000-prefixed` are the same cases with a namespace prefix on every element of the request, such as `<ns2:Request xmlns:ns2="…">`. Only the XML table lists them, because the prefix affects only parsing.

The benchmark also has the case `slow`, a condition that makes 100 million comparisons. It measures how long the [step limit](reference.md#settings) takes to stop an evaluation, and isn't in the tables.

## Method without HTTP

- **Date:** xacml-rust, and AuthzForce Core with JSON requests, were measured on December 25, 2026. The other AuthzForce Core figures are from December 24, 2026, on the same machine with the same method.
- **Version:** xacml-rust at commit `3df623e`, with the Cargo feature `json`. Each figure is the median of three rounds.
- **Machine:** Intel Xeon Platinum 8375C with no other significant work. The load average over one minute was 3.9 before the xacml-rust run, from programs that had just ended, and 1.1 after it. The two `-prefixed` cases ran later that day, at a load average of 2.1 before and 1.8 after. For AuthzForce Core, it was 1.1 before and 1.7 after the run on December 24, and 3.1 before and 1.7 after the run with JSON requests.
- **Isolation:** Each program ran alone in a container, with the same three cores, 6 GB of memory, and no network.
- **Duration:** 3 seconds per measurement, or 200,000 calls if that came first. The warm-up before it was 1.5 seconds for xacml-rust and 6 seconds for AuthzForce Core.
- **Software:** Rust 1.100, release build. Java 21.0.8 (Temurin) with default settings, and AuthzForce Core logging errors only.
- **Input:** The Rust benchmark writes the policy, request, and expected decision of each case to files. The Java driver reads files with the same content and checks the decision.

[Speed measurements](testing.md#speed-measurements) lists the rules for the comparison.

Limits of these figures:

- They come from one machine. Don't compare them with figures from another machine.
- Each call is timed separately, so each time includes reading the clock. This matters most for the shortest calls.
- Differences of up to about 10% between two versions of xacml-rust can come from where the compiler places the code. The same source, built with aligned functions and blocks (`-align-all-functions=6`, `-align-all-nofallthru-blocks=5` in LLVM), evaluated a reused `teams-1000x1000` request in 7.21 µs instead of 8.08 µs.
- Loads of the small policies are rounded to whole microseconds, so differences of a few microseconds between them aren't precise.
- Concurrent threads, a long-running JVM, and production policies weren't measured.

## Run the benchmark

To time xacml-rust, pass a case and the seconds per measurement. `all` runs every case, including `slow`:

```sh
cargo bench -p xacml-rust --bench evaluate -- team-permit 3
```

To time JSON requests, turn on the feature `json`. A third argument runs only the measurements whose names contain it:

```sh
cargo bench -p xacml-rust --features json --bench evaluate -- team-permit 3 JSON
```

To time AuthzForce Core on the same files, you need Linux and Docker. `run.sh` runs xacml-rust outside a container and gives the JVM 2 GB of memory, so its results differ from the tables above.

1. Download the AuthzForce Core 21.1.0 CLI and check its SHA-256:

   ```sh
   curl -fLO https://github.com/authzforce/core/releases/download/release-21.1.0/authzforce-ce-core-pdp-cli-21.1.0.jar
   echo "84ff9ee5a38e74da463cb364a360240e2fa2e998e41f3a6b8f3a4f41b5399e38  authzforce-ce-core-pdp-cli-21.1.0.jar" | sha256sum --check
   ```

1. Unpack the JAR. The libraries are in `BOOT-INF/lib`:

   ```sh
   unzip -q authzforce-ce-core-pdp-cli-21.1.0.jar -d authzforce-cli
   ```

1. From the root of this repository, run the script with the folder that contains `lib/`, the case, the seconds per measurement, and the CPUs:

   ```sh
   sh tools/speed/run.sh /path/to/authzforce-cli/BOOT-INF all 3 0-1
   ```

The script runs the Rust benchmark, and then the Java driver in a container without network access. The driver also times JSON requests if you ran the benchmark with the feature `json` for that case before.

> **Note:** If you run `SpeedDriver.java` yourself, put the folder with `logback.xml` first in the class path. Without that file, AuthzForce Core logs at debug level, and logging takes most of the measured time.
