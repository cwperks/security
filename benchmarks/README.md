# FLS and field masking performance pilot

Measure the cost of applying field-level security (FLS) and field masking to a synthetic JSON document. The timed method calls the same byte-array overload of `FlsDocumentFilter.filter` used for `_source` in `FlsStoredFieldVisitor.binaryField`. It returns the transformed bytes to JMH. Trial setup builds the input and rules and checks the output before measurement. No cluster or credentials are required.

This isolates source transformation. It excludes Lucene reads, policy resolution, DLS, authentication, transport, and query execution. Even the unrestricted control goes through the filter. Production can skip this work for unrestricted requests.

## Quick start

Run these commands at the repository root with JDK 21. The first command checks all 63 fixtures without running timed forks. The second exercises the generated JMH runner.

```sh
./gradlew -I benchmarks/init.gradle verifyFlsFixtures
./gradlew -I benchmarks/init.gradle flsBenchmark \
  --args='FlsSourceBenchmark -p fields=10 -p shape=FLAT -p policy=MASK_ONE -f 1 -wi 1 -i 1 -w 100ms -r 100ms -foe true'
```

Run the existing plugin tests separately. They include cases outside the generated workload such as numbers, nested objects, and arrays.

```sh
./gradlew :integrationTest --tests '*.FlsDocumentFilterTest' --tests '*.FlsFmIntegrationTests'
```

## Workload

| Parameter | Values | Meaning |
| --- | --- | --- |
| `fields` | 10, 100, 1000 | String values per document, excluding synthetic metadata. Roughly 1, 10 and 100 KiB. Width and size vary together. |
| `shape` | FLAT, NESTED, ARRAY | Top-level fields, a two-level object, or an array of objects with ten fields each. |
| `policy` | ALL, INCLUDE, EXCLUDE, WILDCARD, MASK_ONE, MASK_MANY, COMBINED | See below. |
| `-t` | 1 by default, try 4 | Worker threads. Each thread has its own fixture. |
| `-bm` | avgt by default, thrpt | Average time in microseconds per operation. For throughput use `-bm thrpt -tu s` for documents per second. |

Half the values are short strings under `public*`, the other half are longer strings under `private*`. These are synthetic field names. All policies retain the configured metadata field. INCLUDE retains only the first public path. EXCLUDE suppresses private paths and WILDCARD allows public paths. These two policies produce identical output on this fixture. MASK_ONE masks a single path, repeated across records for arrays. MASK_MANY masks every public path. COMBINED excludes private paths and masks the remaining public paths. ALL keeps everything.

The expected JSON is built from the field positions and known masked values in `FlsDocumentFilterTest`. It uses no production access decision or masking function. Every setup compares JSON trees, so object key order does not affect correctness. This is a small, visible check. Hidden evaluation cases and the unmodified integration suite should still gate candidate acceptance.

## Measurements

Run the seven-policy pilot on the nested 100-field document (10,147 bytes). Each policy gets three JVM forks, four warm-up iterations and five measurement iterations per fork. JMH's GC profiler reports allocated bytes per operation separately from elapsed time. The JSON file includes per-fork data and machine-specific paths. Keep it local.

```sh
./gradlew -I benchmarks/init.gradle flsBenchmark \
  --args='FlsSourceBenchmark -p fields=100 -p shape=NESTED -p policy=ALL,INCLUDE,EXCLUDE,WILDCARD,MASK_ONE,MASK_MANY,COMBINED -t 1 -f 3 -wi 4 -i 5 -w 500ms -r 500ms -prof gc -foe true -rf json -rff build/benchmarks/baseline.json'
```

For a full run use `--args='FlsSourceBenchmark -prof gc -foe true'`. The defaults use three forks with five one-second warm-ups and ten one-second measurements per case. Allow at least 47 minutes for 63 cases. Run one benchmark process at a time. Compare the same policy, shape, field count and concurrency between revisions. Comparing different policies also changes output size and the number of strings hashed.

### Initial local measurements

Security `662ef6ec0`, macOS arm64, Corretto 21.0.10, JMH 1.37. One thread, 100 nested fields, 10,147 input bytes, three forks and 15 measured iterations total per policy. Time is the JMH mean and reported error. Allocation is normalized bytes per operation, rounded to the nearest byte.

| Policy | Time (µs/op) | Allocation (B/op) |
| --- | ---: | ---: |
| ALL | 17.862 ± 0.655 | 55187 |
| INCLUDE | 5.027 ± 0.101 | 8200 |
| EXCLUDE | 7.235 ± 0.377 | 12000 |
| WILDCARD | 7.707 ± 0.446 | 12008 |
| MASK_ONE | 19.459 ± 0.831 | 56680 |
| MASK_MANY | 33.614 ± 2.047 | 122784 |
| COMBINED | 25.684 ± 0.529 | 82630 |

I repeated the same command with `-p policy=EXCLUDE,MASK_MANY` and `-rff build/benchmarks/repeat.json` on unchanged production code.

| Repeat | Time (µs/op) | Allocation (B/op) |
| --- | ---: | ---: |
| EXCLUDE | 8.154 ± 1.135 | 11973 |
| MASK_MANY | 37.612 ± 5.448 | 122011 |

Elapsed time moved by about 12–13% while allocation changed by less than 1% in these two cases. Two runs are insufficient to set a threshold. Use these as local observations only. For timing claims, alternate multiple baseline and candidate runs on an idle machine. The unrestricted control forces the transformation even though `DlsFlsFilterLeafReader` skips this visitor when both rules allow all.

## First agent evaluation

**Question.** Does giving a coding agent benchmark feedback help it find a useful optimization in source filtering?

1. Freeze the benchmark and correctness tests from this revision outside the candidate checkout. Run the unmodified baseline twice to estimate noise. Validate the grader against a no-op and a deliberately incorrect candidate in a disposable test environment.
2. Give both conditions the same baseline, model, tools, time budget and prompt. Only the feedback condition receives the development benchmark and its results. Use fresh contexts and keep all attempts.
3. Ask the agent to investigate FLS and field masking, propose one measurable improvement, and explain the trade-offs. Permit a justified no-change answer. Never relax access rules, change masking output or remove work from the measured operation.
4. Apply only candidate production changes to a clean evaluator checkout. Run the frozen checks, independent held-out cases and plugin tests first. Reject any semantic regression. Use held-out inputs with varied string lengths, mixed types and unseen field names to catch fixture-specific shortcuts.
5. Compare time and allocation under the same JDK, JVM flags and hardware. Alternate revision order and report fork variation. Decide acceptable regression limits before seeing candidates. Count a verified gain only if it exceeds baseline noise and passes correctness and cost checks. Report inconclusive results separately. Validate promising improvements with a representative search workload before claiming end-user gains.

## Dependency scope and license

Only an explicit `-I benchmarks/init.gradle` loads the benchmark tasks. JMH 1.37 and its annotation processor resolve through detached Gradle configurations. Generated classes stay under `build/benchmarks`. No JMH jars, source or generated code are vendored. The plugin and its normal tests have no added dependency.

JMH uses [GPLv2 with the Classpath Exception](https://github.com/openjdk/jmh/blob/1.37/LICENSE). The exception allows linking independent modules under their own terms for designated files, including the [benchmark annotation](https://github.com/openjdk/jmh/blob/1.37/jmh-core/src/main/java/org/openjdk/jmh/annotations/Benchmark.java) and [processor](https://github.com/openjdk/jmh/blob/1.37/jmh-generator-annprocess/src/main/java/org/openjdk/jmh/generators/BenchmarkProcessor.java). JMH retains its own license. The pilot redistributes no JMH binaries.

[OpenSearch core uses JMH](https://github.com/opensearch-project/OpenSearch/blob/main/benchmarks/build.gradle), but [earlier Security feedback](https://github.com/opensearch-project/security/pull/4380#issuecomment-2161060145) raised a project approval concern. This is a fork experiment. Confirm current Security project guidance before proposing upstream adoption or distributing any benchmark bundle.
