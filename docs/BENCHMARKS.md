# Performance baseline

Baseline captured before the optimization stage. These numbers are environment-specific and are not performance guarantees.

| Benchmark | Environment | Result |
|---|---|---:|
| `BenchmarkRunFiveHundredFiles` | Linux amd64, Intel Xeon Platinum 8573C, Go 1.23.2 | 23.69 ms/op, 33.42 MB/op, 6,091 allocs/op |
| `BenchmarkDetect` | Linux amd64, Intel Xeon Platinum 8573C, Go 1.23.2 | 23.75 µs/op, 1,027 B/op, 8 allocs/op |

Reproduce with:

```sh
go test ./internal/scan ./internal/secret -run '^$' -bench . -benchmem
```

The 4x target will be evaluated against these workloads and additional representative repositories after Docker behavior and detection correctness are established. Compare repeated runs on the same hardware and Go toolchain. Do not treat a single shared-runner result as a portable performance claim.
