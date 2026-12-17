# Performance baselines

These measurements are environment-specific baselines, not performance guarantees. The expanded 0.2.0 scan performs materially more work than the original 0.1.0 scanner, so the two versions should not be interpreted as an apples-to-apples speed comparison or as an optimisation result.

## 0.2.0 expanded scanner baseline

Captured on 2026-12-16, Linux amd64, Intel Xeon Platinum 8573C, Go 1.23.2. Three runs were recorded; the table gives the approximate median.

| Benchmark | Result | Allocations |
|---|---:|---:|
| `BenchmarkRunFiveHundredFiles` | 38.91 ms/op, 33.65 MB/op | 7,202 allocs/op |
| `BenchmarkDetect` | 84.92 µs/op, 1,059 B/op | 9 allocs/op |

Reproduce with:

```sh
go test ./internal/scan ./internal/secret -run '^$' -bench . -benchmem -count=3
```

## Original 0.1.0 baseline

The original smaller scanner measured 23.69 ms/op, 33.42 MB/op and 6,091 allocations for the 500-file benchmark, and 23.75 µs/op, 1,027 B/op and 8 allocations for the detector benchmark. The expanded implementation adds inventory, ignore-decision tracking, diagnostics, Dockerfile source analysis and more detection patterns; the benchmark function name stayed the same, but the amount of work changed.

## Optimization gate

The 4x target remains a future goal. After correctness and conformance work, benchmarks will record cold and warm runtime, files per second, bytes per second, peak resident memory, CPU time and startup overhead. Workloads will include small projects, large monorepos, deeply nested trees, ignored dependency directories, large files, Compose projects and high file counts. Every optimization must preserve reference and security test results. Do not claim a 4x improvement from a single synthetic benchmark.
