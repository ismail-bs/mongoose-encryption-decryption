# Benchmarks

Reproduce:

```bash
npm run bench                                   # crypto only: single values
MED_BENCH_URI='mongodb://127.0.0.1:27108/med_bench?directConnection=true' npm run bench:compare
```

`bench:compare` installs 1.2.1, mongoose-field-encryption and
mongoose-encryption into a temporary folder (install scripts disabled) and
runs [bench/compare.js](../bench/compare.js): 2,000 documents with four
encrypted string fields; per variant 5 rounds of `insertMany` + `find`
(median), then 500 sequential `findById` and 500 `save` (p95), and heap
growth after GC.

## Results

Two runs on a developer laptop, MongoDB in Docker. A rough guide only:
numbers on your hardware will differ.

| Variant | insertMany docs/s (run 1 / run 2) | find docs/s | save p95 ms | findById p95 ms |
| --- | --- | --- | --- | --- |
| no encryption | 55,555 / 52,762 | 138,615 / 118,555 | 2.31 / 2.02 | 0.93 / 1.65 |
| this build, `keys` (v2) | 23,664 / 25,255 | 44,335 / 44,394 | 1.89 / 2.30 | 1.07 / 0.91 |
| this build, 1.x config (v1 format) | 20,478 / 25,189 | 42,117 / 51,017 | 1.67 / 2.05 | 1.21 / 0.91 |
| 1.2.1 | 18,620 / 18,591 | 43,056 / 40,771 | 2.91 / 2.02 | 1.30 / 1.43 |
| mongoose-field-encryption 7.0.1 | 20,351 / 21,094 | 29,145 / 28,559 | 2.01 / 3.58 | 1.28 / 2.39 |
| mongoose-encryption 3.0.0 (insert via `create`) | 5,287 / 4,861 | 48,858 / 42,319 | 1.98 / 2.30 | 1.56 / 1.68 |

Reading: `insertMany` is the fastest of the encrypted variants (~1.3× 1.2.1,
~1.2× mongoose-field-encryption); `find` is about the same as 1.2.1 and
mongoose-encryption and ~1.5× mongoose-field-encryption. Latencies: no
ranking claimed (round-trip dominated).

Crypto only (`npm run bench`): encrypt a short string ~481k ops/s, decrypt
~464k ops/s; 4 kB string ~185k / ~122k; small object (BSON) ~300k / ~275k.

## Performance targets (compared with 1.2.1)

| Target | Status |
| --- | --- |
| `insertMany` throughput ≥ 1.2.1 | met (~1.3×) |
| `find` throughput ≥ 0.9 × 1.2.1 | met (~1.0×) |
| No regression > 10 % between releases | to track per release with `bench:compare` |
