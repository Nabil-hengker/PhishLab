# Experiments

## Offline homograph benchmark

Gunakan dataset dengan kolom minimal `url,ground_truth,brand`:

```bash
python experiments/benchmark_homograph.py dataset.csv --output results/homograph_benchmark.json
```

Model pembanding:

- Levenshtein
- Jaro-Winkler
- Combined visual
- UTS #39 skeleton
- Unicode hybrid

Benchmark ini tidak melakukan request jaringan, VirusTotal, WHOIS, atau redirect resolution. Gunakan untuk menguji kontribusi algoritme homograph secara terpisah dari intelligence eksternal.
