# OS Random Number Generation Analysis

## Objective
Evaluate operating-system random-number generation mechanisms and investigate their suitability for cryptographic applications.

## Sources Tested
1. **`/dev/urandom`** — Linux/macOS kernel CSPRNG
2. **OpenSSL `rand`** — OpenSSL's cryptographic random utility
3. **Python `os.urandom`** — Cross-platform (uses CNG on Windows, getrandom on Linux)

## Statistical Tests Applied
| Test | What It Measures |
|------|-----------------|
| **Byte Frequency (Chi-squared)** | Uniformity of byte value distribution |
| **Bit Distribution** | Balance of 0s and 1s |
| **Serial Correlation** | Dependence between consecutive bytes |
| **Runs Test** | Randomness of bit run lengths |
| **Pattern Detection** | Frequency of repeated byte sequences |

## How to Run

```bash
python3 os_rng_analysis.py
```

Requires: OpenSSL CLI for the OpenSSL source (pre-installed on most systems).

## Key Findings

All three OS-level CSPRNGs produce output that passes standard statistical tests. However, passing statistical tests alone is **not sufficient** for cryptographic security — see the detailed analysis in the program output.

## How OS RNGs Work
- **Linux**: ChaCha20-based CSPRNG seeded from hardware entropy
- **macOS**: Fortuna CSPRNG (AES-based) seeded from hardware
- **Windows**: AES-CTR-DRBG via CNG (BCryptGenRandom)
