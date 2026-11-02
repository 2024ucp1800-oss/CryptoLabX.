#!/usr/bin/env python3
"""
=============================================================================
 OS Random Number Generation Analysis
=============================================================================
 Evaluate operating-system random-number generation mechanisms and
 investigate their suitability for cryptographic applications.

 Sources analyzed:
   1. /dev/urandom (Linux/macOS)
   2. OpenSSL's rand utility
   3. Python's os.urandom (backed by CNG on Windows, /dev/urandom on Unix)

 Statistical tests performed:
   - Byte frequency distribution (Chi-squared test)
   - Bit distribution analysis
   - Serial correlation coefficient
   - Runs test (NIST SP 800-22)
   - Repeated pattern detection

 Author : CryptoLabX Team
 Date   : 2026-11-02
=============================================================================
"""

import os
import sys
import math
import time
import struct
import subprocess
import collections
from typing import Optional

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────
DATA_SIZE = 1024 * 1024  # 1 MB = 1,048,576 bytes
OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))

# ─────────────────────────────────────────────────────────────────────────────
# Data Generation
# ─────────────────────────────────────────────────────────────────────────────

def generate_urandom(size: int) -> bytes:
    """Generate random data using os.urandom (/dev/urandom on Unix)."""
    print(f"  Generating {size:,} bytes from os.urandom (/dev/urandom)...")
    start = time.time()
    data = os.urandom(size)
    elapsed = time.time() - start
    print(f"  Done in {elapsed:.4f} seconds ({size / elapsed / 1e6:.2f} MB/s)")
    return data


def generate_openssl(size: int) -> Optional[bytes]:
    """Generate random data using OpenSSL's rand utility."""
    print(f"  Generating {size:,} bytes from OpenSSL rand...")
    try:
        start = time.time()
        result = subprocess.run(
            ["openssl", "rand", str(size)],
            capture_output=True, timeout=30
        )
        elapsed = time.time() - start
        if result.returncode == 0:
            data = result.stdout
            print(f"  Done in {elapsed:.4f} seconds ({size / elapsed / 1e6:.2f} MB/s)")
            return data
        else:
            print(f"  OpenSSL error: {result.stderr.decode().strip()}")
            return None
    except FileNotFoundError:
        print("  OpenSSL not found — skipping")
        return None
    except subprocess.TimeoutExpired:
        print("  OpenSSL timed out — skipping")
        return None


def generate_dev_urandom(size: int) -> Optional[bytes]:
    """Generate random data by directly reading /dev/urandom."""
    dev_path = "/dev/urandom"
    if not os.path.exists(dev_path):
        print(f"  {dev_path} not available on this system — skipping")
        return None
    print(f"  Generating {size:,} bytes from {dev_path}...")
    start = time.time()
    with open(dev_path, "rb") as f:
        data = f.read(size)
    elapsed = time.time() - start
    print(f"  Done in {elapsed:.4f} seconds ({size / elapsed / 1e6:.2f} MB/s)")
    return data


# ─────────────────────────────────────────────────────────────────────────────
# Statistical Tests
# ─────────────────────────────────────────────────────────────────────────────

def byte_frequency_analysis(data: bytes) -> dict:
    """
    Analyze the frequency distribution of byte values (0-255).
    Perform a Chi-squared test against the uniform distribution.
    """
    n = len(data)
    expected = n / 256.0
    counts = collections.Counter(data)

    # Chi-squared statistic
    chi_squared = sum(
        (counts.get(i, 0) - expected) ** 2 / expected
        for i in range(256)
    )

    # Degrees of freedom = 255
    # For 95% confidence with 255 df, critical value ≈ 293.25
    # For 99% confidence with 255 df, critical value ≈ 310.46
    critical_95 = 293.25
    critical_99 = 310.46

    min_count = min(counts.get(i, 0) for i in range(256))
    max_count = max(counts.get(i, 0) for i in range(256))

    return {
        "chi_squared": chi_squared,
        "critical_95": critical_95,
        "critical_99": critical_99,
        "pass_95": chi_squared < critical_95,
        "pass_99": chi_squared < critical_99,
        "expected_per_byte": expected,
        "min_count": min_count,
        "max_count": max_count,
        "std_dev": math.sqrt(sum(
            (counts.get(i, 0) - expected) ** 2 for i in range(256)
        ) / 256),
    }


def bit_distribution_analysis(data: bytes) -> dict:
    """
    Analyze the distribution of 0s and 1s across all bits.
    A truly random source should have ~50% zeros and ~50% ones.
    """
    total_bits = len(data) * 8
    ones = sum(bin(byte).count('1') for byte in data)
    zeros = total_bits - ones

    # Z-test for proportion
    p = ones / total_bits
    z = (p - 0.5) / math.sqrt(0.25 / total_bits)

    return {
        "total_bits": total_bits,
        "ones": ones,
        "zeros": zeros,
        "ones_ratio": ones / total_bits,
        "zeros_ratio": zeros / total_bits,
        "z_statistic": z,
        "pass": abs(z) < 1.96,  # 95% confidence
    }


def serial_correlation(data: bytes) -> dict:
    """
    Compute the serial correlation coefficient between successive bytes.
    For random data, this should be close to 0.
    """
    n = len(data)
    if n < 2:
        return {"coefficient": 0.0, "pass": True}

    mean = sum(data) / n
    variance = sum((b - mean) ** 2 for b in data) / n

    if variance == 0:
        return {"coefficient": 0.0, "pass": True}

    covariance = sum(
        (data[i] - mean) * (data[i + 1] - mean) for i in range(n - 1)
    ) / (n - 1)

    coefficient = covariance / variance

    return {
        "coefficient": coefficient,
        "pass": abs(coefficient) < 0.01,  # Threshold for randomness
    }


def runs_test(data: bytes) -> dict:
    """
    Perform a runs test on the bit stream.
    A "run" is a maximal sequence of consecutive identical bits.
    The number of runs should be close to the expected value for random data.
    """
    # Convert to bit string (use first 100,000 bits for performance)
    bits = []
    for byte in data[:12500]:  # 12500 bytes = 100,000 bits
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)

    n = len(bits)
    ones = sum(bits)
    pi = ones / n

    # Pre-test: if pi is too far from 0.5, fail
    if abs(pi - 0.5) >= 2 / math.sqrt(n):
        return {
            "num_runs": 0,
            "expected_runs": 0,
            "z_statistic": float('inf'),
            "pass": False,
            "note": "Pre-test failed (pi too far from 0.5)",
        }

    # Count runs
    runs = 1
    for i in range(1, n):
        if bits[i] != bits[i - 1]:
            runs += 1

    expected = 1 + 2 * ones * (n - ones) / n
    std = math.sqrt(2 * ones * (n - ones) * (2 * ones * (n - ones) - n) / (n * n * (n - 1)))

    if std == 0:
        z = 0
    else:
        z = (runs - expected) / std

    return {
        "num_runs": runs,
        "expected_runs": expected,
        "z_statistic": z,
        "pass": abs(z) < 1.96,
    }


def pattern_detection(data: bytes, pattern_length: int = 4) -> dict:
    """
    Detect repeated patterns of a given byte length.
    For random data, repetitions should be infrequent.
    """
    n = len(data)
    patterns = collections.Counter()

    for i in range(n - pattern_length + 1):
        pattern = data[i:i + pattern_length]
        patterns[pattern] += 1

    # Find most common patterns
    most_common = patterns.most_common(5)
    total_patterns = n - pattern_length + 1

    # Expected count for each pattern in truly random data
    possible_patterns = 256 ** pattern_length
    expected = total_patterns / possible_patterns

    max_repeat = most_common[0][1] if most_common else 0

    return {
        "pattern_length": pattern_length,
        "total_patterns": total_patterns,
        "unique_patterns": len(patterns),
        "possible_patterns": possible_patterns,
        "expected_per_pattern": expected,
        "max_repetitions": max_repeat,
        "most_common": [
            (pat.hex(), count) for pat, count in most_common
        ],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Analysis Runner
# ─────────────────────────────────────────────────────────────────────────────

def analyze_source(name: str, data: bytes) -> dict:
    """Run all statistical tests on a data source."""
    print(f"\n  Analyzing '{name}' ({len(data):,} bytes)...")

    results = {
        "name": name,
        "size": len(data),
        "byte_frequency": byte_frequency_analysis(data),
        "bit_distribution": bit_distribution_analysis(data),
        "serial_correlation": serial_correlation(data),
        "runs_test": runs_test(data),
        "pattern_4byte": pattern_detection(data, 4),
    }

    return results


def print_results(results: dict):
    """Pretty-print the analysis results."""
    name = results["name"]
    print(f"\n{'='*70}")
    print(f" Results for: {name}")
    print(f"{'='*70}")

    # Byte Frequency
    bf = results["byte_frequency"]
    print(f"\n ── Byte Frequency Distribution ──")
    print(f"    Chi-squared statistic : {bf['chi_squared']:.4f}")
    print(f"    Critical value (95%)  : {bf['critical_95']:.2f}")
    print(f"    Critical value (99%)  : {bf['critical_99']:.2f}")
    print(f"    Pass (95% confidence) : {'✅ YES' if bf['pass_95'] else '❌ NO'}")
    print(f"    Pass (99% confidence) : {'✅ YES' if bf['pass_99'] else '❌ NO'}")
    print(f"    Expected per byte     : {bf['expected_per_byte']:.1f}")
    print(f"    Min/Max byte count    : {bf['min_count']} / {bf['max_count']}")
    print(f"    Std deviation         : {bf['std_dev']:.2f}")

    # Bit Distribution
    bd = results["bit_distribution"]
    print(f"\n ── Bit Distribution ──")
    print(f"    Total bits            : {bd['total_bits']:,}")
    print(f"    Zeros                 : {bd['zeros']:,} ({bd['zeros_ratio']:.6f})")
    print(f"    Ones                  : {bd['ones']:,} ({bd['ones_ratio']:.6f})")
    print(f"    Z-statistic           : {bd['z_statistic']:.4f}")
    print(f"    Pass (95% confidence) : {'✅ YES' if bd['pass'] else '❌ NO'}")

    # Serial Correlation
    sc = results["serial_correlation"]
    print(f"\n ── Serial Correlation ──")
    print(f"    Coefficient           : {sc['coefficient']:.8f}")
    print(f"    Pass (|r| < 0.01)     : {'✅ YES' if sc['pass'] else '❌ NO'}")

    # Runs Test
    rt = results["runs_test"]
    print(f"\n ── Runs Test (100,000 bits) ──")
    print(f"    Number of runs        : {rt['num_runs']:,}")
    if rt['expected_runs']:
        print(f"    Expected runs         : {rt['expected_runs']:.1f}")
    print(f"    Z-statistic           : {rt['z_statistic']:.4f}")
    print(f"    Pass (95% confidence) : {'✅ YES' if rt['pass'] else '❌ NO'}")
    if 'note' in rt:
        print(f"    Note                  : {rt['note']}")

    # Pattern Detection
    pd = results["pattern_4byte"]
    print(f"\n ── Pattern Detection (4-byte patterns) ──")
    print(f"    Total 4-byte patterns : {pd['total_patterns']:,}")
    print(f"    Unique patterns found : {pd['unique_patterns']:,}")
    print(f"    Max repetitions       : {pd['max_repetitions']}")
    print(f"    Most common patterns  :")
    for pat_hex, count in pd['most_common']:
        print(f"      0x{pat_hex} : {count} occurrences")


def print_comparison(all_results: list):
    """Print a comparison table across all sources."""
    print(f"\n{'='*80}")
    print(f" COMPARISON TABLE")
    print(f"{'='*80}")

    headers = ["Metric"] + [r["name"] for r in all_results]
    rows = [
        ["Chi-squared"] + [f"{r['byte_frequency']['chi_squared']:.2f}" for r in all_results],
        ["Chi-sq Pass (95%)"] + ["✅" if r['byte_frequency']['pass_95'] else "❌" for r in all_results],
        ["Bit Balance (1s ratio)"] + [f"{r['bit_distribution']['ones_ratio']:.6f}" for r in all_results],
        ["Bit Z-statistic"] + [f"{r['bit_distribution']['z_statistic']:.4f}" for r in all_results],
        ["Serial Correlation"] + [f"{r['serial_correlation']['coefficient']:.6f}" for r in all_results],
        ["Runs Test Z"] + [f"{r['runs_test']['z_statistic']:.4f}" for r in all_results],
        ["Runs Test Pass"] + ["✅" if r['runs_test']['pass'] else "❌" for r in all_results],
        ["Max 4-byte Repeats"] + [str(r['pattern_4byte']['max_repetitions']) for r in all_results],
    ]

    # Calculate column widths
    col_widths = [max(len(headers[i]), max(len(row[i]) for row in rows)) + 2
                  for i in range(len(headers))]

    # Print header
    header_line = " │ ".join(h.center(w) for h, w in zip(headers, col_widths))
    separator = "─┼─".join("─" * w for w in col_widths)
    print(f" {header_line}")
    print(f" {separator}")

    # Print rows
    for row in rows:
        line = " │ ".join(val.center(w) for val, w in zip(row, col_widths))
        print(f" {line}")

    print()


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("=" * 80)
    print(" OS RANDOM NUMBER GENERATION ANALYSIS")
    print(" Evaluating Suitability for Cryptographic Applications")
    print("=" * 80)
    print(f"\n Data size: {DATA_SIZE:,} bytes ({DATA_SIZE / 1024 / 1024:.1f} MB)")
    print(f" Platform: {sys.platform}")

    all_results = []

    # ── Source 1: /dev/urandom ──
    print(f"\n{'─'*80}")
    print(" Source 1: /dev/urandom")
    print(f"{'─'*80}")
    data_devurand = generate_dev_urandom(DATA_SIZE)
    if data_devurand:
        results = analyze_source("/dev/urandom", data_devurand)
        print_results(results)
        all_results.append(results)

    # ── Source 2: OpenSSL rand ──
    print(f"\n{'─'*80}")
    print(" Source 2: OpenSSL rand")
    print(f"{'─'*80}")
    data_openssl = generate_openssl(DATA_SIZE)
    if data_openssl:
        results = analyze_source("OpenSSL rand", data_openssl)
        print_results(results)
        all_results.append(results)

    # ── Source 3: Python os.urandom (CNG on Windows / getrandom on Linux) ──
    print(f"\n{'─'*80}")
    print(" Source 3: Python os.urandom")
    print(f"{'─'*80}")
    data_osurandom = generate_urandom(DATA_SIZE)
    results = analyze_source("Python os.urandom", data_osurandom)
    print_results(results)
    all_results.append(results)

    # ── Comparison ──
    if len(all_results) > 1:
        print_comparison(all_results)

    # ── How OS RNGs Work ──
    print(f"\n{'='*80}")
    print(" HOW OPERATING SYSTEMS GENERATE CRYPTOGRAPHIC RANDOM DATA")
    print("=" * 80)
    print("""
 ── Linux ──
 • /dev/urandom and /dev/random both draw from the kernel's CSPRNG.
 • Entropy sources: hardware interrupts, disk I/O timing, network packets,
   RDRAND/RDSEED CPU instructions, TPM, and jitter entropy.
 • The kernel maintains an entropy pool (ChaCha20-based CSPRNG since 4.8+).
 • getrandom(2) syscall blocks until the CSPRNG is properly seeded.
 • Since Linux 5.6, /dev/random no longer blocks after initial seeding.

 ── macOS ──
 • Uses Fortuna CSPRNG (AES-based) seeded from hardware entropy.
 • /dev/urandom and /dev/random are functionally identical.
 • SecRandomCopyBytes() is the recommended API.

 ── Windows ──
 • CNG (Cryptography Next Generation) provides BCryptGenRandom().
 • Uses AES-CTR-DRBG seeded from hardware RNG (RDRAND), TPM, and
   system entropy (timing, interrupts).
 • .NET's RandomNumberGenerator uses CNG internally.
 • RtlGenRandom (SystemFunction036) is the legacy API.
""")

    # ── Why Passing Tests Is Not Enough ──
    print(f"{'='*80}")
    print(" WHY PASSING STATISTICAL TESTS IS NOT SUFFICIENT")
    print("=" * 80)
    print("""
 Statistical tests measure observable randomness properties but CANNOT
 guarantee cryptographic security. Here's why:

 1. PREDICTABILITY ≠ STATISTICAL RANDOMNESS
    A PRNG with a known seed (e.g., Mersenne Twister) passes all standard
    statistical tests but is completely predictable — and thus insecure.

 2. BACKWARD/FORWARD SECRECY
    Cryptographic RNGs must ensure that even if the internal state is
    compromised, past outputs cannot be recovered and future outputs
    remain unpredictable. Statistical tests do not measure this.

 3. ENTROPY SOURCE QUALITY
    Tests measure the output distribution but not the entropy of the
    input seed. A CSPRNG re-seeded from a low-entropy source may still
    produce statistically good output for a while.

 4. ADVERSARIAL ROBUSTNESS
    Statistical tests assume a passive observer. Cryptographic security
    requires resistance to active adversaries who may control some
    entropy sources or observe system state.

 5. STANDARDS COMPLIANCE
    For cryptographic use, RNGs must comply with standards like
    NIST SP 800-90A/B/C, FIPS 140-2/3, or Common Criteria, which
    require formal security analysis beyond statistical testing.

 CONCLUSION: Statistical tests are necessary but not sufficient.
 Cryptographic random-number generators must also be:
   • Seeded from high-entropy sources
   • Based on proven cryptographic primitives (AES-CTR, ChaCha20)
   • Resistant to state compromise
   • Formally analyzed and certified
""")
    print("=" * 80)


if __name__ == "__main__":
    main()
