#!/usr/bin/env python3
"""
=============================================================================
 Cryptographic Prime Generation Using Miller-Rabin Primality Test
=============================================================================
 Generate a probable prime of 512-bit length using the Miller-Rabin
 primality test. Verify the result independently.

 Author : CryptoLabX Team
 Date   : 2026-11-02
=============================================================================
"""

import os
import sys
import time
import random

# ─────────────────────────────────────────────────────────────────────────────
# Miller-Rabin Primality Test
# ─────────────────────────────────────────────────────────────────────────────

def miller_rabin_test(n: int, a: int) -> bool:
    """
    Perform a single round of the Miller-Rabin primality test.

    Parameters
    ----------
    n : int — The candidate number to test (must be odd and > 3).
    a : int — The base (witness) to test against.

    Returns
    -------
    bool — True if n is "probably prime" for base a, False if n is
           definitely composite.

    Algorithm
    ---------
    Write n-1 = 2^r · d where d is odd.
    Compute x = a^d mod n.
    If x == 1 or x == n-1, return True (probably prime).
    For i in 1..r-1:
        x = x^2 mod n
        If x == n-1, return True
    Return False (composite).
    """
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False

    # Factor out powers of 2: n - 1 = 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Compute a^d mod n using Python's built-in modular exponentiation
    x = pow(a, d, n)

    if x == 1 or x == n - 1:
        return True

    for _ in range(r - 1):
        x = pow(x, 2, n)
        if x == n - 1:
            return True

    return False  # Definitely composite


def is_probable_prime(n: int, rounds: int = 20, bases: list = None) -> bool:
    """
    Test if n is a probable prime using multiple rounds of Miller-Rabin.

    Parameters
    ----------
    n      : int  — The candidate to test.
    rounds : int  — Number of Miller-Rabin rounds (default: 20).
    bases  : list — Specific bases to use. If None, random bases are chosen.

    Returns
    -------
    bool — True if n passes all rounds (probably prime).
    """
    # Handle small cases
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    # Small prime divisibility check for efficiency
    small_primes = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
        59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
        127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
        191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251
    ]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Run Miller-Rabin with specified or random bases
    if bases:
        for a in bases:
            if a >= n:
                a = a % (n - 3) + 2  # Ensure a is in [2, n-2]
            if not miller_rabin_test(n, a):
                return False
    else:
        for _ in range(rounds):
            a = random.randrange(2, n - 1)
            if not miller_rabin_test(n, a):
                return False

    return True


# ─────────────────────────────────────────────────────────────────────────────
# Random Candidate Generation
# ─────────────────────────────────────────────────────────────────────────────

def generate_random_odd_candidate(bit_length: int) -> int:
    """
    Generate a random odd integer of exactly `bit_length` bits.

    The MSB is set to 1 (ensures exact bit length).
    The LSB is set to 1 (ensures odd).
    """
    # Generate random bytes
    num_bytes = (bit_length + 7) // 8
    random_bytes = os.urandom(num_bytes)
    candidate = int.from_bytes(random_bytes, byteorder='big')

    # Set the MSB to ensure exact bit length
    candidate |= (1 << (bit_length - 1))

    # Clear any bits above the desired bit length
    candidate &= (1 << bit_length) - 1

    # Set the LSB to ensure odd
    candidate |= 1

    return candidate


# ─────────────────────────────────────────────────────────────────────────────
# Prime Generation
# ─────────────────────────────────────────────────────────────────────────────

def generate_prime(bit_length: int, mr_rounds: int = 20) -> tuple:
    """
    Generate a probable prime of the specified bit length.

    Returns
    -------
    tuple of (prime, candidates_tested, elapsed_time)
    """
    candidates_tested = 0
    start_time = time.time()

    while True:
        candidate = generate_random_odd_candidate(bit_length)
        candidates_tested += 1

        if is_probable_prime(candidate, rounds=mr_rounds):
            elapsed = time.time() - start_time
            return candidate, candidates_tested, elapsed


# ─────────────────────────────────────────────────────────────────────────────
# Independent Verification
# ─────────────────────────────────────────────────────────────────────────────

def verify_with_deterministic_bases(n: int) -> bool:
    """
    Verify primality using deterministic Miller-Rabin bases.
    For numbers < 3,317,044,064,679,887,385,961,981, testing the first
    13 primes as bases gives a deterministic result. For larger numbers,
    this is still a very strong probabilistic test.
    """
    deterministic_bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41]
    return is_probable_prime(n, bases=deterministic_bases)


def verify_with_sympy(n: int) -> str:
    """Try to verify using sympy's isprime (if available)."""
    try:
        from sympy import isprime
        result = isprime(n)
        return f"{'PRIME' if result else 'COMPOSITE'} (sympy.isprime)"
    except ImportError:
        return "sympy not available — skipped"


def trial_division_check(n: int, limit: int = 100000) -> str:
    """Check divisibility by small primes up to `limit`."""
    if n < 2:
        return "NOT PRIME (< 2)"
    for p in range(2, min(limit + 1, n)):
        if n % p == 0:
            return f"COMPOSITE (divisible by {p})"
    return f"No small factor found up to {limit}"


# ─────────────────────────────────────────────────────────────────────────────
# Main — Demonstration
# ─────────────────────────────────────────────────────────────────────────────

def main():
    BIT_LENGTH = 512
    MR_ROUNDS = 20

    print("=" * 80)
    print(" CRYPTOGRAPHIC PRIME GENERATION USING MILLER-RABIN")
    print("=" * 80)
    print(f"\n Target bit length    : {BIT_LENGTH}")
    print(f" Miller-Rabin rounds  : {MR_ROUNDS}")
    print(f" Generating...\n")

    # ── Generate the prime ──
    prime, candidates_tested, elapsed = generate_prime(BIT_LENGTH, MR_ROUNDS)

    # ── Display Results ──
    print("=" * 80)
    print(" EXPERIMENTAL RESULTS")
    print("=" * 80)
    print(f"""
 ┌──────────────────────────────────┬──────────────────────────────────────────┐
 │ Parameter                        │ Value                                    │
 ├──────────────────────────────────┼──────────────────────────────────────────┤
 │ Assigned bit length              │ {BIT_LENGTH:<40} │
 │ Actual bit length of candidate   │ {prime.bit_length():<40} │
 │ Number of candidates tested      │ {candidates_tested:<40} │
 │ Number of Miller-Rabin rounds    │ {MR_ROUNDS:<40} │
 │ Total execution time             │ {f'{elapsed:.6f} seconds':<40} │
 └──────────────────────────────────┴──────────────────────────────────────────┘
""")
    print(f" Generated prime candidate:")
    print(f"   (decimal) {prime}")
    print(f"   (hex)     0x{prime:0{BIT_LENGTH // 4}X}")
    print()

    # ── Verification ──
    print("=" * 80)
    print(" VERIFICATION")
    print("=" * 80)

    # 1. Bit length verification
    actual_bits = prime.bit_length()
    bit_check = "✅ PASS" if actual_bits == BIT_LENGTH else "❌ FAIL"
    print(f"\n 1. Bit length check: {actual_bits} bits — {bit_check}")

    # 2. Miller-Rabin with deterministic bases
    det_result = verify_with_deterministic_bases(prime)
    det_check = "✅ PASS (probably prime)" if det_result else "❌ FAIL (composite)"
    print(f" 2. Deterministic Miller-Rabin (bases 2–41): {det_check}")

    # 3. Additional Miller-Rabin with 50 random bases
    extra_result = is_probable_prime(prime, rounds=50)
    extra_check = "✅ PASS" if extra_result else "❌ FAIL"
    print(f" 3. Miller-Rabin with 50 random bases: {extra_check}")

    # 4. Trial division
    trial_result = trial_division_check(prime, limit=100000)
    print(f" 4. Trial division (primes up to 100,000): {trial_result}")

    # 5. Sympy verification (optional)
    sympy_result = verify_with_sympy(prime)
    print(f" 5. Independent library check: {sympy_result}")

    # ── Detailed Miller-Rabin Trace ──
    print(f"\n{'='*80}")
    print(" MILLER-RABIN DETAILED TRACE (first 10 bases)")
    print("=" * 80)
    print(f" {'Base':<8} {'Result':<15}")
    print(f" {'─'*8} {'─'*15}")
    bases_to_show = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for base in bases_to_show:
        result = miller_rabin_test(prime, base)
        status = "Probably Prime" if result else "COMPOSITE"
        print(f" {base:<8} {status:<15}")

    # ── Statistical Context ──
    print(f"\n{'='*80}")
    print(" STATISTICAL CONTEXT")
    print("=" * 80)
    expected_candidates = int(BIT_LENGTH * 0.693)  # ln(2) ≈ 0.693
    print(f"""
 By the Prime Number Theorem, the density of primes near 2^{BIT_LENGTH} is
 approximately 1/ln(2^{BIT_LENGTH}) ≈ 1/{BIT_LENGTH * 0.693:.0f}.

 Expected candidates to test : ~{expected_candidates}
 Actual candidates tested    : {candidates_tested}

 With {MR_ROUNDS} Miller-Rabin rounds, the probability of a composite passing
 is at most 4^(-{MR_ROUNDS}) = {4**(-MR_ROUNDS):.2e}, which is negligible.
""")
    print("=" * 80)


if __name__ == "__main__":
    main()
