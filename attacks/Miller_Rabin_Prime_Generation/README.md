# Miller-Rabin Cryptographic Prime Generation

## Objective
Generate a probable prime of **512-bit** length using the Miller-Rabin primality test and verify the result independently.

## How It Works

### Miller-Rabin Primality Test
1. Write `n - 1 = 2^r × d` where `d` is odd.
2. Pick a random base `a` in `[2, n-2]`.
3. Compute `x = a^d mod n`.
4. If `x == 1` or `x == n-1`, the candidate passes this round.
5. Otherwise, square `x` up to `r-1` times; if it ever equals `n-1`, pass.
6. If none of the above, `n` is definitely composite.
7. Repeat with multiple bases for higher confidence.

### Generation Process
1. Generate random odd candidates of exactly 512 bits.
2. Apply Miller-Rabin with 20 random bases.
3. If composite, generate a new candidate and repeat.
4. Verify the final result independently.

## How to Run

```bash
python3 miller_rabin_prime.py
```

Optional: Install `sympy` for independent verification:
```bash
pip install sympy
python3 miller_rabin_prime.py
```

## Output
The program produces a table with:
- Assigned and actual bit length
- Generated prime candidate
- Number of candidates tested
- Number of Miller-Rabin rounds
- Execution time
- Verification results from multiple methods
