# Padding Oracle Attack on AES-CBC

## Objective
Demonstrate how a Padding Oracle Attack can recover plaintext from an AES-CBC encrypted message **without knowing the encryption key**.

## Background

### AES-CBC (Cipher Block Chaining)
- AES encrypts data in 16-byte blocks.
- In CBC mode, each plaintext block is XORed with the previous ciphertext block before encryption.
- Decryption: `P_i = D_K(C_i) ⊕ C_{i-1}`, where `C_0 = IV`.

### PKCS#7 Padding
- Ensures the plaintext is a multiple of the block size (16 bytes).
- If N bytes of padding are needed, each padding byte has value N.
- Example: 3 bytes of padding → `0x03 0x03 0x03`.

### Padding Oracle
- A system that reveals whether decrypted ciphertext has **valid** PKCS#7 padding.
- By modifying the previous ciphertext block and observing the oracle response, an attacker can recover plaintext byte-by-byte.

## How to Run

```bash
# Install dependency
pip install pycryptodome

# Run the attack
python3 padding_oracle_attack.py
```

## Attack Explanation

1. For each ciphertext block `C_i`, the attacker targets the intermediate value `I_i = D_K(C_i)`.
2. A crafted block `C'_{i-1}` is submitted alongside `C_i` to the oracle.
3. The attacker brute-forces each byte of `C'_{i-1}` (right to left) until the oracle reports valid padding.
4. When valid: `I_i[j] = C'_{i-1}[j] ⊕ pad_value`.
5. Plaintext: `P_i[j] = I_i[j] ⊕ C_{i-1}[j]`.

## Why Modifying C_{i-1} Affects P_i
In CBC decryption, `P_i = D_K(C_i) ⊕ C_{i-1}`. The intermediate value `I_i = D_K(C_i)` depends only on the key and `C_i`. But `P_i` is directly XORed with `C_{i-1}`, so changing `C_{i-1}` changes `P_i` predictably.

## Prevention
1. **Use AEAD modes** (AES-GCM, ChaCha20-Poly1305) — tampering is detected before decryption.
2. **Encrypt-then-MAC** — HMAC the ciphertext; verify MAC before decrypting.
3. **Constant-time operations** — no timing leaks.
4. **Uniform error messages** — don't distinguish padding errors from other failures.
5. **Rate limiting** — the attack requires thousands of queries.
6. **Use TLS 1.3** — CBC suites were removed entirely.
