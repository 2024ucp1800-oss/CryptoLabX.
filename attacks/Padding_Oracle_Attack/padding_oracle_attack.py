#!/usr/bin/env python3
"""
=============================================================================
 Padding Oracle Attack on AES-CBC
=============================================================================
 This program demonstrates how a Padding Oracle Attack can recover plaintext
 from an AES-CBC encrypted message WITHOUT knowing the encryption key.

 Author : CryptoLabX Team
 Date   : 2026-11-02
=============================================================================

 BACKGROUND
 ----------

 1. AES-CBC (Cipher Block Chaining):
    - AES operates on 16-byte (128-bit) blocks.
    - In CBC mode, each plaintext block is XORed with the previous ciphertext
      block before encryption:
          C_i = E_K(P_i ⊕ C_{i-1}),   where C_0 = IV
    - Decryption reverses this:
          P_i = D_K(C_i) ⊕ C_{i-1}
    - This means modifying C_{i-1} directly changes the decrypted P_i,
      because the decryption of C_i is XORed with C_{i-1} to produce P_i.

 2. PKCS#7 Padding:
    - If the last block has N bytes of padding, each padding byte equals N.
    - Examples (block size = 16):
        1 byte  of padding: ...0x01
        2 bytes of padding: ...0x02 0x02
        3 bytes of padding: ...0x03 0x03 0x03
       16 bytes of padding: 0x10 repeated 16 times (full padding block)
    - Valid padding is checked after decryption; invalid padding causes an
      error — this is the "oracle" signal.

 3. The Padding Oracle:
    - A padding oracle is any system that reveals whether the decrypted
      ciphertext has valid PKCS#7 padding.
    - By carefully modifying the previous ciphertext block and observing
      the oracle's response, an attacker can deduce the intermediate
      decryption value byte-by-byte and thus recover the plaintext.

 ATTACK STRATEGY
 ---------------
 For each target block C_i (from block 1 to N-1):
   - Let I_i = D_K(C_i)  (the "intermediate" value after AES decryption,
     before XOR with the previous block).
   - We know: P_i = I_i ⊕ C_{i-1}.
   - We craft a modified block C'_{i-1} such that I_i ⊕ C'_{i-1} ends with
     valid padding.
   - For the last byte (pad value 0x01):
       Try all 256 values for C'_{i-1}[15]. When the oracle says "valid",
       we know I_i[15] ⊕ C'_{i-1}[15] = 0x01, so I_i[15] = C'_{i-1}[15] ⊕ 0x01.
   - Then P_i[15] = I_i[15] ⊕ C_{i-1}[15].
   - Repeat for byte 14 (pad 0x02), byte 13 (pad 0x03), etc.

=============================================================================
"""

import os
import sys
from Crypto.Cipher import AES

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────
BLOCK_SIZE = 16  # AES block size in bytes

# ─────────────────────────────────────────────────────────────────────────────
# PKCS#7 Padding Utilities
# ─────────────────────────────────────────────────────────────────────────────

def pkcs7_pad(data: bytes) -> bytes:
    """Apply PKCS#7 padding to data so its length is a multiple of BLOCK_SIZE."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes) -> bytes:
    """Remove and validate PKCS#7 padding. Raises ValueError if invalid."""
    if len(data) == 0 or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid padding byte value")
    for i in range(1, pad_len + 1):
        if data[-i] != pad_len:
            raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]


# ─────────────────────────────────────────────────────────────────────────────
# AES-CBC Encryption (Server Side — key is used ONLY here)
# ─────────────────────────────────────────────────────────────────────────────

def aes_cbc_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt plaintext with AES-CBC.
    Returns (iv, ciphertext).
    """
    iv = os.urandom(BLOCK_SIZE)
    padded = pkcs7_pad(plaintext)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded)
    return iv, ciphertext


# ─────────────────────────────────────────────────────────────────────────────
# Padding Oracle (Server Side — simulates a server that leaks padding validity)
# ─────────────────────────────────────────────────────────────────────────────

class PaddingOracle:
    """
    Simulates a server-side padding oracle.
    The attacker can submit (iv, ciphertext) pairs and learn only whether
    the padding is valid after decryption.
    """

    def __init__(self, key: bytes):
        self._key = key       # The key is internal; the attacker NEVER sees it.
        self.query_count = 0   # Track the number of oracle queries.

    def query(self, iv: bytes, ciphertext: bytes) -> bool:
        """
        Decrypt the ciphertext with the given IV using AES-CBC and return
        True if the padding is valid, False otherwise.

        NOTE: This is the ONLY interface the attacker has. The key is never
              exposed.
        """
        self.query_count += 1
        try:
            cipher = AES.new(self._key, AES.MODE_CBC, iv)
            decrypted = cipher.decrypt(ciphertext)
            pkcs7_unpad(decrypted)
            return True
        except (ValueError, KeyError):
            return False


# ─────────────────────────────────────────────────────────────────────────────
# Padding Oracle Attack Implementation
# ─────────────────────────────────────────────────────────────────────────────

def split_blocks(data: bytes) -> list[bytes]:
    """Split data into BLOCK_SIZE-byte blocks."""
    return [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]


def padding_oracle_attack(iv: bytes, ciphertext: bytes, oracle: PaddingOracle) -> bytes:
    """
    Perform the Padding Oracle Attack to recover the plaintext.

    Parameters
    ----------
    iv         : bytes  — The initialization vector.
    ciphertext : bytes  — The AES-CBC encrypted ciphertext.
    oracle     : PaddingOracle — The oracle that reveals padding validity.

    Returns
    -------
    bytes — The recovered plaintext (with padding removed).
    """
    # Prepend IV as "block 0" so the attack loop is uniform.
    blocks = [iv] + split_blocks(ciphertext)
    num_blocks = len(blocks)
    recovered_plaintext = b""

    print(f"\n{'='*70}")
    print(f" Padding Oracle Attack — Recovering Plaintext")
    print(f"{'='*70}")
    print(f" Total ciphertext blocks : {num_blocks - 1}")
    print(f" Block size              : {BLOCK_SIZE} bytes")
    print(f"{'='*70}\n")

    # Process each ciphertext block (blocks[1] through blocks[num_blocks-1]).
    for block_idx in range(1, num_blocks):
        target_block = blocks[block_idx]         # C_i  (the block we decrypt)
        prev_block   = bytearray(blocks[block_idx - 1])  # C_{i-1}

        # intermediate[j] will hold D_K(C_i)[j]  (the intermediate byte).
        intermediate = bytearray(BLOCK_SIZE)

        print(f" [Block {block_idx}/{num_blocks - 1}] Attacking...")

        # Recover bytes from right (byte 15) to left (byte 0).
        for byte_pos in range(BLOCK_SIZE - 1, -1, -1):
            pad_value = BLOCK_SIZE - byte_pos  # Desired padding value (1..16)

            # Build the crafted previous block C'_{i-1}.
            crafted = bytearray(BLOCK_SIZE)

            # Set already-known bytes so they decrypt to pad_value.
            for k in range(byte_pos + 1, BLOCK_SIZE):
                crafted[k] = intermediate[k] ^ pad_value

            # Brute-force the unknown byte.
            found = False
            for guess in range(256):
                crafted[byte_pos] = guess

                # Submit (crafted_as_IV, target_block) to the oracle.
                if oracle.query(bytes(crafted), target_block):
                    # Extra check to avoid false positives on the last byte.
                    # If pad_value == 1, make sure byte_pos-1 doesn't also
                    # produce valid padding by chance.
                    if pad_value == 1 and byte_pos > 0:
                        # Flip a preceding byte and re-query.
                        crafted_check = bytearray(crafted)
                        crafted_check[byte_pos - 1] ^= 0x01
                        if not oracle.query(bytes(crafted_check), target_block):
                            continue  # False positive; keep searching.

                    # We found the correct byte!
                    intermediate[byte_pos] = guess ^ pad_value
                    found = True
                    break

            if not found:
                raise RuntimeError(
                    f"Attack failed at block {block_idx}, byte {byte_pos}. "
                    "This should not happen with a correct oracle."
                )

        # Recover plaintext: P_i = I_i ⊕ C_{i-1}
        plaintext_block = bytes(
            intermediate[j] ^ blocks[block_idx - 1][j] for j in range(BLOCK_SIZE)
        )
        recovered_plaintext += plaintext_block

        print(f"   Recovered block {block_idx}: {plaintext_block}")

    # Remove PKCS#7 padding from the recovered plaintext.
    pad_len = recovered_plaintext[-1]
    if 1 <= pad_len <= BLOCK_SIZE:
        recovered_plaintext = recovered_plaintext[:-pad_len]

    return recovered_plaintext


# ─────────────────────────────────────────────────────────────────────────────
# Main — Demonstration
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("=" * 70)
    print(" PADDING ORACLE ATTACK ON AES-CBC — DEMONSTRATION")
    print("=" * 70)

    # ── Step 1: Server encrypts a secret message ──
    key = os.urandom(16)  # 128-bit AES key (unknown to the attacker)
    secret_message = b"Padding Oracle Attack recovered this secret message successfully!"

    print(f"\n [SERVER] Original plaintext : {secret_message.decode()}")
    print(f" [SERVER] Plaintext length   : {len(secret_message)} bytes")

    iv, ciphertext = aes_cbc_encrypt(secret_message, key)

    print(f" [SERVER] IV                 : {iv.hex()}")
    print(f" [SERVER] Ciphertext         : {ciphertext.hex()}")
    print(f" [SERVER] Ciphertext length  : {len(ciphertext)} bytes "
          f"({len(ciphertext) // BLOCK_SIZE} blocks)")

    # ── Step 2: Attacker sets up the oracle ──
    # The attacker does NOT have the key. They only have the oracle.
    oracle = PaddingOracle(key)

    # ── Step 3: Attacker performs the Padding Oracle Attack ──
    print("\n" + "─" * 70)
    print(" [ATTACKER] Starting Padding Oracle Attack...")
    print(" [ATTACKER] Known: IV, Ciphertext, Oracle access")
    print(" [ATTACKER] Unknown: AES Key")
    print("─" * 70)

    import time
    start_time = time.time()
    recovered = padding_oracle_attack(iv, ciphertext, oracle)
    elapsed = time.time() - start_time

    # ── Step 4: Results ──
    print(f"\n{'='*70}")
    print(f" RESULTS")
    print(f"{'='*70}")
    print(f" Recovered plaintext : {recovered.decode()}")
    print(f" Original  plaintext : {secret_message.decode()}")
    print(f" Match               : {'✅ YES' if recovered == secret_message else '❌ NO'}")
    print(f" Oracle queries used : {oracle.query_count}")
    print(f" Execution time      : {elapsed:.4f} seconds")
    print(f"{'='*70}")

    # ── Step 5: Analysis ──
    num_blocks = len(ciphertext) // BLOCK_SIZE
    print(f"\n{'='*70}")
    print(f" ANALYSIS")
    print(f"{'='*70}")
    print(f" Ciphertext blocks          : {num_blocks}")
    print(f" Total oracle queries       : {oracle.query_count}")
    print(f" Theoretical worst-case     : {num_blocks * BLOCK_SIZE * 256} "
          f"({num_blocks} blocks × 16 bytes × 256 guesses)")
    print(f" Theoretical average-case   : {num_blocks * BLOCK_SIZE * 128} "
          f"({num_blocks} blocks × 16 bytes × 128 avg guesses)")
    print(f" Actual queries             : {oracle.query_count}")
    print()
    print(" WHY MODIFYING C_{i-1} AFFECTS P_i:")
    print("   In CBC decryption: P_i = D_K(C_i) ⊕ C_{i-1}")
    print("   The intermediate value I_i = D_K(C_i) depends only on C_i and the key.")
    print("   But P_i = I_i ⊕ C_{i-1}, so changing C_{i-1} directly changes P_i.")
    print("   By choosing C'_{i-1} carefully, the attacker controls what P_i becomes,")
    print("   and the oracle reveals whether the result has valid padding.")
    print(f"{'='*70}")

    # ── Step 6: Prevention ──
    print(f"\n{'='*70}")
    print(f" SECURITY RECOMMENDATIONS — Preventing Padding Oracle Attacks")
    print(f"{'='*70}")
    print("""
 1. USE AUTHENTICATED ENCRYPTION (AE / AEAD):
    - Use AES-GCM, ChaCha20-Poly1305, or AES-CCM instead of plain AES-CBC.
    - These modes combine encryption with a Message Authentication Code (MAC),
      so any tampering with the ciphertext is detected BEFORE decryption.

 2. ENCRYPT-THEN-MAC:
    - If you must use CBC, apply HMAC over the (IV || ciphertext) AFTER
      encryption. Verify the MAC BEFORE attempting decryption.
    - This prevents the attacker from submitting modified ciphertext.

 3. CONSTANT-TIME COMPARISON:
    - Never reveal timing differences between valid and invalid padding.
    - Use constant-time comparison functions (e.g., hmac.compare_digest).

 4. UNIFORM ERROR MESSAGES:
    - Do not distinguish between "bad padding" and "bad MAC" errors.
    - Return a single generic error for any decryption failure.

 5. RATE LIMITING AND MONITORING:
    - A padding oracle attack requires many queries (thousands).
    - Rate-limit decryption attempts and alert on anomalous patterns.

 6. USE TLS 1.3:
    - TLS 1.3 removed CBC cipher suites entirely, eliminating this class
      of vulnerability at the protocol level.
""")
    print(f"{'='*70}")


if __name__ == "__main__":
    main()
