# Shor vs ML-KEM: Qiskit simulation

`shor_vs_lwe.py` runs the same quantum period-finding machinery on two problems:

| Part | Problem | Qubits | Result |
|---|---|---|---|
| 1 | Factor N = 15 (toy RSA) with Shor order-finding, a = 7 | 12 | r = 4 → 15 = 3 × 5 → private key d recovered, ciphertext decrypted |
| 2a | LWE **without** error, b = A·s (mod 8) | 12 | secret recovered **8/8**, P(s) = 1.000 |
| 2b | LWE **with** error, b = A·s + e (mod 8), e ∈ {±1} | 12 | secret recovered **0/8**; 12.7% of samples fit y_z·s + y_t = 0 (chance is 12.5%) |

```bash
python3 -m venv --system-site-packages .venv && .venv/bin/pip install qiskit
.venv/bin/python shor_vs_lwe.py        # ~1 s, writes output.txt and results.json
```

## Why it works this way

Shor's algorithm is a hidden-subgroup (period) finder. You need a function you can evaluate
yourself that repeats with a period that encodes the secret:

- **RSA:** f(x) = aˣ mod N has period r, and r gives you the factors of N.
- **Diffie-Hellman/ECC:** f(z, t) = gᶻ·h⁻ᵗ has period (s, 1), where s is the discrete log.
- **LWE, no error:** F(z, t) = A·z − t·b. Here F(z+s, t+1) = F(z, t), so the period is (s, 1),
  and the circuit finds s exactly (Part 2a).
- **LWE with error (ML-KEM):** F(z+s, t+1) = F(z, t) − e. The period is gone. Shor's measurements
  match the true s only at chance level, and the circuit often returns a wrong "secret" s′ that
  happens to fit the noisy b (Part 2b).

ML-KEM-768 (`pqc/`) is Module-LWE with n = 3·256 = 768, q = 3329 and CBD(η=2) error. The
error term `e` is what blocks the attack.

## What this shows and what it does not

- It **demonstrates** the mechanism: Shor needs exact periodicity, and the LWE error removes it.
- It is **not a proof** that LWE is quantum-hard. Nobody has such a proof. Lattice security rests
  on the absence of any known efficient quantum algorithm, and that is why NIST standardised it as
  FIPS 203. (A 2024 preprint claiming a quantum LWE algorithm was withdrawn after a bug was found.)
- These are toy sizes (q = 8, one secret coordinate, two samples). Because q = 8 is small, the
  exact P(s) = 0 is a quirk of the toy setup. The fair statistic is "consistent samples = chance".

## Plan this supports

1. Keep ML-KEM-768 for the key exchange. RSA, DH and ECDH exchanges are what Part 1 breaks.
2. Optional hardening: hybrid X25519 + ML-KEM-768 through HKDF. This stays secure if either
   one holds up.
3. Keep AES-256-GCM. Grover's algorithm only halves the effective strength, to about 128 bits.
