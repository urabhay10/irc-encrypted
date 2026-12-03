"""Qiskit statevector simulations: why Shor breaks RSA/DH but not (M)LWE, the problem behind ML-KEM-768.

Part 1  Shor order-finding factors N=15 and recovers a toy RSA private key.
Part 2  The SAME Shor/HSP period-finding circuit applied to LWE  b = A*s + e (mod q):
          e = 0  -> the function has hidden period (s, 1); Fourier sampling recovers s.
          e != 0 -> the period is destroyed; the samples carry no information about s.
Toy sizes only (q = 8, n = 1). Real ML-KEM-768: n = 3*256 = 768, q = 3329.
"""
import json, math, sys
from collections import Counter
from fractions import Fraction
from pathlib import Path

import numpy as np
from qiskit import QuantumCircuit, QuantumRegister
from qiskit.circuit.library import QFTGate
from qiskit.quantum_info import Statevector

SEED = 72
OUT = Path(__file__).resolve().parent
rng = np.random.default_rng(SEED)


def bar(p, width=40):
    return "#" * round(p * width)


def sample(qc, qargs, shots):
    sv = Statevector(qc); sv.seed(SEED)
    return sv.sample_counts(shots, qargs=qargs), sv


# ------------------------------------------------------------------ Part 1: Shor, N = 15
def c_amod15(a, power):
    """Controlled multiplication by a^power mod 15 on 4 work qubits (standard permutation construction)."""
    U = QuantumCircuit(4)
    for _ in range(power):
        if a in (2, 13): U.swap(2, 3); U.swap(1, 2); U.swap(0, 1)
        if a in (7, 8):  U.swap(0, 1); U.swap(1, 2); U.swap(2, 3)
        if a in (4, 11): U.swap(1, 3); U.swap(0, 2)
        if a in (7, 11, 13):
            for q in range(4): U.x(q)
    return U.to_gate(label=f"{a}^{power} mod 15").control()


def shor_15(a=7, t=8, shots=2048):
    qc = QuantumCircuit(t + 4)
    qc.h(range(t)); qc.x(t)                                  # work register = |1>
    for j in range(t):
        qc.append(c_amod15(a, 2**j), [j] + list(range(t, t + 4)))
    qc.append(QFTGate(t).inverse(), range(t))
    counts, _ = sample(qc, list(range(t)), shots)
    rows, factors = [], set()
    for bits, c in sorted(counts.items(), key=lambda kv: -kv[1]):
        phase = int(bits, 2) / 2**t
        r = Fraction(phase).limit_denominator(15).denominator
        f = []
        if r % 2 == 0 and pow(a, r, 15) == 1:
            x = pow(a, r // 2, 15)
            f = sorted({math.gcd(x - 1, 15), math.gcd(x + 1, 15)} - {1, 15})
            factors.update(f)
        rows.append({"measured": int(bits, 2), "phase": phase, "r_guess": r, "count": c, "factors": f})
    p, q = sorted(factors)
    e = 3; d = pow(e, -1, (p - 1) * (q - 1))                  # attacker rebuilds private key
    m = 7; ct = pow(m, e, 15)
    return {"a": a, "counting_qubits": t, "shots": shots, "peaks": rows,
            "factors": [p, q], "rsa_toy": {"N": 15, "e": e, "recovered_d": d,
                                           "ciphertext": ct, "decrypted": pow(ct, d, 15), "plaintext": m}}


# ------------------------------------------------------------------ Part 2: Shor-style HSP on LWE
Q_BITS = 3; Q = 2**Q_BITS                                     # toy modulus q = 8


def add_const(qc, ctrl, reg, c):
    """Controlled |x> -> |x + c mod q>, applied while reg is in the Fourier basis (Draper adder)."""
    for k, qb in enumerate(reg):
        ang = 2 * math.pi * (c * 2**k % Q) / Q
        if ang: qc.cp(ang, ctrl, qb)


def lwe_hsp_circuit(A, b):
    """Oracle F(z, t) = A*z - t*b (mod q), then QFT on (z, t): Shor's discrete-log circuit shape.
    If b = A*s exactly, F(z + s, t + 1) = F(z, t): hidden period (s, 1) and every sample y obeys
    y_z*s + y_t = 0 (mod q). With b = A*s + e, F(z + s, t + 1) = F(z, t) - e, so the period is gone."""
    z, t = QuantumRegister(Q_BITS, "z"), QuantumRegister(Q_BITS, "t")
    outs = [QuantumRegister(Q_BITS, f"o{i}") for i in range(len(A))]
    qc = QuantumCircuit(z, t, *outs)
    qc.h(z); qc.h(t)
    for o, a_i, b_i in zip(outs, A, b):
        qc.append(QFTGate(Q_BITS), o)
        for j in range(Q_BITS):
            add_const(qc, z[j], o, a_i * 2**j)
            add_const(qc, t[j], o, -b_i * 2**j)
        qc.append(QFTGate(Q_BITS).inverse(), o)
    qc.append(QFTGate(Q_BITS), z); qc.append(QFTGate(Q_BITS), t)
    return qc


def recover_secret(counts):
    """Each sample with odd y_z (invertible mod 8) gives the candidate s = -y_t / y_z (mod q)."""
    votes = Counter()
    for bits, c in counts.items():
        v = int(bits, 2); yz, yt = v & (Q - 1), v >> Q_BITS          # qiskit is little-endian
        if yz % 2: votes[(-yt * pow(yz, -1, Q)) % Q] += c
    return votes


def lwe_trial(s, e, A, shots):
    b = [(a * s + ei) % Q for a, ei in zip(A, e)]
    qc = lwe_hsp_circuit(A, b)
    counts, _ = sample(qc, list(range(2 * Q_BITS)), shots)
    votes = recover_secret(counts)
    total = sum(votes.values())
    consistent = sum(c for bits, c in counts.items()
                     if ((int(bits, 2) & (Q - 1)) * s + (int(bits, 2) >> Q_BITS)) % Q == 0) / shots
    guess = votes.most_common(1)[0][0] if votes else None
    return {"s": s, "e": list(e), "A": list(A), "b": b, "qubits": qc.num_qubits,
            "distinct_outcomes": len(counts), "frac_samples_consistent_with_s": round(consistent, 4),
            "P(candidate == s)": round(votes[s] / total, 4) if total else 0.0,
            "majority_guess": guess, "recovered": guess == s,
            "candidate_dist": {int(k): round(float(v / total), 3) for k, v in sorted(votes.items())}}


def lwe_experiments(shots=2048):
    A = [3, 5]                                                    # odd -> A is injective mod 8
    noise_free = [lwe_trial(s, [0, 0], A, shots) for s in range(Q)]
    noisy = []
    for s in range(Q):
        e = rng.choice([-1, 1], size=2)                           # small error, like ML-KEM's CBD(eta)
        noisy.append(lwe_trial(s, [int(x) for x in e], A, shots))
    return {"q": Q, "n": 1, "m": 2, "A": A, "noise_free": noise_free, "noisy": noisy}


# ------------------------------------------------------------------ Part 3: ML-KEM's own error distribution
def cbd(eta, size):
    """Centered binomial distribution CBD_eta, as used by ML-KEM (eta = 2 -> values -2..2)."""
    return (rng.integers(0, 2, (size, eta)).sum(1) - rng.integers(0, 2, (size, eta)).sum(1)).tolist()


def mlkem_noise_experiment(trials=24, shots=1024):
    A = [3, 5]; rows = []
    for _ in range(trials):
        s = int(rng.integers(0, Q)); e = cbd(2, 2)
        rows.append(lwe_trial(s, e, A, shots))
    zero = [r for r in rows if r["e"] == [0, 0]]
    nonzero = [r for r in rows if r["e"] != [0, 0]]
    return {"eta": 2, "trials": trials, "rows": rows,
            "recovered_total": sum(r["recovered"] for r in rows),
            "e_all_zero": len(zero), "recovered_when_e_zero": sum(r["recovered"] for r in zero),
            "e_nonzero": len(nonzero), "recovered_when_e_nonzero": sum(r["recovered"] for r in nonzero),
            "P(e=0) per coefficient": 6 / 16,
            "log10 P(all 768 error coeffs = 0) for ML-KEM-768": 768 * math.log10(6 / 16)}


# ------------------------------------------------------------------ Part 4: Grover, the quantum attack that applies to AES
def grover_keysearch(nbits=4, key=0b1011, shots=2048):
    """Toy key search: oracle marks the key that maps a known plaintext to the known ciphertext."""
    rows = []
    for it in range(0, 5):
        qc = QuantumCircuit(nbits); qc.h(range(nbits))
        for _ in range(it):
            for b in range(nbits):                                  # oracle: phase-flip |key>
                if not (key >> b) & 1: qc.x(b)
            qc.h(nbits - 1); qc.mcx(list(range(nbits - 1)), nbits - 1); qc.h(nbits - 1)
            for b in range(nbits):
                if not (key >> b) & 1: qc.x(b)
            qc.h(range(nbits)); qc.x(range(nbits))                 # diffusion about the mean
            qc.h(nbits - 1); qc.mcx(list(range(nbits - 1)), nbits - 1); qc.h(nbits - 1)
            qc.x(range(nbits)); qc.h(range(nbits))
        sv = Statevector(qc)
        rows.append({"iterations": it, "P(key)": round(float(abs(sv.data[key]) ** 2), 4)})
    best = max(rows, key=lambda r: r["P(key)"])
    return {"key_bits": nbits, "search_space": 2 ** nbits, "classical_expected_tries": 2 ** (nbits - 1),
            "optimal_iterations_pi/4*sqrt(N)": math.floor(math.pi / 4 * math.sqrt(2 ** nbits)),
            "rows": rows, "best": best,
            "AES-256 Grover iterations ~2^128 (sequential)": True}


# ------------------------------------------------------------------ report
def main():
    log = []
    say = lambda *a: (print(*a), log.append(" ".join(map(str, a))))
    say("=" * 72); say("PART 1  Shor order-finding, N = 15, a = 7  (12 qubits, statevector)"); say("=" * 72)
    r1 = shor_15()
    for row in r1["peaks"]:
        say(f"  y={row['measured']:3d}  phase={row['phase']:.3f}  r={row['r_guess']}  "
            f"{row['count']:4d} {bar(row['count'] / r1['shots'])}  factors={row['factors']}")
    k = r1["rsa_toy"]
    say(f"  -> 15 = {r1['factors'][0]} x {r1['factors'][1]}; private key d={k['recovered_d']}; "
        f"ciphertext {k['ciphertext']} decrypts to {k['decrypted']} (plaintext {k['plaintext']})  RSA BROKEN")

    say(""); say("=" * 72)
    say("PART 2  Same Shor/HSP circuit on LWE  b = A*s + e  (mod 8), 12 qubits"); say("=" * 72)
    r2 = lwe_experiments()
    for label, rows in (("e = 0  (noise-free, linear algebra / DLP-like)", r2["noise_free"]),
                        ("e != 0 (Learning With Errors, the ML-KEM case)", r2["noisy"])):
        ok = sum(r["recovered"] for r in rows)
        avg_p = np.mean([r["P(candidate == s)"] for r in rows])
        avg_c = np.mean([r["frac_samples_consistent_with_s"] for r in rows])
        say(f"\n  {label}")
        for r in rows:
            say(f"    s={r['s']} e={r['e']!s:8} b={r['b']!s:8} guess={r['majority_guess']} "
                f"{'OK ' if r['recovered'] else 'FAIL'}  P(s)={r['P(candidate == s)']:.3f} "
                f"{bar(r['P(candidate == s)'], 25)}")
        say(f"    secrets recovered: {ok}/{len(rows)}   mean P(candidate==s)={avg_p:.3f}   "
            f"samples obeying y_z*s+y_t=0: {avg_c:.3f}   (random guess = {1 / Q:.3f})")
    ex = r2["noisy"][0]
    say(f"\n  candidate distribution, noisy s={ex['s']}: {ex['candidate_dist']}")

    say(""); say("=" * 72)
    say("PART 3  Same attack, errors drawn from ML-KEM's CBD(eta=2), 24 random trials"); say("=" * 72)
    r3 = mlkem_noise_experiment()
    for r in r3["rows"]:
        say(f"    s={r['s']} e={r['e']!s:8} guess={r['majority_guess']} {'OK ' if r['recovered'] else 'FAIL'}")
    say(f"    recovered {r3['recovered_total']}/{r3['trials']}; e=[0,0] in {r3['e_all_zero']} trials "
        f"(recovered {r3['recovered_when_e_zero']}); e!=0 in {r3['e_nonzero']} trials (recovered {r3['recovered_when_e_nonzero']})")
    say(f"    ML-KEM-768 has 768 error coefficients: P(all zero) = 10^{r3['log10 P(all 768 error coeffs = 0) for ML-KEM-768']:.0f}")

    say(""); say("=" * 72)
    say("PART 4  Grover key search (the quantum attack on AES), 4-bit toy key"); say("=" * 72)
    r4 = grover_keysearch()
    for r in r4["rows"]:
        say(f"    iterations={r['iterations']}  P(correct key)={r['P(key)']:.4f} {bar(r['P(key)'], 25)}")
    say(f"    optimum {r4['optimal_iterations_pi/4*sqrt(N)']} iterations vs {r4['classical_expected_tries']} expected classical tries: "
        f"quadratic speed-up only -> AES-256 keeps ~128-bit strength")

    result = {"shor_15": r1, "lwe": r2, "lwe_mlkem_cbd": r3, "grover_aes_toy": r4}
    (OUT / "results.json").write_text(json.dumps(result, indent=2, default=int))
    (OUT / "output.txt").write_text("\n".join(log) + "\n")
    nf_ok = all(r["recovered"] for r in r2["noise_free"])
    noisy_p = np.mean([r["P(candidate == s)"] for r in r2["noisy"]])
    assert r1["factors"] == [3, 5] and k["decrypted"] == k["plaintext"], "Shor failed"
    assert nf_ok, "noise-free LWE should be solved by period finding"
    say(f"\nCHECKS: Shor factors 15 [ok]; noise-free secret recovered 8/8 [ok]; "
        f"noisy mean P(s)={noisy_p:.3f} vs 1/8 chance")


if __name__ == "__main__":
    sys.exit(main())
