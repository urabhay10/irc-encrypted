"""Long-run extension of shor_vs_lwe.py (same circuits, more trials, larger toy moduli, more noise models).

usage: extended.py <part> <budget_seconds> <out.json>
  shor     Shor order finding for N=15 with every valid base a (repeated with fresh seeds)
  lwe:QB:M HSP attack on LWE with q = 2**QB, M samples (rows of A), all noise models, time-budgeted
  grover   Grover key search, key sizes 2..14 bits, success vs iterations (scaling exponent)
Reports recovery rate vs chance (1/q) and the empirical mutual information I(s; guess) in bits.
"""
import json, math, sys, time
from collections import Counter

import numpy as np
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector

import shor_vs_lwe as base


def mutual_info(pairs, q):
    joint = Counter(pairs); n = len(pairs)
    ps = Counter(s for s, _ in pairs); pg = Counter(g for _, g in pairs)
    return sum(c / n * math.log2((c / n) / (ps[s] / n * pg[g] / n)) for (s, g), c in joint.items())


def mi_null(pairs, q, rng, k=50):
    """MI of the same guesses after shuffling s: the estimator's bias floor for this sample size."""
    if len(pairs) < 2: return None
    ss = [a for a, _ in pairs]; gs = [b for _, b in pairs]
    return float(np.mean([mutual_info(list(zip(rng.permutation(ss).tolist(), gs)), q) for _ in range(k)]))


def part_shor(budget):
    rows, t0, rep = [], time.time(), 0
    while time.time() - t0 < budget:
        for a in (2, 4, 7, 8, 11, 13):
            base.SEED = 72 + rep
            try:
                r = base.shor_15(a=a, shots=1024)
                ok = r["factors"] == [3, 5]
            except Exception as e:                       # e.g. a=4/11: order 2 -> may not give both factors
                r, ok = {"error": str(e)}, False
            useful = sum(p["count"] for p in r.get("peaks", []) if p["factors"]) / 1024 if "peaks" in r else 0
            rows.append({"a": a, "rep": rep, "factored": ok, "frac_shots_giving_factor": round(useful, 4)})
        rep += 1
    by_a = {a: {"runs": sum(1 for r in rows if r["a"] == a), "factored": sum(r["factored"] for r in rows if r["a"] == a),
                "mean_frac_shots_giving_factor": float(np.mean([r["frac_shots_giving_factor"] for r in rows if r["a"] == a]))}
            for a in (2, 4, 7, 8, 11, 13)}
    return {"N": 15, "repetitions": rep, "by_base": by_a}


NOISE = {
    "none": lambda rng, m: [0] * m,
    "single_pm1": lambda rng, m: [int(rng.choice([-1, 1])) if i == 0 else 0 for i in range(m)],
    "uniform_pm1": lambda rng, m: [int(x) for x in rng.choice([-1, 1], size=m)],
    "cbd_eta2(ML-KEM-768/1024)": lambda rng, m: [int(x) for x in (rng.integers(0, 2, (m, 2)).sum(1) - rng.integers(0, 2, (m, 2)).sum(1))],
    "cbd_eta3(ML-KEM-512)": lambda rng, m: [int(x) for x in (rng.integers(0, 2, (m, 3)).sum(1) - rng.integers(0, 2, (m, 3)).sum(1))],
}


def part_lwe(qb, m, budget):
    base.Q_BITS, base.Q = qb, 2 ** qb
    q = base.Q; rng = np.random.default_rng(1000 * qb + m)
    shots = 1024
    out, per = {}, budget / len(NOISE)
    for name, gen in NOISE.items():
        t0, trials = time.time(), []
        while time.time() - t0 < per or len(trials) < 3:
            A = [int(x) * 2 + 1 for x in rng.integers(0, q // 2, m)]       # odd entries: invertible mod 2^k
            s = int(rng.integers(0, q)); e = gen(rng, m)
            base.SEED = int(rng.integers(0, 2**31))
            r = base.lwe_trial(s, e, A, shots)
            trials.append({"s": s, "e": e, "A": A, "guess": r["majority_guess"], "recovered": r["recovered"],
                           "P_s": r["P(candidate == s)"], "consistent": r["frac_samples_consistent_with_s"],
                           "e_zero": all(x == 0 for x in e)})
            if len(trials) >= 4000: break
        nz = [t for t in trials if not t["e_zero"]]
        pairs = [(t["s"], t["guess"]) for t in nz] if nz else []
        out[name] = {"trials": len(trials), "qubits": 2 * qb + m * qb, "recovered": sum(t["recovered"] for t in trials),
                     "rate": sum(t["recovered"] for t in trials) / len(trials),
                     "trials_e_nonzero": len(nz), "recovered_e_nonzero": sum(t["recovered"] for t in nz),
                     "rate_e_nonzero": (sum(t["recovered"] for t in nz) / len(nz)) if nz else None,
                     "chance": 1 / q, "mean_P_s": float(np.mean([t["P_s"] for t in trials])),
                     "MI_bits_e_nonzero": mutual_info(pairs, q) if len(pairs) > 1 else None,
                     "MI_bits_all": mutual_info([(t["s"], t["guess"]) for t in trials], q),
                     "max_MI_bits": math.log2(q),
                     "MI_null_shuffled_mean": mi_null([(t["s"], t["guess"]) for t in trials], q, rng),
                     "offset_hist_guess_minus_s_e_nonzero": dict(sorted(Counter(int((t["guess"] - t["s"]) % q) for t in nz if t["guess"] is not None).items())),
                     "guess_hist_e_nonzero": dict(Counter(int(t["guess"]) if t["guess"] is not None else -1 for t in nz))}
        print(f"lwe q={q} m={m} {name}: {out[name]['recovered']}/{out[name]['trials']} "
              f"(e!=0: {out[name]['recovered_e_nonzero']}/{len(nz)}) chance={1/q:.3f} MI={out[name]['MI_bits_all']:.3f}", flush=True)
    return {"q": q, "m": m, "shots": shots, "noise_models": out}


def part_grover(budget):
    rows, t0 = [], time.time()
    for n in range(2, 15):
        if time.time() - t0 > budget: break
        key = (0b10110110110110 >> (14 - n)) & ((1 << n) - 1) or 1
        opt = max(1, math.floor(math.pi / 4 * math.sqrt(2 ** n)))
        best = (0, 0.0); curve = []
        for it in sorted({0, 1, max(1, opt // 2), opt, opt + 1, 2 * opt}):
            qc = QuantumCircuit(n); qc.h(range(n))
            for _ in range(it):
                for b in range(n):
                    if not (key >> b) & 1: qc.x(b)
                qc.h(n - 1); qc.mcx(list(range(n - 1)), n - 1); qc.h(n - 1)
                for b in range(n):
                    if not (key >> b) & 1: qc.x(b)
                qc.h(range(n)); qc.x(range(n)); qc.h(n - 1); qc.mcx(list(range(n - 1)), n - 1); qc.h(n - 1); qc.x(range(n)); qc.h(range(n))
            p = float(abs(Statevector(qc).data[key]) ** 2); curve.append({"iterations": it, "P": round(p, 5)})
            if p > best[1]: best = (it, p)
        rows.append({"key_bits": n, "N": 2 ** n, "classical_expected_tries": 2 ** (n - 1), "optimal_iterations": opt,
                     "best_iterations": best[0], "P_success": round(best[1], 5), "curve": curve})
        print(f"grover n={n}: best {best[0]} iterations P={best[1]:.4f} vs {2**(n-1)} classical", flush=True)
    xs = np.log2([r["N"] for r in rows if r["key_bits"] >= 4]); ys = np.log2([r["best_iterations"] for r in rows if r["key_bits"] >= 4])
    slope = float(np.polyfit(xs, ys, 1)[0])
    return {"rows": rows, "fitted_exponent_iterations_vs_N": slope, "theory": 0.5}


if __name__ == "__main__":
    part, budget, out = sys.argv[1], float(sys.argv[2]), sys.argv[3]
    t0 = time.time()
    if part == "shor": res = part_shor(budget)
    elif part == "grover": res = part_grover(budget)
    elif part.startswith("lwe:"):
        _, qb, m = part.split(":"); res = part_lwe(int(qb), int(m), budget)
    res["wall_s"] = round(time.time() - t0, 1)
    open(out, "w").write(json.dumps(res, indent=1, default=int))
