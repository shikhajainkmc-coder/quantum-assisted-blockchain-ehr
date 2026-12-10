"""
Idealized BB84 circuit simulation using Qiskit Aer.
Research prototype only: not a physical QKD implementation or finite-key proof.
"""
import argparse
import hashlib
import random
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator


def bits_to_bytes(s):
    if not s:
        return b""
    s += "0" * ((8 - len(s) % 8) % 8)
    return int(s, 2).to_bytes(len(s) // 8, "big")


def run_bb84(n_qubits=8192, sample_fraction=0.20, qber_threshold=0.0, seed=7):
    if n_qubits < 256:
        raise ValueError("Use at least 256 qubits.")
    rng = random.Random(seed)
    alice_bits = [rng.randrange(2) for _ in range(n_qubits)]
    alice_bases = [rng.randrange(2) for _ in range(n_qubits)]
    bob_bases = [rng.randrange(2) for _ in range(n_qubits)]

    circuits = []
    for i in range(n_qubits):
        qc = QuantumCircuit(1, 1)
        if alice_bits[i]:
            qc.x(0)
        if alice_bases[i]:
            qc.h(0)
        if bob_bases[i]:
            qc.h(0)
        qc.measure(0, 0)
        circuits.append(qc)

    backend = AerSimulator()
    compiled = transpile(circuits, backend, optimization_level=0)
    result = backend.run(compiled, shots=1, seed_simulator=seed).result()
    bob_bits = [int(result.get_counts(i).most_frequent()) for i in range(n_qubits)]

    sifted = [i for i in range(n_qubits) if alice_bases[i] == bob_bases[i]]
    sample_n = max(32, int(len(sifted) * sample_fraction))
    sample = set(rng.sample(sifted, sample_n))
    qber = sum(alice_bits[i] != bob_bits[i] for i in sample) / sample_n
    if qber > qber_threshold:
        raise RuntimeError(f"QBER {qber:.4f} exceeds threshold {qber_threshold:.4f}")

    remaining = [i for i in sifted if i not in sample]
    alice_raw = "".join(str(alice_bits[i]) for i in remaining)
    bob_raw = "".join(str(bob_bits[i]) for i in remaining)
    if alice_raw != bob_raw:
        raise RuntimeError("Sifted keys differ; discard this block.")

    # DEMO ONLY. Replace with justified reconciliation and finite-key
    # universal-hash privacy amplification for research-grade QKD.
    demo_key = hashlib.sha256(
        b"BB84-DEMO-ONLY-v1" + bits_to_bytes(alice_raw)
    ).digest()
    return {
        "qubits_sent": n_qubits,
        "sifted_bits": len(sifted),
        "qber_sample_bits": sample_n,
        "qber": qber,
        "remaining_raw_bits": len(alice_raw),
        "demo_key_256_hex": demo_key.hex(),
        "warning": "Ideal simulation; demo key is not production QKD material."
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--qubits", type=int, default=8192)
    p.add_argument("--sample-fraction", type=float, default=0.20)
    p.add_argument("--qber-threshold", type=float, default=0.0)
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    for k, v in run_bb84(a.qubits, a.sample_fraction, a.qber_threshold, a.seed).items():
        print(f"{k}: {v}")
