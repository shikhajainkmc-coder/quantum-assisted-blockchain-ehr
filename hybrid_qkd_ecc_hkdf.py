#!/usr/bin/env python3
"""
Option A: Central KMS / healthcare-institution hybrid QKD-ECDH-HKDF experiment.

Architecture:
  - A trusted KMS and a healthcare institution share one 256-bit BB84-derived
    QKD master secret (loaded from qkd_master_secret.hex).
  - For each stakeholder, the institution and stakeholder perform a separate
    P-256 ECDH agreement, producing K_ECC_i.
  - The KMS derives a stakeholder-specific QKD contribution:
        K_QKD_i = HKDF(K_QKD_master, ..., info="QKD-contribution|stakeholder_i")
  - The KMS/institution securely delivers K_QKD_i by wrapping it with AES-256-GCM.
    The wrapping key is independently derived from K_ECC_i using HKDF and a
    distinct context label.
  - The stakeholder unwraps K_QKD_i and derives:
        IKM_i = K_QKD_i || K_ECC_i
        K_session_i = HKDF-SHA256(IKM_i, ..., info_i)

This is a prototype experiment. It does not implement certificate/signature
authentication, revocation, key confirmation, network transport, QKD link
protocol details, blockchain/IPFS, or EHR transactions. Those are outside
the measured scope and must be specified separately for a deployable protocol.

The script never prints or stores the secret values. It stores timing and
validation metadata in results/hybrid_qkd_ecc_hkdf_optionA.csv.
"""

import argparse
import csv
import os
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


CURVE = ec.SECP256R1()
KEY_BYTES = 32
DEFAULT_COUNTS = [250, 500, 750, 1000, 1250, 1500, 1750, 2000, 2250, 2500]


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_BYTES) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def load_qkd_master_secret(path: Path) -> bytes:
    if not path.is_file():
        raise FileNotFoundError(
            f"Missing {path}. Run the corrected Stage 4 script first to export "
            "the 256-bit QKD master secret."
        )

    value = path.read_text(encoding="ascii").strip()
    if value.endswith(r"\n"):
        value = value[:-2]
    value = value.removeprefix("0x").replace(" ", "")

    if len(value) != 64:
        raise ValueError(
            f"{path} must contain exactly 64 hexadecimal characters; "
            f"found {len(value)}."
        )

    try:
        secret = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{path} does not contain valid hexadecimal.") from exc

    if len(secret) != KEY_BYTES:
        raise ValueError("QKD master secret must be exactly 256 bits.")
    return secret


def ecdh_pair() -> tuple[bytes, bytes, float]:
    """Simulate one authenticated-in-principle endpoint pair's ECDH calculation.

    Authentication itself (certificates/signatures/trust validation) is not
    implemented or included in this timing.
    """
    start = time.perf_counter()

    institution_private = ec.generate_private_key(CURVE)
    stakeholder_private = ec.generate_private_key(CURVE)

    institution_public = institution_private.public_key()
    stakeholder_public = stakeholder_private.public_key()

    institution_secret = institution_private.exchange(
        ec.ECDH(), stakeholder_public
    )
    stakeholder_secret = stakeholder_private.exchange(
        ec.ECDH(), institution_public
    )

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if institution_secret != stakeholder_secret:
        raise RuntimeError("ECDH endpoint shared secrets do not match.")

    return institution_secret, stakeholder_secret, elapsed_ms


def run_one_stakeholder(
    qkd_master: bytes,
    stakeholder_id: int,
    run_id: str,
) -> dict:
    """Execute one stakeholder's ECDH, QKD-contribution delivery and key derivation."""
    sid = f"stakeholder-{stakeholder_id}".encode("utf-8")
    transcript_context = (
        b"EHR-HYBRID-v1|KMS|healthcare-institution|"
        + sid
        + b"|"
        + run_id.encode("ascii")
    )

    # 1. Stakeholder-specific ECDH shared secret.
    institution_ecc_secret, stakeholder_ecc_secret, ecdh_ms = ecdh_pair()

    # 2. KMS/institution derives a stakeholder-specific QKD contribution
    # from the single QKD master secret.
    qkd_contribution_salt = os.urandom(32)
    qkd_contribution_start = time.perf_counter()
    qkd_contribution = hkdf_sha256(
        qkd_master,
        qkd_contribution_salt,
        b"EHR-QKD-CONTRIBUTION-v1|" + transcript_context,
    )
    qkd_contribution_hkdf_ms = (
        time.perf_counter() - qkd_contribution_start
    ) * 1000.0

    # 3. Each endpoint independently derives the QKD-contribution wrapping key
    # from its own ECDH result, using a separate HKDF context label.
    wrap_salt = os.urandom(32)
    wrap_info = b"EHR-QKD-CONTRIBUTION-WRAP-v1|" + transcript_context

    wrap_key_start = time.perf_counter()
    institution_wrap_key = hkdf_sha256(
        institution_ecc_secret, wrap_salt, wrap_info
    )
    stakeholder_wrap_key = hkdf_sha256(
        stakeholder_ecc_secret, wrap_salt, wrap_info
    )
    wrap_key_derivation_ms = (
        time.perf_counter() - wrap_key_start
    ) * 1000.0

    if institution_wrap_key != stakeholder_wrap_key:
        raise RuntimeError(
            f"Stakeholder {stakeholder_id}: wrapping keys do not match."
        )

    # 4. Institution wraps the stakeholder-specific QKD contribution.
    nonce = os.urandom(12)
    aad = transcript_context + qkd_contribution_salt + wrap_salt

    wrap_start = time.perf_counter()
    ciphertext = AESGCM(institution_wrap_key).encrypt(
        nonce, qkd_contribution, aad
    )
    wrapped_ms = (time.perf_counter() - wrap_start) * 1000.0

    # 5. Stakeholder independently unwraps it with its ECDH-derived key.
    unwrap_start = time.perf_counter()
    recovered_qkd_contribution = AESGCM(stakeholder_wrap_key).decrypt(
        nonce, ciphertext, aad
    )
    unwrapped_ms = (time.perf_counter() - unwrap_start) * 1000.0

    if recovered_qkd_contribution != qkd_contribution:
        raise RuntimeError(
            f"Stakeholder {stakeholder_id}: QKD contribution delivery failed."
        )

    # 6. Both endpoints can now derive the same hybrid session key.
    institution_hybrid_ikm = qkd_contribution + institution_ecc_secret
    stakeholder_hybrid_ikm = recovered_qkd_contribution + stakeholder_ecc_secret
    session_salt = os.urandom(32)
    session_info = b"EHR-SESSION-KEY-v1|" + transcript_context

    session_start = time.perf_counter()
    session_key_institution = hkdf_sha256(
        institution_hybrid_ikm, session_salt, session_info
    )
    session_key_stakeholder = hkdf_sha256(
        stakeholder_hybrid_ikm, session_salt, session_info
    )
    session_hkdf_ms = (time.perf_counter() - session_start) * 1000.0

    matched_session_keys = session_key_institution == session_key_stakeholder
    if not matched_session_keys:
        raise RuntimeError(
            f"Stakeholder {stakeholder_id}: derived session keys do not match."
        )

    return {
        "stakeholder_id": stakeholder_id,
        "ecdh_ms": ecdh_ms,
        "qkd_contribution_hkdf_ms": qkd_contribution_hkdf_ms,
        "wrap_key_derivation_ms": wrap_key_derivation_ms,
        "qkd_wrap_ms": wrapped_ms,
        "qkd_unwrap_ms": unwrapped_ms,
        "session_hkdf_ms": session_hkdf_ms,
        "hybrid_ikm_bits": len(institution_hybrid_ikm) * 8,
        "qkd_contribution_bits": len(recovered_qkd_contribution) * 8,
        "ecc_secret_bits": len(institution_ecc_secret) * 8,
        "session_key_bits": len(session_key_institution) * 8,
        "qkd_delivery_valid": True,
        "endpoint_session_keys_match": matched_session_keys,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Stakeholder-specific hybrid QKD-ECDH-HKDF experiment (Option A)."
    )
    parser.add_argument(
        "--qkd-file",
        default="qkd_master_secret.hex",
        help="256-bit QKD master secret exported by Stage 4.",
    )
    parser.add_argument(
        "--counts",
        default=",".join(map(str, DEFAULT_COUNTS)),
        help="Comma-separated stakeholder counts.",
    )
    parser.add_argument(
        "--output",
        default="results/hybrid_qkd_ecc_hkdf_optionA.csv",
        help="CSV output path.",
    )
    args = parser.parse_args()

    counts = [int(v.strip()) for v in args.counts.split(",") if v.strip()]
    if not counts or any(n <= 0 for n in counts):
        parser.error("All stakeholder counts must be positive integers.")

    qkd_master = load_qkd_master_secret(Path(args.qkd_file))
    run_id = uuid.uuid4().hex
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    print("OPTION A: CENTRAL KMS / HEALTHCARE INSTITUTION HYBRID EXPERIMENT")
    print("QKD master-secret length (bits):", len(qkd_master) * 8)
    print("QKD establishment: one previously completed BB84 run")
    print("Stakeholder model: one independent ECDH agreement per stakeholder")
    print("QKD contribution delivery: stakeholder-specific HKDF + AES-256-GCM wrap")
    print("Session derivation: HKDF-SHA256 over K_QKD_i || K_ECC_i")
    print("Secret values: not displayed")
    print()
    print(
        "stakeholders,total_ecdh_ms,mean_ecdh_ms,total_qkd_contribution_hkdf_ms,"
        "total_wrap_key_derivation_ms,total_qkd_wrap_ms,"
        "total_qkd_unwrap_ms,total_session_hkdf_ms,total_measured_ms,"
        "all_qkd_deliveries_valid,all_endpoint_keys_match,all_session_keys_256_bits"
    )

    csv_rows = []

    for count in counts:
        run_start = time.perf_counter()
        details = []
        for stakeholder_id in range(1, count + 1):
            details.append(run_one_stakeholder(qkd_master, stakeholder_id, run_id))
        total_measured_ms = (time.perf_counter() - run_start) * 1000.0

        total_ecdh_ms = sum(row["ecdh_ms"] for row in details)
        total_qkd_contribution_hkdf_ms = sum(
            row["qkd_contribution_hkdf_ms"] for row in details
        )
        total_wrap_key_derivation_ms = sum(
            row["wrap_key_derivation_ms"] for row in details
        )
        total_wrap_ms = sum(row["qkd_wrap_ms"] for row in details)
        total_unwrap_ms = sum(row["qkd_unwrap_ms"] for row in details)
        total_session_hkdf_ms = sum(row["session_hkdf_ms"] for row in details)

        all_deliveries_valid = all(row["qkd_delivery_valid"] for row in details)
        all_keys_match = all(row["endpoint_session_keys_match"] for row in details)
        all_256_bits = all(row["session_key_bits"] == 256 for row in details)

        result = {
            "stakeholders": count,
            "total_ecdh_ms": round(total_ecdh_ms, 6),
            "mean_ecdh_ms": round(total_ecdh_ms / count, 6),
            "total_qkd_contribution_hkdf_ms": round(
                total_qkd_contribution_hkdf_ms, 6
            ),
            "total_wrap_key_derivation_ms": round(
                total_wrap_key_derivation_ms, 6
            ),
            "total_qkd_wrap_ms": round(total_wrap_ms, 6),
            "total_qkd_unwrap_ms": round(total_unwrap_ms, 6),
            "total_session_hkdf_ms": round(total_session_hkdf_ms, 6),
            "total_measured_ms": round(total_measured_ms, 6),
            "all_qkd_deliveries_valid": all_deliveries_valid,
            "all_endpoint_keys_match": all_keys_match,
            "all_session_keys_256_bits": all_256_bits,
        }
        csv_rows.append(result)

        print(
            f'{count},{result["total_ecdh_ms"]:.6f},'
            f'{result["mean_ecdh_ms"]:.6f},'
            f'{result["total_qkd_contribution_hkdf_ms"]:.6f},'
            f'{result["total_wrap_key_derivation_ms"]:.6f},'
            f'{result["total_qkd_wrap_ms"]:.6f},'
            f'{result["total_qkd_unwrap_ms"]:.6f},'
            f'{result["total_session_hkdf_ms"]:.6f},'
            f'{result["total_measured_ms"]:.6f},'
            f'{all_deliveries_valid},{all_keys_match},{all_256_bits}'
        )

        if not (all_deliveries_valid and all_keys_match and all_256_bits):
            raise RuntimeError(f"Validation failed at stakeholder count {count}.")

    fieldnames = list(csv_rows[0].keys())
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(csv_rows)

    print()
    print(f"Saved experiment results to: {output_path}")
    print(
        "Scope: measured ECDH agreements, per-stakeholder QKD contribution "
        "derivation/delivery, and session HKDF. BB84 execution, certificate/"
        "signature authentication, revocation, network latency, blockchain, "
        "IPFS and EHR processing are excluded."
    )
    print(
        "Security note: this prototype models secure QKD-contribution delivery "
        "using ECDH-derived AES-GCM wrapping. A deployable system still requires "
        "authenticated public-key exchange, endpoint identity validation, "
        "key confirmation, access control, revocation and a documented threat model."
    )


if __name__ == "__main__":
    main()
