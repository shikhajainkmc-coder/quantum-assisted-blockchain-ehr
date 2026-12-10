
import os
import json
import csv
import base64
import time
import requests

from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --------------------------------------------------
# 1. Experiment configuration
# --------------------------------------------------

IPFS_API = "http://127.0.0.1:5001"
RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)

CSV_FILE = RESULTS_DIR / "aes_gcm_ipfs_experiment.csv"

AAD = b"EHR|Institution=HI_001|Version=1"

# Synthetic EHR record only. Do not use real patient data.
ehr_record = {
    "patient_id": "SYNTHETIC_PATIENT_001",
    "record_type": "Electronic Health Record",
    "institution": "HI_001",
    "date": "2026-11-17",
    "diagnosis": "Sample diagnosis for research testing",
    "treatment": "Sample treatment information",
    "notes": "Synthetic data created for AES-GCM and IPFS testing"
}

plaintext = json.dumps(ehr_record, sort_keys=True).encode("utf-8")


# --------------------------------------------------
# 2. Generate AES-256 key and encrypt the EHR
# --------------------------------------------------

aes_key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(aes_key)

# A fresh, random 96-bit nonce for this encryption.
nonce = os.urandom(12)

start = time.perf_counter()
ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext, AAD)
encryption_time_ms = (time.perf_counter() - start) * 1000

print("\nAES-256-GCM encryption completed.")


# --------------------------------------------------
# 3. Prepare encrypted envelope for IPFS
# --------------------------------------------------

envelope = {
    "version": 1,
    "algorithm": "AES-256-GCM",
    "nonce": base64.b64encode(nonce).decode("utf-8"),
    "ciphertext_and_tag": base64.b64encode(
        ciphertext_and_tag
    ).decode("utf-8"),
    "aad": base64.b64encode(AAD).decode("utf-8")
}

envelope_bytes = json.dumps(envelope, sort_keys=True).encode("utf-8")

print("Encrypted envelope prepared.")
print("Plaintext size:", len(plaintext), "bytes")
print("Encrypted envelope size:", len(envelope_bytes), "bytes")


# --------------------------------------------------
# 4. Upload encrypted envelope to IPFS
# --------------------------------------------------

upload_start = time.perf_counter()

response = requests.post(
    f"{IPFS_API}/api/v0/add",
    params={"pin": "true"},
    files={
        "file": (
            "encrypted_ehr.json",
            envelope_bytes,
            "application/json"
        )
    },
    timeout=120
)

response.raise_for_status()
upload_result = response.json()

cid = upload_result["Hash"]

upload_time_ms = (time.perf_counter() - upload_start) * 1000

print("\nEncrypted EHR uploaded to IPFS.")
print("CID:", cid)
print("Upload time:", round(upload_time_ms, 4), "ms")


# --------------------------------------------------
# 5. Retrieve encrypted envelope from IPFS
# --------------------------------------------------

retrieve_start = time.perf_counter()

response = requests.post(
    f"{IPFS_API}/api/v0/cat",
    params={"arg": cid},
    timeout=120
)

response.raise_for_status()
retrieved_bytes = response.content

retrieval_time_ms = (time.perf_counter() - retrieve_start) * 1000

print("\nEncrypted EHR retrieved from IPFS.")
print("Retrieval time:", round(retrieval_time_ms, 4), "ms")


# --------------------------------------------------
# 6. Decrypt retrieved data
# --------------------------------------------------

retrieved_envelope = json.loads(retrieved_bytes.decode("utf-8"))

retrieved_nonce = base64.b64decode(retrieved_envelope["nonce"])
retrieved_ciphertext = base64.b64decode(
    retrieved_envelope["ciphertext_and_tag"]
)
retrieved_aad = base64.b64decode(retrieved_envelope["aad"])

decrypt_start = time.perf_counter()

decrypted_plaintext = aesgcm.decrypt(
    retrieved_nonce,
    retrieved_ciphertext,
    retrieved_aad
)

decryption_time_ms = (time.perf_counter() - decrypt_start) * 1000

print("\nAES-256-GCM decryption completed.")


# --------------------------------------------------
# 7. Verify recovered EHR
# --------------------------------------------------

recovered_record = json.loads(decrypted_plaintext.decode("utf-8"))

integrity_pass = (
    recovered_record == ehr_record
    and decrypted_plaintext == plaintext
)

print("\n========== EXPERIMENT RESULT ==========")
print("IPFS CID:", cid)
print("Encryption time:", round(encryption_time_ms, 4), "ms")
print("IPFS upload time:", round(upload_time_ms, 4), "ms")
print("IPFS retrieval time:", round(retrieval_time_ms, 4), "ms")
print("Decryption time:", round(decryption_time_ms, 4), "ms")
print("End-to-end time:", round(
    encryption_time_ms
    + upload_time_ms
    + retrieval_time_ms
    + decryption_time_ms, 4
), "ms")
print("EHR integrity verification:", "PASS" if integrity_pass else "FAIL")


# --------------------------------------------------
# 8. Save results to CSV
# --------------------------------------------------

fieldnames = [
    "cid",
    "plaintext_size_bytes",
    "encrypted_envelope_size_bytes",
    "encryption_time_ms",
    "ipfs_upload_time_ms",
    "ipfs_retrieval_time_ms",
    "decryption_time_ms",
    "integrity_verification"
]

row = {
    "cid": cid,
    "plaintext_size_bytes": len(plaintext),
    "encrypted_envelope_size_bytes": len(envelope_bytes),
    "encryption_time_ms": encryption_time_ms,
    "ipfs_upload_time_ms": upload_time_ms,
    "ipfs_retrieval_time_ms": retrieval_time_ms,
    "decryption_time_ms": decryption_time_ms,
    "integrity_verification": "PASS" if integrity_pass else "FAIL"
}

with open(CSV_FILE, "w", newline="", encoding="utf-8") as csvfile:
    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerow(row)

print("\nResults saved to:", CSV_FILE)

if not integrity_pass:
    raise RuntimeError("EHR integrity verification failed.")

print("\nExperiment completed successfully.")
print("Note: AES key remained in memory and was not uploaded to IPFS.")
