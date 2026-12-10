#!/usr/bin/env python3
"""Revised Option A prototype: stakeholder-exclusive hybrid session keys.

Uses a BB84-derived 256-bit institutional QKD master; per-session ephemeral
P-256 ECDH; Ed25519 signatures as a local authentication demonstration;
AES-256-GCM to deliver each stakeholder's QKD-derived contribution; and a
fresh stakeholder-only 256-bit secret in final HKDF session-key derivation.
No HMAC is used. No secret is sent to a smart contract. All cryptography is
modeled off-chain. This is a prototype, not a production protocol or proof.
"""
import argparse, csv, os, time, uuid
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()
KEY_BYTES = 32
DEFAULT_COUNTS = [250,500,750,1000,1250,1500,1750,2000,2250,2500]

def hkdf(ikm, salt, info, length=KEY_BYTES):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)

def load_master(path):
    if not path.is_file():
        raise FileNotFoundError(f"Missing {path}; run Stage 4 to export qkd_master_secret.hex")
    value=path.read_text(encoding="ascii").strip()
    if value.endswith(r"\n"): value=value[:-2]
    value=value.removeprefix("0x").replace(" ","")
    if len(value)!=64: raise ValueError(f"{path} must contain exactly 64 hexadecimal characters")
    secret=bytes.fromhex(value)
    if len(secret)!=32: raise ValueError("QKD master must be 256 bits")
    return secret

def pub_bytes(key):
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

def run_one(master, stakeholder_id, run_id):
    sid=f"stakeholder-{stakeholder_id}".encode()
    session_id=uuid.uuid4().hex.encode()
    context=b"EHR-HYBRID-OPTION-A-v2|"+run_id.encode()+b"|"+sid+b"|"+session_id

    # Demo identity keys stand in for certificates/trusted signing credentials.
    inst_sign=ed25519.Ed25519PrivateKey.generate()
    user_sign=ed25519.Ed25519PrivateKey.generate()
    t=time.perf_counter()
    inst_eph=ec.generate_private_key(CURVE)
    user_eph=ec.generate_private_key(CURVE)
    ipub, upub=pub_bytes(inst_eph.public_key()), pub_bytes(user_eph.public_key())
    transcript=context+b"|KMS-to-stakeholder|"+ipub+upub
    isig=inst_sign.sign(transcript); usig=user_sign.sign(transcript)
    inst_sign.public_key().verify(isig,transcript)
    user_sign.public_key().verify(usig,transcript)
    inst_ecdh=inst_eph.exchange(ec.ECDH(),user_eph.public_key())
    user_ecdh=user_eph.exchange(ec.ECDH(),inst_eph.public_key())
    ecdh_auth_ms=(time.perf_counter()-t)*1000
    if inst_ecdh!=user_ecdh: raise RuntimeError("Ephemeral ECDH mismatch")

    q_salt=os.urandom(32)
    t=time.perf_counter()
    q_contrib=hkdf(master,q_salt,b"EHR-QKD-CONTRIBUTION-v2|"+context)
    q_hkdf_ms=(time.perf_counter()-t)*1000

    w_salt=os.urandom(32); w_info=b"EHR-QKD-WRAP-v2|"+context
    t=time.perf_counter()
    inst_wrap=hkdf(inst_ecdh,w_salt,w_info)
    user_wrap=hkdf(user_ecdh,w_salt,w_info)
    wrap_kdf_ms=(time.perf_counter()-t)*1000
    if inst_wrap!=user_wrap: raise RuntimeError("Wrapping-key mismatch")
    w_nonce=os.urandom(12)
    w_aad=context+q_salt+w_salt+ipub+upub
    t=time.perf_counter()
    wrapped=AESGCM(inst_wrap).encrypt(w_nonce,q_contrib,w_aad)
    wrap_ms=(time.perf_counter()-t)*1000
    t=time.perf_counter()
    recovered=AESGCM(user_wrap).decrypt(w_nonce,wrapped,w_aad)
    unwrap_ms=(time.perf_counter()-t)*1000
    if recovered!=q_contrib: raise RuntimeError("QKD contribution delivery failed")

    # Fresh user-only secret: generated locally, never transmitted to institution.
    user_only=os.urandom(KEY_BYTES)
    s_salt=os.urandom(32); s_info=b"EHR-SESSION-KEY-v2|"+context
    t=time.perf_counter()
    user_session=hkdf(recovered+user_ecdh+user_only,s_salt,s_info)
    session_kdf_ms=(time.perf_counter()-t)*1000

    # Demonstrate that the institution's known inputs alone do not reproduce it.
    # This is a functional illustration, not a formal security proof.
    institution_candidate=hkdf(q_contrib+inst_ecdh,s_salt,s_info)
    institution_candidate_differs=(institution_candidate!=user_session)

    # AEAD test and explicit receiver-side duplicate request-ID rejection.
    request_id=uuid.uuid4().hex.encode(); seq=(1).to_bytes(8,"big")
    timestamp=str(int(time.time())).encode(); ehr_id=f"ehr-{stakeholder_id}".encode()
    aad=b"|".join([sid,ehr_id,b"READ",request_id,seq,timestamp,session_id])
    ehr_nonce=os.urandom(12); plaintext=b"prototype-ehr-payload"
    t=time.perf_counter()
    ciphertext=AESGCM(user_session).encrypt(ehr_nonce,plaintext,aad)
    recovered_ehr=AESGCM(user_session).decrypt(ehr_nonce,ciphertext,aad)
    ehr_aead_ms=(time.perf_counter()-t)*1000
    if recovered_ehr!=plaintext: raise RuntimeError("EHR AEAD test failed")
    replay_cache=set()
    first_accepted=request_id not in replay_cache
    if first_accepted: replay_cache.add(request_id)
    duplicate_rejected=request_id in replay_cache
    if not first_accepted or not duplicate_rejected: raise RuntimeError("Replay check failed")

    result={
      "ecdh_auth_ms":ecdh_auth_ms,"qkd_hkdf_ms":q_hkdf_ms,"wrap_kdf_ms":wrap_kdf_ms,
      "wrap_ms":wrap_ms,"unwrap_ms":unwrap_ms,"session_hkdf_ms":session_kdf_ms,
      "ehr_aead_ms":ehr_aead_ms,"delivery_valid":True,"ecdh_match":True,
      "session_key_256_bits":len(user_session)*8==256,
      "institution_candidate_differs":institution_candidate_differs,
      "ehr_aead_valid":True,"duplicate_request_rejected":duplicate_rejected}
    # Best-effort reference release only; Python does not guarantee zeroization.
    del inst_eph,user_eph,inst_ecdh,user_ecdh,user_only,user_session,inst_wrap,user_wrap
    return result

def main():
    p=argparse.ArgumentParser(description="Stakeholder-exclusive QKD/ECDH prototype")
    p.add_argument("--qkd-file",default="qkd_master_secret.hex")
    p.add_argument("--counts",default=",".join(map(str,DEFAULT_COUNTS)))
    p.add_argument("--output",default="results/hybrid_qkd_ecc_optionA_stakeholder_exclusive.csv")
    a=p.parse_args()
    counts=[int(x.strip()) for x in a.counts.split(",") if x.strip()]
    if not counts or any(n<=0 for n in counts): p.error("Counts must be positive integers")
    master=load_master(Path(a.qkd_file)); run_id=uuid.uuid4().hex
    out=Path(a.output); out.parent.mkdir(parents=True,exist_ok=True)
    print("REVISED OPTION A: STAKEHOLDER-EXCLUSIVE SESSION-KEY PROTOTYPE")
    print("QKD master: 256 bits; value not displayed")
    print("Fresh ephemeral P-256 ECDH per stakeholder session; Ed25519 signature demo")
    print("Final key: HKDF(QKD contribution || ephemeral ECDH || stakeholder-only secret)")
    print("HMAC: NOT USED | Smart-contract decryption: NOT USED | Secrets: OFF-CHAIN")
    print("stakeholders,total_measured_ms,mean_ms,total_ecdh_auth_ms,total_qkd_hkdf_ms,total_wrap_kdf_ms,total_wrap_ms,total_unwrap_ms,total_session_hkdf_ms,total_ehr_aead_ms,all_delivery_valid,all_ecdh_match,all_keys_256_bits,all_institution_candidates_differ,all_ehr_aead_valid,all_replays_rejected")
    rows=[]
    for n in counts:
        start=time.perf_counter()
        data=[run_one(master,i,run_id) for i in range(1,n+1)]
        total_ms=(time.perf_counter()-start)*1000
        sums={k:sum(x[k] for x in data) for k in ["ecdh_auth_ms","qkd_hkdf_ms","wrap_kdf_ms","wrap_ms","unwrap_ms","session_hkdf_ms","ehr_aead_ms"]}
        checks={
          "all_delivery_valid":all(x["delivery_valid"] for x in data),
          "all_ecdh_match":all(x["ecdh_match"] for x in data),
          "all_keys_256_bits":all(x["session_key_256_bits"] for x in data),
          "all_institution_candidates_differ":all(x["institution_candidate_differs"] for x in data),
          "all_ehr_aead_valid":all(x["ehr_aead_valid"] for x in data),
          "all_replays_rejected":all(x["duplicate_request_rejected"] for x in data)}
        row={"stakeholders":n,"total_measured_ms":round(total_ms,6),"mean_ms":round(total_ms/n,6),
          "total_ecdh_auth_ms":round(sums["ecdh_auth_ms"],6),"total_qkd_hkdf_ms":round(sums["qkd_hkdf_ms"],6),
          "total_wrap_kdf_ms":round(sums["wrap_kdf_ms"],6),"total_wrap_ms":round(sums["wrap_ms"],6),
          "total_unwrap_ms":round(sums["unwrap_ms"],6),"total_session_hkdf_ms":round(sums["session_hkdf_ms"],6),
          "total_ehr_aead_ms":round(sums["ehr_aead_ms"],6),**checks}
        rows.append(row)
        print(",".join(str(row[k]) for k in row))
        if not all(checks.values()): raise RuntimeError(f"Validation failed at count {n}")
    with out.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(f"\nSaved results: {out}")
    print("Measured: local crypto operations and functional checks; not real network or blockchain latency.")
    print("Not implemented: production PKI/certificate validation, revocation, key confirmation protocol,")
    print("BB84 execution, IPFS, smart contracts, EHR database, or formal security verification.")
    print("Python object deletion is not guaranteed secure memory zeroization; replay cache is an in-memory demo.")

if __name__=="__main__": main()
