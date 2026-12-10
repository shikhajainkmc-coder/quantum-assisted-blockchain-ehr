"""
HI-KMS prototype:
- QKD block stays inside HI-KMS.
- Fresh P-256 ECDH derives an endpoint wrapping key.
- KMS wraps a session DEK for the endpoint using AES-256-GCM.
This is illustrative software, not a production KMS.
"""
import os
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive(ikm, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


@dataclass
class WrappedDEK:
    hi_ephemeral_public: bytes
    nonce: bytes
    ciphertext: bytes
    salt: bytes
    session_id: bytes


def endpoint_keypair():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return private, public


def hi_create_wrapped_dek(qkd_block, endpoint_public_bytes, session_id):
    if len(qkd_block) < 32:
        raise ValueError("QKD input block must be at least 256 bits.")
    endpoint_public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), endpoint_public_bytes
    )
    hi_private = ec.generate_private_key(ec.SECP256R1())
    shared = hi_private.exchange(ec.ECDH(), endpoint_public)
    salt = os.urandom(32)

    dek = derive(qkd_block + shared, salt, b"EHR-DEK-v1|" + session_id)
    wrap_key = derive(shared, salt, b"EHR-WRAP-v1|" + session_id)
    nonce = os.urandom(12)
    aad = b"HI-KMS-WRAP-v1|" + session_id
    ciphertext = AESGCM(wrap_key).encrypt(nonce, dek, aad)

    hi_public = hi_private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return WrappedDEK(hi_public, nonce, ciphertext, salt, session_id), dek


def endpoint_unwrap_dek(endpoint_private, package):
    hi_public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), package.hi_ephemeral_public
    )
    shared = endpoint_private.exchange(ec.ECDH(), hi_public)
    wrap_key = derive(shared, package.salt, b"EHR-WRAP-v1|" + package.session_id)
    aad = b"HI-KMS-WRAP-v1|" + package.session_id
    return AESGCM(wrap_key).decrypt(package.nonce, package.ciphertext, aad)


if __name__ == "__main__":
    # Replace with a fresh QKD block obtained through a secure QKD/KMS interface.
    qkd_block = os.urandom(32)  # demo placeholder, NOT a QKD output
    session_id = os.urandom(16)
    endpoint_private, endpoint_public = endpoint_keypair()
    package, hi_dek = hi_create_wrapped_dek(qkd_block, endpoint_public, session_id)
    endpoint_dek = endpoint_unwrap_dek(endpoint_private, package)
    assert hi_dek == endpoint_dek
    print("DEK successfully wrapped and unwrapped by endpoint.")
    print("Institutional QKD block was not sent to endpoint or blockchain.")
    print("Never print or log production keys.")
