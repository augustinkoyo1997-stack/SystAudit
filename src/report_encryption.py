import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE = 256  # bits
NONCE_SIZE = 12     # octets, taille recommandee pour GCM


def encrypt_report(report: bytes, public_key) -> dict:
    """Chiffre un rapport avec AES-256-GCM et protege la cle AES avec RSA-OAEP."""
    aes_key = AESGCM.generate_key(bit_length=AES_KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    encrypted_report = AESGCM(aes_key).encrypt(nonce, report, None)

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return {
        "encrypted_key": encrypted_key,
        "nonce": nonce,
        "encrypted_report": encrypted_report,
    }