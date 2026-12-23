from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.report_encryption import encrypt_report


def test_encrypt_report_roundtrip():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    report = b"rapport de test"

    result = encrypt_report(report, private_key.public_key())

    aes_key = private_key.decrypt(
        result["encrypted_key"],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    decrypted = AESGCM(aes_key).decrypt(result["nonce"], result["encrypted_report"], None)

    assert decrypted == report
    assert result["encrypted_report"] != report