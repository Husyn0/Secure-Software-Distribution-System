"""RSA-PSS publisher signatures."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .keys import validate_rsa_key


def _pss_padding() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def sign(data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    validate_rsa_key(private_key)
    return private_key.sign(data, _pss_padding(), hashes.SHA256())


def verify(data: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> None:
    validate_rsa_key(public_key)
    try:
        public_key.verify(signature, data, _pss_padding(), hashes.SHA256())
    except InvalidSignature as error:
        raise InvalidSignature("Publisher signature verification failed") from error