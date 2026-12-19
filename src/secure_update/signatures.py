"""RSA-PSS publisher signatures."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .keys import validate_rsa_key

# Return a PSS padding object configured for RSA-PSS with SHA-256 and maximum salt length.
def _pss_padding() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )

# Sign the given data using the provided RSA private key with RSA-PSS and SHA-256.
# It first validates the RSA private key and then uses it to sign the data with the specified padding and hash algorithm. 
# The resulting signature is returned as bytes.
def sign(data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    validate_rsa_key(private_key)
    return private_key.sign(data, _pss_padding(), hashes.SHA256())

# Verify the signature of the given data using the provided RSA public key with RSA-PSS and SHA-256.
# It first validates the RSA public key and then attempts to verify the signature against the data using the specified padding and hash algorithm. 
# If the verification fails, it raises an InvalidSignature exception with a message indicating that the publisher signature verification failed.
def verify(data: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> None:
    validate_rsa_key(public_key)
    try:
        public_key.verify(signature, data, _pss_padding(), hashes.SHA256())
    except InvalidSignature as error:
        raise InvalidSignature("Publisher signature verification failed") from error