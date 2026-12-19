"""RSA-OAEP wrapping for the per-update AES key."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .keys import validate_rsa_key

# The following function returns an OAEP padding object configured with SHA-256 
# for both the mask generation function (MGF1) and the main hash algorithm. 
# This padding scheme is used for securely wrapping and unwrapping AES keys with RSA public/private keys.
def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

# Wrap an AES key using RSA-OAEP with the provided public key.
# It first validates the RSA public key and checks that the AES key is 32 bytes long (which is required for AES-256). 
# If the key is valid, it encrypts the AES key using the RSA public key and OAEP padding, returning the wrapped key.
def wrap_key(public_key: rsa.RSAPublicKey, aes_key: bytes) -> bytes:
    validate_rsa_key(public_key)
    if len(aes_key) != 32:
        raise ValueError("Only a 32-byte AES-256 key can be wrapped")
    return public_key.encrypt(aes_key, _oaep_padding())

# Unwrap an AES key using RSA-OAEP with the provided private key.
# It first validates the RSA private key and then decrypts the wrapped key using the RSA private key and OAEP padding. 
# After decryption, it checks that the recovered key is 32 bytes long (which is required for AES-256).
#  If the key is valid, it returns the unwrapped AES key.
def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped_key: bytes) -> bytes:
    validate_rsa_key(private_key)
    aes_key = private_key.decrypt(wrapped_key, _oaep_padding())
    if len(aes_key) != 32:
        raise ValueError("The recovered key is not a valid AES-256 key")
    return aes_key