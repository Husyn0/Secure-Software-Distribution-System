import pytest
from cryptography.exceptions import InvalidTag

from secure_update.encryption import decrypt, encrypt

# Test that encryption and decryption work correctly, 
# and that tampering with the ciphertext 
# or using the wrong associated data raises an InvalidTag exception.
def test_encrypt_decrypt_and_reject_tampering():
    plaintext = b"sample update archive contents"
    aad = b"authenticated update metadata"
    key, nonce, ciphertext = encrypt(plaintext, aad)

    assert len(key) == 32
    assert len(nonce) == 12
    assert decrypt(key, nonce, ciphertext, aad) == plaintext

    modified = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, modified, aad)

# Test that decryption rejects the wrong associated data,
# and that it raises a ValueError when the key or nonce sizes are invalid.
def test_decryption_rejects_wrong_associated_data():
    key, nonce, ciphertext = encrypt(b"payload", b"expected AAD")

    with pytest.raises(InvalidTag):
        decrypt(key, nonce, ciphertext, b"wrong AAD")

# Test that decryption raises a ValueError when the key or nonce sizes are invalid.
def test_decryption_rejects_invalid_key_and_nonce_sizes():
    with pytest.raises(ValueError, match="32-byte key"):
        decrypt(b"short", b"n" * 12, b"", b"")
    with pytest.raises(ValueError, match="12-byte nonce"):
        decrypt(b"k" * 32, b"short", b"", b"")