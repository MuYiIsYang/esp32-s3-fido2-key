#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

bool fido_crypto_init(void);
void fido_random(uint8_t *buf, size_t len);
bool fido_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

bool fido_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool fido_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len,
                      uint8_t out[32]);

// AES-256-CBC with all-zero IV, no padding (len must be a multiple of 16)
bool fido_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t *out);
bool fido_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t *out);

// AES-256-GCM (12-byte nonce, 16-byte tag appended to ciphertext)
bool fido_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *ct_and_tag);
bool fido_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                             uint8_t *pt);

// SECP256R1 (P-256) operations
bool fido_p256_keygen(uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32]);
bool fido_p256_pub_from_priv(const uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32]);

// Signs a 32-byte SHA-256 digest and outputs ASN.1 DER signature (max 72 bytes)
bool fido_p256_sign_hash_der(const uint8_t priv[32], const uint8_t hash[32],
                             uint8_t der_out[72], size_t *der_len);

// CTAP2 PIN Protocol 1 ECDH: shared_secret = SHA-256(ECDH_X(priv, peer_pub))
bool fido_p256_ecdh_sha256(const uint8_t priv[32],
                           const uint8_t peer_x[32], const uint8_t peer_y[32],
                           uint8_t shared_secret[32]);

#ifdef __cplusplus
}
#endif
