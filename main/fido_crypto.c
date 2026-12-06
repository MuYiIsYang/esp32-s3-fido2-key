#include "fido_crypto.h"
#include <string.h>
#include "esp_log.h"
#include "esp_random.h"
#include "psa/crypto.h"

static const char *TAG = "fido_crypto";

bool fido_crypto_init(void) {
    psa_status_t st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_crypto_init failed: %d", (int)st);
        return false;
    }
    return true;
}

void fido_random(uint8_t *buf, size_t len) {
    esp_fill_random(buf, len);
}

bool fido_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool fido_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    size_t out_len = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &out_len);
    return (st == PSA_SUCCESS && out_len == 32);
}

bool fido_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len,
                      uint8_t out[32]) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, key, key_len, &kid);
    if (st != PSA_SUCCESS) return false;

    size_t mac_len = 0;
    st = psa_mac_compute(kid, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, data_len, out, 32, &mac_len);
    psa_destroy_key(kid);
    return (st == PSA_SUCCESS && mac_len == 32);
}

static bool aes256_cbc_zero_iv(bool encrypt, const uint8_t key[32],
                               const uint8_t *in, size_t len, uint8_t *out) {
    if (len == 0 || (len % 16) != 0) return false;

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, key, 32, &kid);
    if (st != PSA_SUCCESS) return false;

    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    st = encrypt
             ? psa_cipher_encrypt_setup(&op, kid, PSA_ALG_CBC_NO_PADDING)
             : psa_cipher_decrypt_setup(&op, kid, PSA_ALG_CBC_NO_PADDING);
    if (st != PSA_SUCCESS) {
        psa_destroy_key(kid);
        return false;
    }

    static const uint8_t zero_iv[16] = {0};
    size_t out_len = 0;
    size_t fin_len = 0;

    st = psa_cipher_set_iv(&op, zero_iv, sizeof(zero_iv));
    if (st == PSA_SUCCESS) {
        st = psa_cipher_update(&op, in, len, out, len, &out_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_cipher_finish(&op, out + out_len, len - out_len, &fin_len);
    }

    psa_cipher_abort(&op);
    psa_destroy_key(kid);
    return (st == PSA_SUCCESS && (out_len + fin_len) == len);
}

bool fido_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t *out) {
    return aes256_cbc_zero_iv(true, key, in, len, out);
}

bool fido_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t *out) {
    return aes256_cbc_zero_iv(false, key, in, len, out);
}

bool fido_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *ct_and_tag) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, key, 32, &kid);
    if (st != PSA_SUCCESS) return false;

    size_t out_len = 0;
    st = psa_aead_encrypt(kid, PSA_ALG_GCM, nonce, 12,
                          aad, aad_len, pt, pt_len,
                          ct_and_tag, pt_len + 16, &out_len);
    psa_destroy_key(kid);
    return (st == PSA_SUCCESS && out_len == pt_len + 16);
}

bool fido_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                             uint8_t *pt) {
    if (ct_and_tag_len < 16) return false;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, key, 32, &kid);
    if (st != PSA_SUCCESS) return false;

    size_t out_len = 0;
    st = psa_aead_decrypt(kid, PSA_ALG_GCM, nonce, 12,
                          aad, aad_len, ct_and_tag, ct_and_tag_len,
                          pt, ct_and_tag_len - 16, &out_len);
    psa_destroy_key(kid);
    return (st == PSA_SUCCESS && out_len == ct_and_tag_len - 16);
}

bool fido_p256_keygen(uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32]) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t kid = 0;
    psa_status_t st = psa_generate_key(&attr, &kid);
    if (st != PSA_SUCCESS) return false;

    size_t priv_len = 0;
    uint8_t pub_raw[65];
    size_t pub_len = 0;

    st = psa_export_key(kid, priv, 32, &priv_len);
    if (st == PSA_SUCCESS) {
        st = psa_export_public_key(kid, pub_raw, sizeof(pub_raw), &pub_len);
    }
    psa_destroy_key(kid);

    if (st != PSA_SUCCESS || priv_len != 32 || pub_len != 65 || pub_raw[0] != 0x04) {
        return false;
    }
    memcpy(pub_x, pub_raw + 1, 32);
    memcpy(pub_y, pub_raw + 33, 32);
    return true;
}

bool fido_p256_pub_from_priv(const uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32]) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, priv, 32, &kid);
    if (st != PSA_SUCCESS) return false;

    uint8_t pub_raw[65];
    size_t pub_len = 0;
    st = psa_export_public_key(kid, pub_raw, sizeof(pub_raw), &pub_len);
    psa_destroy_key(kid);

    if (st != PSA_SUCCESS || pub_len != 65 || pub_raw[0] != 0x04) {
        return false;
    }
    memcpy(pub_x, pub_raw + 1, 32);
    memcpy(pub_y, pub_raw + 33, 32);
    return true;
}

static size_t encode_der_int(const uint8_t num[32], uint8_t *out) {
    size_t start = 0;
    while (start < 31 && num[start] == 0x00) {
        start++;
    }
    size_t len = 32 - start;
    bool pad = (num[start] & 0x80) != 0;
    size_t pos = 0;
    out[pos++] = 0x02;
    out[pos++] = (uint8_t)(len + (pad ? 1 : 0));
    if (pad) {
        out[pos++] = 0x00;
    }
    memcpy(out + pos, num + start, len);
    pos += len;
    return pos;
}

bool fido_p256_sign_hash_der(const uint8_t priv[32], const uint8_t hash[32],
                             uint8_t der_out[72], size_t *der_len) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, priv, 32, &kid);
    if (st != PSA_SUCCESS) return false;

    uint8_t raw_sig[64];
    size_t raw_len = 0;
    st = psa_sign_hash(kid, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                       hash, 32, raw_sig, sizeof(raw_sig), &raw_len);
    psa_destroy_key(kid);

    if (st != PSA_SUCCESS || raw_len != 64) {
        return false;
    }

    uint8_t r_der[35], s_der[35];
    size_t r_len = encode_der_int(raw_sig, r_der);
    size_t s_len = encode_der_int(raw_sig + 32, s_der);

    der_out[0] = 0x30;
    der_out[1] = (uint8_t)(r_len + s_len);
    memcpy(der_out + 2, r_der, r_len);
    memcpy(der_out + 2 + r_len, s_der, s_len);
    *der_len = 2 + r_len + s_len;
    return true;
}

bool fido_p256_ecdh_sha256(const uint8_t priv[32],
                           const uint8_t peer_x[32], const uint8_t peer_y[32],
                           uint8_t shared_secret[32]) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, priv, 32, &kid);
    if (st != PSA_SUCCESS) return false;

    uint8_t peer_pub[65];
    peer_pub[0] = 0x04;
    memcpy(peer_pub + 1, peer_x, 32);
    memcpy(peer_pub + 33, peer_y, 32);

    uint8_t z[32];
    size_t z_len = 0;
    st = psa_raw_key_agreement(PSA_ALG_ECDH, kid, peer_pub, sizeof(peer_pub),
                               z, sizeof(z), &z_len);
    psa_destroy_key(kid);

    if (st != PSA_SUCCESS || z_len != 32) {
        return false;
    }

    bool ok = fido_sha256(z, 32, shared_secret);
    memset(z, 0, sizeof(z));
    return ok;
}
