#include "ctap2.h"
#include "cbor_mini.h"
#include "ctaphid.h"
#include "fido_crypto.h"
#include "fido_storage.h"
#include "fido_ui.h"

#include <string.h>
#include "esp_log.h"

static const char *TAG = "ctap2";

// CTAP2 Commands
#define CTAP2_CMD_MAKE_CREDENTIAL   0x01
#define CTAP2_CMD_GET_ASSERTION     0x02
#define CTAP2_CMD_GET_INFO          0x04
#define CTAP2_CMD_CLIENT_PIN        0x06
#define CTAP2_CMD_RESET             0x07
#define CTAP2_CMD_GET_NEXT_ASSERT   0x08

// CTAP2 Status Codes
#define CTAP2_OK                        0x00
#define CTAP1_ERR_INVALID_COMMAND       0x01
#define CTAP1_ERR_INVALID_PARAMETER     0x02
#define CTAP2_ERR_CBOR_UNEXPECTED_TYPE  0x11
#define CTAP2_ERR_INVALID_CBOR          0x12
#define CTAP2_ERR_MISSING_PARAMETER     0x14
#define CTAP2_ERR_CREDENTIAL_EXCLUDED   0x16
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM 0x22
#define CTAP2_ERR_OPERATION_DENIED      0x27
#define CTAP2_ERR_KEY_STORE_FULL        0x28
#define CTAP2_ERR_UNSUPPORTED_OPTION    0x2B
#define CTAP2_ERR_INVALID_OPTION        0x2C
#define CTAP2_ERR_KEEPALIVE_CANCEL      0x2D
#define CTAP2_ERR_NO_CREDENTIALS        0x2E
#define CTAP2_ERR_USER_ACTION_TIMEOUT   0x2F
#define CTAP2_ERR_NOT_ALLOWED           0x30
#define CTAP2_ERR_PIN_INVALID           0x31
#define CTAP2_ERR_PIN_BLOCKED           0x32
#define CTAP2_ERR_PIN_AUTH_INVALID      0x33
#define CTAP2_ERR_PIN_AUTH_BLOCKED      0x34
#define CTAP2_ERR_PIN_NOT_SET           0x35
#define CTAP2_ERR_PIN_REQUIRED          0x36
#define CTAP2_ERR_PIN_POLICY_VIOLATION  0x37
#define CTAP2_ERR_REQUEST_TOO_LARGE     0x39

// Fixed 16-byte AAGUID for S3 FIDO2 Security Key
static const uint8_t s_aaguid[16] = {
    0x53, 0x33, 0x46, 0x49, 0x44, 0x4F, 0x32, 0x00,
    0x53, 0x45, 0x43, 0x4B, 0x45, 0x59, 0x01, 0x00
};

// ClientPIN ephemeral session state
static uint8_t s_ka_priv[32];
static uint8_t s_ka_pub_x[32];
static uint8_t s_ka_pub_y[32];
static uint8_t s_pin_token[32];
static uint8_t s_boot_pin_failures = 0;

// Multi-assertion cache for GetNextAssertion
#define MAX_MATCHED_CREDS 8

typedef struct {
    uint8_t cred_id[FIDO_SEALED_CRED_LEN];
    size_t  cred_id_len;
    uint8_t priv_key[32];
    bool    is_rk;
    uint8_t user_id[FIDO_MAX_USER_ID_LEN];
    uint8_t user_id_len;
    char    user_name[FIDO_MAX_STR_LEN + 1];
    char    user_display_name[FIDO_MAX_STR_LEN + 1];
} matched_cred_t;

static struct {
    bool           active;
    uint32_t       expire_ms;
    uint8_t        rp_id_hash[32];
    uint8_t        client_data_hash[32];
    bool           up;
    bool           uv;
    bool           include_user;
    size_t         total;
    size_t         next_idx;
    matched_cred_t creds[MAX_MATCHED_CREDS];
} s_assert_state;

static void rotate_key_agreement(void) {
    if (!fido_p256_keygen(s_ka_priv, s_ka_pub_x, s_ka_pub_y)) {
        ESP_LOGE(TAG, "Failed to generate keyAgreement keypair");
    }
}

void ctap2_init(void) {
    rotate_key_agreement();
    fido_random(s_pin_token, sizeof(s_pin_token));
    s_boot_pin_failures = 0;
    memset(&s_assert_state, 0, sizeof(s_assert_state));
}

static size_t make_err(uint8_t *resp, uint8_t code) {
    resp[0] = code;
    return 1;
}

static bool text_eq(const char *s, size_t len, const char *lit) {
    size_t l = strlen(lit);
    return (len == l && memcmp(s, lit, l) == 0);
}

static void encode_cose_p256(cbor_enc_t *enc, int alg,
                             const uint8_t x[32], const uint8_t y[32]) {
    // Canonical COSE_Key map order: 1, 3, -1, -2, -3
    cbor_enc_map(enc, 5);
    cbor_enc_int(enc, 1);   cbor_enc_int(enc, 2);   // kty: EC2
    cbor_enc_int(enc, 3);   cbor_enc_int(enc, alg); // alg: -7 (ES256) or -25 (ECDH)
    cbor_enc_int(enc, -1);  cbor_enc_int(enc, 1);   // crv: P-256
    cbor_enc_int(enc, -2);  cbor_enc_bytes(enc, x, 32);
    cbor_enc_int(enc, -3);  cbor_enc_bytes(enc, y, 32);
}

static bool decode_cose_p256_peer(cbor_dec_t *dec, uint8_t x_out[32], uint8_t y_out[32]) {
    size_t pairs = 0;
    if (!cbor_dec_map(dec, &pairs)) return false;
    bool got_x = false, got_y = false;
    for (size_t i = 0; i < pairs; i++) {
        int64_t k = 0;
        if (!cbor_dec_int(dec, &k)) return false;
        if (k == -2) {
            const uint8_t *p; size_t l;
            if (!cbor_dec_bytes(dec, &p, &l) || l != 32) return false;
            memcpy(x_out, p, 32);
            got_x = true;
        } else if (k == -3) {
            const uint8_t *p; size_t l;
            if (!cbor_dec_bytes(dec, &p, &l) || l != 32) return false;
            memcpy(y_out, p, 32);
            got_y = true;
        } else {
            if (!cbor_dec_skip(dec)) return false;
        }
    }
    return got_x && got_y;
}

static bool verify_pin_auth(const uint8_t *client_data_hash,
                            const uint8_t *pin_auth, size_t pin_auth_len) {
    if (pin_auth_len != 16) return false;
    uint8_t mac[32];
    if (!fido_hmac_sha256(s_pin_token, sizeof(s_pin_token), client_data_hash, 32, mac)) {
        return false;
    }
    return fido_ct_equal(mac, pin_auth, 16);
}

// ---------------- 0x04 authenticatorGetInfo ----------------

static size_t cmd_get_info(uint8_t *resp, size_t resp_cap) {
    resp[0] = CTAP2_OK;
    cbor_enc_t enc;
    cbor_enc_init(&enc, resp + 1, resp_cap - 1);

    cbor_enc_map(&enc, 5);

    // 0x01: versions
    cbor_enc_uint(&enc, 1);
    cbor_enc_array(&enc, 1);
    cbor_enc_text(&enc, "FIDO_2_0");

    // 0x03: aaguid
    cbor_enc_uint(&enc, 3);
    cbor_enc_bytes(&enc, s_aaguid, sizeof(s_aaguid));

    // 0x04: options (canonical key order: rk, up, plat, clientPin)
    cbor_enc_uint(&enc, 4);
    cbor_enc_map(&enc, 4);
    cbor_enc_text(&enc, "rk");        cbor_enc_bool(&enc, true);
    cbor_enc_text(&enc, "up");        cbor_enc_bool(&enc, true);
    cbor_enc_text(&enc, "plat");      cbor_enc_bool(&enc, false);
    cbor_enc_text(&enc, "clientPin"); cbor_enc_bool(&enc, fido_storage_pin_is_set());

    // 0x05: maxMsgSize
    cbor_enc_uint(&enc, 5);
    cbor_enc_uint(&enc, 1200);

    // 0x06: pinProtocols
    cbor_enc_uint(&enc, 6);
    cbor_enc_array(&enc, 1);
    cbor_enc_uint(&enc, 1);

    if (enc.overflow) return make_err(resp, CTAP2_ERR_REQUEST_TOO_LARGE);
    return 1 + enc.len;
}

// ---------------- 0x06 authenticatorClientPIN ----------------

static size_t cmd_client_pin(const uint8_t *in, size_t in_len,
                             uint8_t *resp, size_t resp_cap) {
    cbor_dec_t dec;
    cbor_dec_init(&dec, in, in_len);

    size_t pairs = 0;
    if (!cbor_dec_map(&dec, &pairs)) {
        return make_err(resp, CTAP2_ERR_INVALID_CBOR);
    }

    uint64_t pin_protocol = 0;
    uint64_t sub_cmd = 0;
    bool has_peer = false;
    uint8_t peer_x[32], peer_y[32];
    const uint8_t *pin_auth = NULL;     size_t pin_auth_len = 0;
    const uint8_t *new_pin_enc = NULL;  size_t new_pin_enc_len = 0;
    const uint8_t *pin_hash_enc = NULL; size_t pin_hash_enc_len = 0;

    for (size_t i = 0; i < pairs; i++) {
        uint64_t k = 0;
        if (!cbor_dec_uint(&dec, &k)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
        switch (k) {
            case 1:
                if (!cbor_dec_uint(&dec, &pin_protocol)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            case 2:
                if (!cbor_dec_uint(&dec, &sub_cmd)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            case 3:
                if (!decode_cose_p256_peer(&dec, peer_x, peer_y)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                has_peer = true;
                break;
            case 4:
                if (!cbor_dec_bytes(&dec, &pin_auth, &pin_auth_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            case 5:
                if (!cbor_dec_bytes(&dec, &new_pin_enc, &new_pin_enc_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            case 6:
                if (!cbor_dec_bytes(&dec, &pin_hash_enc, &pin_hash_enc_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            default:
                if (!cbor_dec_skip(&dec)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                break;
        }
    }

    if (pin_protocol != 1) {
        return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
    }

    switch (sub_cmd) {
        case 0x01: { // getRetries
            resp[0] = CTAP2_OK;
            cbor_enc_t enc;
            cbor_enc_init(&enc, resp + 1, resp_cap - 1);
            cbor_enc_map(&enc, 1);
            cbor_enc_uint(&enc, 3);
            cbor_enc_uint(&enc, fido_storage_pin_get_retries());
            return 1 + enc.len;
        }

        case 0x02: { // getKeyAgreement
            resp[0] = CTAP2_OK;
            cbor_enc_t enc;
            cbor_enc_init(&enc, resp + 1, resp_cap - 1);
            cbor_enc_map(&enc, 1);
            cbor_enc_uint(&enc, 1);
            encode_cose_p256(&enc, -25, s_ka_pub_x, s_ka_pub_y);
            return 1 + enc.len;
        }

        case 0x03: { // setPIN
            if (fido_storage_pin_is_set()) return make_err(resp, CTAP2_ERR_PIN_AUTH_INVALID);
            if (!has_peer || !pin_auth || !new_pin_enc) return make_err(resp, CTAP2_ERR_MISSING_PARAMETER);
            if (pin_auth_len != 16 || new_pin_enc_len < 64 || new_pin_enc_len > 128 || (new_pin_enc_len % 16) != 0) {
                return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
            }

            uint8_t shared[32];
            if (!fido_p256_ecdh_sha256(s_ka_priv, peer_x, peer_y, shared)) {
                return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
            }

            uint8_t mac[32];
            fido_hmac_sha256(shared, 32, new_pin_enc, new_pin_enc_len, mac);
            if (!fido_ct_equal(mac, pin_auth, 16)) {
                memset(shared, 0, sizeof(shared));
                return make_err(resp, CTAP2_ERR_PIN_AUTH_INVALID);
            }

            uint8_t pin_plain[128];
            if (!fido_aes256_cbc_decrypt(shared, new_pin_enc, new_pin_enc_len, pin_plain)) {
                memset(shared, 0, sizeof(shared));
                return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
            }
            memset(shared, 0, sizeof(shared));

            // Strip trailing 0x00 padding
            size_t pin_len = 0;
            while (pin_len < new_pin_enc_len && pin_plain[pin_len] != 0) {
                pin_len++;
            }
            if (pin_len < 4 || pin_len > 63) {
                memset(pin_plain, 0, sizeof(pin_plain));
                return make_err(resp, CTAP2_ERR_PIN_POLICY_VIOLATION);
            }

            uint8_t pin_sha[32];
            fido_sha256(pin_plain, pin_len, pin_sha);
            memset(pin_plain, 0, sizeof(pin_plain));

            if (!fido_storage_pin_set(pin_sha)) {
                return make_err(resp, CTAP2_ERR_OPERATION_DENIED);
            }
            s_boot_pin_failures = 0;
            ESP_LOGI(TAG, "ClientPIN set successfully");
            resp[0] = CTAP2_OK;
            return 1;
        }

        case 0x04: { // changePIN
            if (!fido_storage_pin_is_set()) return make_err(resp, CTAP2_ERR_PIN_NOT_SET);
            if (fido_storage_pin_get_retries() == 0) return make_err(resp, CTAP2_ERR_PIN_BLOCKED);
            if (s_boot_pin_failures >= 3) return make_err(resp, CTAP2_ERR_PIN_AUTH_BLOCKED);
            if (!has_peer || !pin_auth || !new_pin_enc || !pin_hash_enc) {
                return make_err(resp, CTAP2_ERR_MISSING_PARAMETER);
            }
            if (pin_auth_len != 16 || pin_hash_enc_len != 16 ||
                new_pin_enc_len < 64 || new_pin_enc_len > 128 || (new_pin_enc_len % 16) != 0) {
                return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
            }

            uint8_t shared[32];
            if (!fido_p256_ecdh_sha256(s_ka_priv, peer_x, peer_y, shared)) {
                return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
            }

            // HMAC over (newPinEnc || pinHashEnc)
            uint8_t cat[144];
            memcpy(cat, new_pin_enc, new_pin_enc_len);
            memcpy(cat + new_pin_enc_len, pin_hash_enc, 16);
            uint8_t mac[32];
            fido_hmac_sha256(shared, 32, cat, new_pin_enc_len + 16, mac);
            if (!fido_ct_equal(mac, pin_auth, 16)) {
                memset(shared, 0, sizeof(shared));
                return make_err(resp, CTAP2_ERR_PIN_AUTH_INVALID);
            }

            // Verify current pinHashEnc
            uint8_t cur_hash[16];
            fido_aes256_cbc_decrypt(shared, pin_hash_enc, 16, cur_hash);
            if (!fido_storage_pin_verify(cur_hash)) {
                memset(shared, 0, sizeof(shared));
                uint8_t rem = fido_storage_pin_get_retries();
                if (rem > 0) rem--;
                fido_storage_pin_set_retries(rem);
                s_boot_pin_failures++;
                rotate_key_agreement();
                if (rem == 0) return make_err(resp, CTAP2_ERR_PIN_BLOCKED);
                if (s_boot_pin_failures >= 3) return make_err(resp, CTAP2_ERR_PIN_AUTH_BLOCKED);
                return make_err(resp, CTAP2_ERR_PIN_INVALID);
            }

            // Decrypt new PIN
            uint8_t pin_plain[128];
            fido_aes256_cbc_decrypt(shared, new_pin_enc, new_pin_enc_len, pin_plain);
            memset(shared, 0, sizeof(shared));

            size_t pin_len = 0;
            while (pin_len < new_pin_enc_len && pin_plain[pin_len] != 0) {
                pin_len++;
            }
            if (pin_len < 4 || pin_len > 63) {
                memset(pin_plain, 0, sizeof(pin_plain));
                return make_err(resp, CTAP2_ERR_PIN_POLICY_VIOLATION);
            }

            uint8_t pin_sha[32];
            fido_sha256(pin_plain, pin_len, pin_sha);
            memset(pin_plain, 0, sizeof(pin_plain));

            if (!fido_storage_pin_set(pin_sha)) {
                return make_err(resp, CTAP2_ERR_OPERATION_DENIED);
            }
            s_boot_pin_failures = 0;
            ESP_LOGI(TAG, "ClientPIN changed successfully");
            resp[0] = CTAP2_OK;
            return 1;
        }

        case 0x05: { // getPINToken
            if (!fido_storage_pin_is_set()) return make_err(resp, CTAP2_ERR_PIN_NOT_SET);
            if (fido_storage_pin_get_retries() == 0) return make_err(resp, CTAP2_ERR_PIN_BLOCKED);
            if (s_boot_pin_failures >= 3) return make_err(resp, CTAP2_ERR_PIN_AUTH_BLOCKED);
            if (!has_peer || !pin_hash_enc) return make_err(resp, CTAP2_ERR_MISSING_PARAMETER);
            if (pin_hash_enc_len != 16) return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);

            uint8_t shared[32];
            if (!fido_p256_ecdh_sha256(s_ka_priv, peer_x, peer_y, shared)) {
                return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
            }

            uint8_t cur_hash[16];
            fido_aes256_cbc_decrypt(shared, pin_hash_enc, 16, cur_hash);
            if (!fido_storage_pin_verify(cur_hash)) {
                memset(shared, 0, sizeof(shared));
                uint8_t rem = fido_storage_pin_get_retries();
                if (rem > 0) rem--;
                fido_storage_pin_set_retries(rem);
                s_boot_pin_failures++;
                rotate_key_agreement();
                ESP_LOGW(TAG, "Invalid PIN attempt (retries=%u)", rem);
                if (rem == 0) return make_err(resp, CTAP2_ERR_PIN_BLOCKED);
                if (s_boot_pin_failures >= 3) return make_err(resp, CTAP2_ERR_PIN_AUTH_BLOCKED);
                return make_err(resp, CTAP2_ERR_PIN_INVALID);
            }

            fido_storage_pin_set_retries(FIDO_PIN_MAX_RETRIES);
            s_boot_pin_failures = 0;

            uint8_t enc_token[32];
            fido_aes256_cbc_encrypt(shared, s_pin_token, 32, enc_token);
            memset(shared, 0, sizeof(shared));

            resp[0] = CTAP2_OK;
            cbor_enc_t enc;
            cbor_enc_init(&enc, resp + 1, resp_cap - 1);
            cbor_enc_map(&enc, 1);
            cbor_enc_uint(&enc, 2);
            cbor_enc_bytes(&enc, enc_token, sizeof(enc_token));
            ESP_LOGI(TAG, "PIN verified, issued pinToken");
            return 1 + enc.len;
        }

        default:
            return make_err(resp, CTAP1_ERR_INVALID_PARAMETER);
    }
}

// ---------------- Helper: Parse Credential Descriptor List ----------------

typedef struct {
    const uint8_t *id;
    size_t         len;
} cred_desc_t;

static bool parse_cred_list(cbor_dec_t *dec, cred_desc_t *out, size_t max_out, size_t *out_count) {
    size_t n = 0;
    if (!cbor_dec_array(dec, &n)) return false;
    *out_count = 0;
    for (size_t i = 0; i < n; i++) {
        size_t pairs = 0;
        if (!cbor_dec_map(dec, &pairs)) return false;
        const uint8_t *cid = NULL;
        size_t cid_len = 0;
        for (size_t j = 0; j < pairs; j++) {
            const char *k; size_t kl;
            if (!cbor_dec_text(dec, &k, &kl)) return false;
            if (text_eq(k, kl, "id")) {
                if (!cbor_dec_bytes(dec, &cid, &cid_len)) return false;
            } else {
                if (!cbor_dec_skip(dec)) return false;
            }
        }
        if (cid && *out_count < max_out) {
            out[*out_count].id = cid;
            out[*out_count].len = cid_len;
            (*out_count)++;
        }
    }
    return true;
}

// ---------------- 0x01 authenticatorMakeCredential ----------------

static size_t cmd_make_credential(uint32_t cid, const uint8_t *in, size_t in_len,
                                  uint8_t *resp, size_t resp_cap) {
    s_assert_state.active = false;

    cbor_dec_t dec;
    cbor_dec_init(&dec, in, in_len);

    size_t pairs = 0;
    if (!cbor_dec_map(&dec, &pairs)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);

    const uint8_t *client_data_hash = NULL; size_t cdh_len = 0;
    const char *rp_id = NULL;               size_t rp_id_len = 0;
    const uint8_t *user_id = NULL;          size_t user_id_len = 0;
    const char *user_name = NULL;           size_t user_name_len = 0;
    const char *user_disp = NULL;           size_t user_disp_len = 0;
    bool es256_supported = false;
    bool has_params = false;
    bool opt_rk = false;
    bool opt_uv_set = false;
    bool opt_uv = false;
    bool has_pin_auth = false;
    const uint8_t *pin_auth = NULL;         size_t pin_auth_len = 0;
    uint64_t pin_protocol = 1;

    cred_desc_t excl_list[16];
    size_t excl_count = 0;

    for (size_t i = 0; i < pairs; i++) {
        uint64_t k = 0;
        if (!cbor_dec_uint(&dec, &k)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
        switch (k) {
            case 1: // clientDataHash
                if (!cbor_dec_bytes(&dec, &client_data_hash, &cdh_len) || cdh_len != 32) {
                    return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                }
                break;
            case 2: { // rp
                size_t mp = 0;
                if (!cbor_dec_map(&dec, &mp)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                for (size_t j = 0; j < mp; j++) {
                    const char *mk; size_t mkl;
                    if (!cbor_dec_text(&dec, &mk, &mkl)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                    if (text_eq(mk, mkl, "id")) {
                        if (!cbor_dec_text(&dec, &rp_id, &rp_id_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    } else {
                        if (!cbor_dec_skip(&dec)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                }
                break;
            }
            case 3: { // user
                size_t mp = 0;
                if (!cbor_dec_map(&dec, &mp)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                for (size_t j = 0; j < mp; j++) {
                    const char *mk; size_t mkl;
                    if (!cbor_dec_text(&dec, &mk, &mkl)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                    if (text_eq(mk, mkl, "id")) {
                        if (!cbor_dec_bytes(&dec, &user_id, &user_id_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    } else if (text_eq(mk, mkl, "name")) {
                        if (!cbor_dec_text(&dec, &user_name, &user_name_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    } else if (text_eq(mk, mkl, "displayName")) {
                        if (!cbor_dec_text(&dec, &user_disp, &user_disp_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    } else {
                        if (!cbor_dec_skip(&dec)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                }
                break;
            }
            case 4: { // pubKeyCredParams
                has_params = true;
                size_t n = 0;
                if (!cbor_dec_array(&dec, &n)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                for (size_t j = 0; j < n; j++) {
                    size_t mp = 0;
                    if (!cbor_dec_map(&dec, &mp)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    int64_t alg = 0;
                    bool is_pk = false;
                    for (size_t m = 0; m < mp; m++) {
                        const char *mk; size_t mkl;
                        if (!cbor_dec_text(&dec, &mk, &mkl)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                        if (text_eq(mk, mkl, "alg")) {
                            if (!cbor_dec_int(&dec, &alg)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                        } else if (text_eq(mk, mkl, "type")) {
                            const char *tv; size_t tvl;
                            if (!cbor_dec_text(&dec, &tv, &tvl)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                            if (text_eq(tv, tvl, "public-key")) is_pk = true;
                        } else {
                            if (!cbor_dec_skip(&dec)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                        }
                    }
                    if (is_pk && alg == -7) es256_supported = true;
                }
                break;
            }
            case 5: // excludeList
                if (!parse_cred_list(&dec, excl_list, 16, &excl_count)) {
                    return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                }
                break;
            case 7: { // options
                size_t mp = 0;
                if (!cbor_dec_map(&dec, &mp)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                for (size_t j = 0; j < mp; j++) {
                    const char *mk; size_t mkl;
                    if (!cbor_dec_text(&dec, &mk, &mkl)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                    bool bv = false;
                    if (!cbor_dec_bool(&dec, &bv)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    if (text_eq(mk, mkl, "rk")) {
                        opt_rk = bv;
                    } else if (text_eq(mk, mkl, "uv")) {
                        opt_uv_set = true;
                        opt_uv = bv;
                    } else if (text_eq(mk, mkl, "up")) {
                        return make_err(resp, CTAP2_ERR_INVALID_OPTION);
                    }
                }
                break;
            }
            case 8: // pinAuth
                if (!cbor_dec_bytes(&dec, &pin_auth, &pin_auth_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                has_pin_auth = true;
                break;
            case 9: // pinProtocol
                if (!cbor_dec_uint(&dec, &pin_protocol)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            default:
                if (!cbor_dec_skip(&dec)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                break;
        }
    }

    if (!client_data_hash || !rp_id || !user_id || !has_params) {
        return make_err(resp, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (!es256_supported) {
        return make_err(resp, CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    }
    if (opt_uv_set && opt_uv) {
        return make_err(resp, CTAP2_ERR_INVALID_OPTION);
    }

    // PIN verification logic per CTAP2.0
    bool uv = false;
    bool pin_is_set = fido_storage_pin_is_set();
    if (has_pin_auth) {
        if (pin_auth_len == 0) {
            // Spec: dummy pinAuth -> wait for UP, then return PIN_INVALID / PIN_NOT_SET
            fido_up_result_t ur = fido_ui_wait_up(cid);
            if (ur == FIDO_UP_CANCELLED) return make_err(resp, CTAP2_ERR_KEEPALIVE_CANCEL);
            if (ur == FIDO_UP_TIMEOUT)   return make_err(resp, CTAP2_ERR_USER_ACTION_TIMEOUT);
            return make_err(resp, pin_is_set ? CTAP2_ERR_PIN_INVALID : CTAP2_ERR_PIN_NOT_SET);
        }
        if (!pin_is_set) return make_err(resp, CTAP2_ERR_PIN_NOT_SET);
        if (pin_protocol != 1 || !verify_pin_auth(client_data_hash, pin_auth, pin_auth_len)) {
            return make_err(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }
        uv = true;
    } else if (pin_is_set) {
        return make_err(resp, CTAP2_ERR_PIN_REQUIRED);
    }

    // Wait for physical button press (User Presence)
    fido_up_result_t up_res = fido_ui_wait_up(cid);
    if (up_res == FIDO_UP_CANCELLED) return make_err(resp, CTAP2_ERR_KEEPALIVE_CANCEL);
    if (up_res == FIDO_UP_TIMEOUT)   return make_err(resp, CTAP2_ERR_USER_ACTION_TIMEOUT);

    ctaphid_send_keepalive(cid, CTAPHID_STATUS_PROCESSING);

    uint8_t rp_id_hash[32];
    fido_sha256((const uint8_t *)rp_id, rp_id_len, rp_id_hash);

    // Check excludeList after UP
    for (size_t i = 0; i < excl_count; i++) {
        uint8_t dummy_priv[32];
        if (fido_storage_rk_find_by_cred_id(rp_id_hash, excl_list[i].id, excl_list[i].len, NULL) ||
            fido_storage_unseal_cred(rp_id_hash, excl_list[i].id, excl_list[i].len, dummy_priv)) {
            memset(dummy_priv, 0, sizeof(dummy_priv));
            ESP_LOGI(TAG, "MakeCredential: credential already excluded");
            return make_err(resp, CTAP2_ERR_CREDENTIAL_EXCLUDED);
        }
    }

    // Generate P-256 keypair
    uint8_t priv[32], pub_x[32], pub_y[32];
    if (!fido_p256_keygen(priv, pub_x, pub_y)) {
        return make_err(resp, CTAP2_ERR_OPERATION_DENIED);
    }

    uint8_t cred_id[FIDO_SEALED_CRED_LEN];
    size_t cred_id_len = 0;

    if (opt_rk) {
        fido_rk_entry_t rk;
        memset(&rk, 0, sizeof(rk));
        memcpy(rk.rp_id_hash, rp_id_hash, 32);
        fido_random(rk.cred_id, FIDO_RK_CRED_ID_LEN);
        memcpy(rk.priv_key, priv, 32);
        rk.user_id_len = (user_id_len > FIDO_MAX_USER_ID_LEN) ? FIDO_MAX_USER_ID_LEN : (uint8_t)user_id_len;
        memcpy(rk.user_id, user_id, rk.user_id_len);
        size_t rlen = (rp_id_len > FIDO_MAX_STR_LEN) ? FIDO_MAX_STR_LEN : rp_id_len;
        memcpy(rk.rp_id, rp_id, rlen);
        if (user_name) {
            size_t nlen = (user_name_len > FIDO_MAX_STR_LEN) ? FIDO_MAX_STR_LEN : user_name_len;
            memcpy(rk.user_name, user_name, nlen);
        }
        if (user_disp) {
            size_t dlen = (user_disp_len > FIDO_MAX_STR_LEN) ? FIDO_MAX_STR_LEN : user_disp_len;
            memcpy(rk.user_display_name, user_disp, dlen);
        }

        if (!fido_storage_rk_save(&rk)) {
            memset(priv, 0, sizeof(priv));
            return make_err(resp, CTAP2_ERR_KEY_STORE_FULL);
        }
        memcpy(cred_id, rk.cred_id, FIDO_RK_CRED_ID_LEN);
        cred_id_len = FIDO_RK_CRED_ID_LEN;
        ESP_LOGI(TAG, "Created RESIDENT key for RP '%.*s'", (int)rp_id_len, rp_id);
    } else {
        if (!fido_storage_seal_cred(rp_id_hash, priv, cred_id)) {
            memset(priv, 0, sizeof(priv));
            return make_err(resp, CTAP2_ERR_OPERATION_DENIED);
        }
        cred_id_len = FIDO_SEALED_CRED_LEN;
        ESP_LOGI(TAG, "Created NON-RESIDENT key for RP '%.*s'", (int)rp_id_len, rp_id);
    }
    memset(priv, 0, sizeof(priv));

    // Encode COSE public key
    uint8_t cose_buf[96];
    cbor_enc_t cose_enc;
    cbor_enc_init(&cose_enc, cose_buf, sizeof(cose_buf));
    encode_cose_p256(&cose_enc, -7, pub_x, pub_y);

    // Build authData: rpIdHash(32) | flags(1) | signCount(4) | aaguid(16) | credIdLen(2) | credId | cosePubKey
    uint8_t auth_data[256];
    size_t ad_pos = 0;
    memcpy(auth_data + ad_pos, rp_id_hash, 32); ad_pos += 32;
    auth_data[ad_pos++] = (uint8_t)(0x01 | (uv ? 0x04 : 0x00) | 0x40); // UP | UV? | AT
    uint32_t sc = fido_storage_next_sign_count();
    auth_data[ad_pos++] = (uint8_t)(sc >> 24);
    auth_data[ad_pos++] = (uint8_t)(sc >> 16);
    auth_data[ad_pos++] = (uint8_t)(sc >> 8);
    auth_data[ad_pos++] = (uint8_t)(sc);
    memcpy(auth_data + ad_pos, s_aaguid, 16); ad_pos += 16;
    auth_data[ad_pos++] = (uint8_t)(cred_id_len >> 8);
    auth_data[ad_pos++] = (uint8_t)(cred_id_len);
    memcpy(auth_data + ad_pos, cred_id, cred_id_len); ad_pos += cred_id_len;
    memcpy(auth_data + ad_pos, cose_buf, cose_enc.len); ad_pos += cose_enc.len;

    // Encode MakeCredential response ("none" attestation)
    resp[0] = CTAP2_OK;
    cbor_enc_t enc;
    cbor_enc_init(&enc, resp + 1, resp_cap - 1);
    cbor_enc_map(&enc, 3);
    cbor_enc_uint(&enc, 1); cbor_enc_text(&enc, "none");
    cbor_enc_uint(&enc, 2); cbor_enc_bytes(&enc, auth_data, ad_pos);
    cbor_enc_uint(&enc, 3); cbor_enc_map(&enc, 0);

    if (enc.overflow) return make_err(resp, CTAP2_ERR_REQUEST_TOO_LARGE);
    fido_ui_notify_success();
    return 1 + enc.len;
}

// ---------------- Helper: Build Assertion Response ----------------

static size_t build_assertion_resp(const matched_cred_t *mc,
                                   const uint8_t rp_id_hash[32],
                                   const uint8_t client_data_hash[32],
                                   bool up, bool uv,
                                   bool include_user,
                                   size_t num_creds_field,
                                   uint8_t *resp, size_t resp_cap) {
    // authData = rpIdHash(32) | flags(1) | signCount(4) = 37 bytes
    uint8_t auth_data[37];
    memcpy(auth_data, rp_id_hash, 32);
    auth_data[32] = (uint8_t)((up ? 0x01 : 0x00) | (uv ? 0x04 : 0x00));
    uint32_t sc = fido_storage_next_sign_count();
    auth_data[33] = (uint8_t)(sc >> 24);
    auth_data[34] = (uint8_t)(sc >> 16);
    auth_data[35] = (uint8_t)(sc >> 8);
    auth_data[36] = (uint8_t)(sc);

    // Signature over SHA256(authData || clientDataHash)
    uint8_t to_hash[37 + 32];
    memcpy(to_hash, auth_data, 37);
    memcpy(to_hash + 37, client_data_hash, 32);
    uint8_t digest[32];
    fido_sha256(to_hash, sizeof(to_hash), digest);

    uint8_t sig_der[72];
    size_t sig_len = 0;
    if (!fido_p256_sign_hash_der(mc->priv_key, digest, sig_der, &sig_len)) {
        return make_err(resp, CTAP2_ERR_OPERATION_DENIED);
    }

    size_t map_pairs = 3; // 1:credential, 2:authData, 3:signature
    if (include_user && mc->is_rk) map_pairs++;
    if (num_creds_field > 1) map_pairs++;

    resp[0] = CTAP2_OK;
    cbor_enc_t enc;
    cbor_enc_init(&enc, resp + 1, resp_cap - 1);
    cbor_enc_map(&enc, map_pairs);

    // 1: credential
    cbor_enc_uint(&enc, 1);
    cbor_enc_map(&enc, 2);
    cbor_enc_text(&enc, "id");   cbor_enc_bytes(&enc, mc->cred_id, mc->cred_id_len);
    cbor_enc_text(&enc, "type"); cbor_enc_text(&enc, "public-key");

    // 2: authData
    cbor_enc_uint(&enc, 2);
    cbor_enc_bytes(&enc, auth_data, sizeof(auth_data));

    // 3: signature
    cbor_enc_uint(&enc, 3);
    cbor_enc_bytes(&enc, sig_der, sig_len);

    // 4: user (only for discoverable credential lookup)
    if (include_user && mc->is_rk) {
        cbor_enc_uint(&enc, 4);
        if (uv) {
            size_t ufields = 1;
            if (mc->user_name[0]) ufields++;
            if (mc->user_display_name[0]) ufields++;
            cbor_enc_map(&enc, ufields);
            cbor_enc_text(&enc, "id"); cbor_enc_bytes(&enc, mc->user_id, mc->user_id_len);
            if (mc->user_name[0]) {
                cbor_enc_text(&enc, "name"); cbor_enc_text(&enc, mc->user_name);
            }
            if (mc->user_display_name[0]) {
                cbor_enc_text(&enc, "displayName"); cbor_enc_text(&enc, mc->user_display_name);
            }
        } else {
            // Without UV, only return user.id per CTAP2 privacy spec
            cbor_enc_map(&enc, 1);
            cbor_enc_text(&enc, "id"); cbor_enc_bytes(&enc, mc->user_id, mc->user_id_len);
        }
    }

    // 5: numberOfCredentials
    if (num_creds_field > 1) {
        cbor_enc_uint(&enc, 5);
        cbor_enc_uint(&enc, num_creds_field);
    }

    if (enc.overflow) return make_err(resp, CTAP2_ERR_REQUEST_TOO_LARGE);
    return 1 + enc.len;
}

// ---------------- 0x02 authenticatorGetAssertion ----------------

static size_t cmd_get_assertion(uint32_t cid, const uint8_t *in, size_t in_len,
                                uint8_t *resp, size_t resp_cap) {
    s_assert_state.active = false;

    cbor_dec_t dec;
    cbor_dec_init(&dec, in, in_len);

    size_t pairs = 0;
    if (!cbor_dec_map(&dec, &pairs)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);

    const char *rp_id = NULL;               size_t rp_id_len = 0;
    const uint8_t *client_data_hash = NULL; size_t cdh_len = 0;
    cred_desc_t allow_list[16];
    size_t allow_count = 0;
    bool has_allow_list = false;
    bool opt_up = true;
    bool opt_uv_set = false;
    bool opt_uv = false;
    bool has_pin_auth = false;
    const uint8_t *pin_auth = NULL;         size_t pin_auth_len = 0;
    uint64_t pin_protocol = 1;

    for (size_t i = 0; i < pairs; i++) {
        uint64_t k = 0;
        if (!cbor_dec_uint(&dec, &k)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
        switch (k) {
            case 1: // rpId
                if (!cbor_dec_text(&dec, &rp_id, &rp_id_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            case 2: // clientDataHash
                if (!cbor_dec_bytes(&dec, &client_data_hash, &cdh_len) || cdh_len != 32) {
                    return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                }
                break;
            case 3: // allowList
                has_allow_list = true;
                if (!parse_cred_list(&dec, allow_list, 16, &allow_count)) {
                    return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                }
                break;
            case 5: { // options
                size_t mp = 0;
                if (!cbor_dec_map(&dec, &mp)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                for (size_t j = 0; j < mp; j++) {
                    const char *mk; size_t mkl;
                    if (!cbor_dec_text(&dec, &mk, &mkl)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                    bool bv = false;
                    if (!cbor_dec_bool(&dec, &bv)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    if (text_eq(mk, mkl, "up")) {
                        opt_up = bv;
                    } else if (text_eq(mk, mkl, "uv")) {
                        opt_uv_set = true;
                        opt_uv = bv;
                    } else if (text_eq(mk, mkl, "rk")) {
                        return make_err(resp, CTAP2_ERR_UNSUPPORTED_OPTION);
                    }
                }
                break;
            }
            case 6: // pinAuth
                if (!cbor_dec_bytes(&dec, &pin_auth, &pin_auth_len)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                has_pin_auth = true;
                break;
            case 7: // pinProtocol
                if (!cbor_dec_uint(&dec, &pin_protocol)) return make_err(resp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                break;
            default:
                if (!cbor_dec_skip(&dec)) return make_err(resp, CTAP2_ERR_INVALID_CBOR);
                break;
        }
    }

    if (!rp_id || !client_data_hash) {
        return make_err(resp, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (opt_uv_set && opt_uv) {
        return make_err(resp, CTAP2_ERR_INVALID_OPTION);
    }

    bool uv = false;
    bool pin_is_set = fido_storage_pin_is_set();
    if (has_pin_auth) {
        if (pin_auth_len == 0) {
            if (opt_up) {
                fido_up_result_t ur = fido_ui_wait_up(cid);
                if (ur == FIDO_UP_CANCELLED) return make_err(resp, CTAP2_ERR_KEEPALIVE_CANCEL);
                if (ur == FIDO_UP_TIMEOUT)   return make_err(resp, CTAP2_ERR_USER_ACTION_TIMEOUT);
            }
            return make_err(resp, pin_is_set ? CTAP2_ERR_PIN_INVALID : CTAP2_ERR_PIN_NOT_SET);
        }
        if (!pin_is_set) return make_err(resp, CTAP2_ERR_PIN_NOT_SET);
        if (pin_protocol != 1 || !verify_pin_auth(client_data_hash, pin_auth, pin_auth_len)) {
            return make_err(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }
        uv = true;
    }

    uint8_t rp_id_hash[32];
    fido_sha256((const uint8_t *)rp_id, rp_id_len, rp_id_hash);

    matched_cred_t matched[MAX_MATCHED_CREDS];
    size_t match_count = 0;

    if (has_allow_list && allow_count > 0) {
        for (size_t i = 0; i < allow_count && match_count < MAX_MATCHED_CREDS; i++) {
            fido_rk_entry_t rk;
            uint8_t priv[32];
            if (fido_storage_rk_find_by_cred_id(rp_id_hash, allow_list[i].id, allow_list[i].len, &rk)) {
                matched_cred_t *m = &matched[match_count++];
                memset(m, 0, sizeof(*m));
                memcpy(m->cred_id, rk.cred_id, FIDO_RK_CRED_ID_LEN);
                m->cred_id_len = FIDO_RK_CRED_ID_LEN;
                memcpy(m->priv_key, rk.priv_key, 32);
                m->is_rk = true;
                m->user_id_len = rk.user_id_len;
                memcpy(m->user_id, rk.user_id, rk.user_id_len);
                memcpy(m->user_name, rk.user_name, sizeof(m->user_name));
                memcpy(m->user_display_name, rk.user_display_name, sizeof(m->user_display_name));
            } else if (fido_storage_unseal_cred(rp_id_hash, allow_list[i].id, allow_list[i].len, priv)) {
                matched_cred_t *m = &matched[match_count++];
                memset(m, 0, sizeof(*m));
                memcpy(m->cred_id, allow_list[i].id, FIDO_SEALED_CRED_LEN);
                m->cred_id_len = FIDO_SEALED_CRED_LEN;
                memcpy(m->priv_key, priv, 32);
                m->is_rk = false;
                memset(priv, 0, sizeof(priv));
            }
        }
    } else if (!has_allow_list) {
        fido_rk_entry_t rks[MAX_MATCHED_CREDS];
        size_t found = fido_storage_rk_find_by_rp(rp_id_hash, rks, MAX_MATCHED_CREDS);
        for (size_t i = 0; i < found; i++) {
            matched_cred_t *m = &matched[match_count++];
            memset(m, 0, sizeof(*m));
            memcpy(m->cred_id, rks[i].cred_id, FIDO_RK_CRED_ID_LEN);
            m->cred_id_len = FIDO_RK_CRED_ID_LEN;
            memcpy(m->priv_key, rks[i].priv_key, 32);
            m->is_rk = true;
            m->user_id_len = rks[i].user_id_len;
            memcpy(m->user_id, rks[i].user_id, rks[i].user_id_len);
            memcpy(m->user_name, rks[i].user_name, sizeof(m->user_name));
            memcpy(m->user_display_name, rks[i].user_display_name, sizeof(m->user_display_name));
        }
    }

    if (match_count == 0) {
        ESP_LOGI(TAG, "GetAssertion: no matching credentials for RP '%.*s'", (int)rp_id_len, rp_id);
        return make_err(resp, CTAP2_ERR_NO_CREDENTIALS);
    }

    if (opt_up) {
        fido_up_result_t up_res = fido_ui_wait_up(cid);
        if (up_res == FIDO_UP_CANCELLED) return make_err(resp, CTAP2_ERR_KEEPALIVE_CANCEL);
        if (up_res == FIDO_UP_TIMEOUT)   return make_err(resp, CTAP2_ERR_USER_ACTION_TIMEOUT);
        ctaphid_send_keepalive(cid, CTAPHID_STATUS_PROCESSING);
    }

    bool include_user = !has_allow_list;
    size_t num_creds_field = (!has_allow_list && match_count > 1) ? match_count : 0;

    if (num_creds_field > 1) {
        s_assert_state.active = true;
        s_assert_state.expire_ms = fido_ui_uptime_ms() + 30000;
        memcpy(s_assert_state.rp_id_hash, rp_id_hash, 32);
        memcpy(s_assert_state.client_data_hash, client_data_hash, 32);
        s_assert_state.up = opt_up;
        s_assert_state.uv = uv;
        s_assert_state.include_user = include_user;
        s_assert_state.total = match_count;
        s_assert_state.next_idx = 1;
        memcpy(s_assert_state.creds, matched, sizeof(matched_cred_t) * match_count);
    }

    ESP_LOGI(TAG, "GetAssertion: signing for RP '%.*s' (matches=%u, uv=%d)",
             (int)rp_id_len, rp_id, (unsigned)match_count, uv);

    size_t rlen = build_assertion_resp(&matched[0], rp_id_hash, client_data_hash,
                                       opt_up, uv, include_user, num_creds_field,
                                       resp, resp_cap);
    memset(matched, 0, sizeof(matched));
    if (rlen > 0 && resp[0] == CTAP2_OK && opt_up) {
        fido_ui_notify_success();
    }
    return rlen;
}

// ---------------- 0x08 authenticatorGetNextAssertion ----------------

static size_t cmd_get_next_assertion(uint8_t *resp, size_t resp_cap) {
    if (!s_assert_state.active ||
        s_assert_state.next_idx >= s_assert_state.total ||
        fido_ui_uptime_ms() > s_assert_state.expire_ms) {
        s_assert_state.active = false;
        return make_err(resp, CTAP2_ERR_NOT_ALLOWED);
    }

    size_t idx = s_assert_state.next_idx++;
    s_assert_state.expire_ms = fido_ui_uptime_ms() + 30000;
    size_t rlen = build_assertion_resp(&s_assert_state.creds[idx],
                                       s_assert_state.rp_id_hash,
                                       s_assert_state.client_data_hash,
                                       s_assert_state.up,
                                       s_assert_state.uv,
                                       s_assert_state.include_user,
                                       0, resp, resp_cap);
    if (s_assert_state.next_idx >= s_assert_state.total) {
        memset(&s_assert_state, 0, sizeof(s_assert_state));
    }
    return rlen;
}

// ---------------- 0x07 authenticatorReset ----------------

static size_t cmd_reset(uint32_t cid, uint8_t *resp) {
    s_assert_state.active = false;
    // CTAP2 spec: reset only allowed within 10 seconds of power-up
    if (fido_ui_uptime_ms() > 10000) {
        ESP_LOGW(TAG, "Reset rejected: >10s since boot");
        return make_err(resp, CTAP2_ERR_NOT_ALLOWED);
    }

    fido_up_result_t up_res = fido_ui_wait_up(cid);
    if (up_res == FIDO_UP_CANCELLED) return make_err(resp, CTAP2_ERR_KEEPALIVE_CANCEL);
    if (up_res == FIDO_UP_TIMEOUT)   return make_err(resp, CTAP2_ERR_USER_ACTION_TIMEOUT);

    ctaphid_send_keepalive(cid, CTAPHID_STATUS_PROCESSING);
    if (!fido_storage_reset()) {
        return make_err(resp, CTAP2_ERR_OPERATION_DENIED);
    }
    ctap2_init();
    fido_ui_notify_success();
    resp[0] = CTAP2_OK;
    return 1;
}

// ---------------- Main CTAP2 Dispatcher ----------------

size_t ctap2_process(uint32_t cid, const uint8_t *req, size_t req_len,
                     uint8_t *resp, size_t resp_cap) {
    if (req_len == 0 || resp_cap < 2) {
        return make_err(resp, CTAP1_ERR_INVALID_COMMAND);
    }

    uint8_t cmd = req[0];
    const uint8_t *params = req + 1;
    size_t params_len = req_len - 1;

    switch (cmd) {
        case CTAP2_CMD_GET_INFO:
            return cmd_get_info(resp, resp_cap);
        case CTAP2_CMD_CLIENT_PIN:
            return cmd_client_pin(params, params_len, resp, resp_cap);
        case CTAP2_CMD_MAKE_CREDENTIAL:
            return cmd_make_credential(cid, params, params_len, resp, resp_cap);
        case CTAP2_CMD_GET_ASSERTION:
            return cmd_get_assertion(cid, params, params_len, resp, resp_cap);
        case CTAP2_CMD_GET_NEXT_ASSERT:
            return cmd_get_next_assertion(resp, resp_cap);
        case CTAP2_CMD_RESET:
            return cmd_reset(cid, resp);
        default:
            ESP_LOGW(TAG, "Unsupported CTAP2 command: 0x%02X", cmd);
            return make_err(resp, CTAP1_ERR_INVALID_COMMAND);
    }
}
