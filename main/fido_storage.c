#include "fido_storage.h"
#include "fido_crypto.h"
#include "sdkconfig.h"
#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "fido_storage";

#define NS_SYS          "fido_sys"
#define NS_RK           "fido_rk"
#define RK_MAGIC        0x4649444FUL
#define SEALED_VERSION  0x01

static uint8_t  s_master_key[32];
static uint32_t s_sign_count = 0;
static uint32_t s_rk_seq = 0;
static bool     s_pin_set = false;
static uint8_t  s_pin_hash[16];
static uint8_t  s_pin_retries = FIDO_PIN_MAX_RETRIES;

static void rk_slot_key(int slot, char out[8]) {
    snprintf(out, 8, "rk_%02d", slot);
}

static bool load_or_init_sys(void) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_SYS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open %s failed: %s", NS_SYS, esp_err_to_name(err));
        return false;
    }

    size_t len = sizeof(s_master_key);
    err = nvs_get_blob(h, "master", s_master_key, &len);
    if (err != ESP_OK || len != sizeof(s_master_key)) {
        ESP_LOGI(TAG, "Generating new device master key");
        fido_random(s_master_key, sizeof(s_master_key));
        if (nvs_set_blob(h, "master", s_master_key, sizeof(s_master_key)) != ESP_OK) {
            nvs_close(h);
            return false;
        }
        s_sign_count = 0;
        s_rk_seq = 0;
        s_pin_set = false;
        memset(s_pin_hash, 0, sizeof(s_pin_hash));
        s_pin_retries = FIDO_PIN_MAX_RETRIES;

        nvs_set_u32(h, "sign_cnt", s_sign_count);
        nvs_set_u32(h, "rk_seq", s_rk_seq);
        nvs_set_u8(h, "pin_set", 0);
        nvs_set_u8(h, "pin_ret", s_pin_retries);
        nvs_commit(h);
    } else {
        if (nvs_get_u32(h, "sign_cnt", &s_sign_count) != ESP_OK) s_sign_count = 0;
        if (nvs_get_u32(h, "rk_seq", &s_rk_seq) != ESP_OK) s_rk_seq = 0;
        uint8_t ps = 0;
        if (nvs_get_u8(h, "pin_set", &ps) == ESP_OK && ps == 1) {
            size_t ph_len = sizeof(s_pin_hash);
            if (nvs_get_blob(h, "pin_hash", s_pin_hash, &ph_len) == ESP_OK && ph_len == 16) {
                s_pin_set = true;
            }
        }
        if (nvs_get_u8(h, "pin_ret", &s_pin_retries) != ESP_OK) {
            s_pin_retries = FIDO_PIN_MAX_RETRIES;
        }
    }

    nvs_close(h);
    return true;
}

bool fido_storage_init(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS truncated/new version, erasing...");
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_flash_init failed: %s", esp_err_to_name(err));
        return false;
    }
    return load_or_init_sys();
}

bool fido_storage_reset(void) {
    ESP_LOGW(TAG, "Factory reset: erasing all FIDO credentials and PIN!");
    nvs_handle_t h;
    if (nvs_open(NS_RK, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_all(h);
        nvs_commit(h);
        nvs_close(h);
    }
    if (nvs_open(NS_SYS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_all(h);
        nvs_commit(h);
        nvs_close(h);
    }
    s_pin_set = false;
    memset(s_pin_hash, 0, sizeof(s_pin_hash));
    s_pin_retries = FIDO_PIN_MAX_RETRIES;
    s_sign_count = 0;
    s_rk_seq = 0;
    return load_or_init_sys();
}

uint32_t fido_storage_next_sign_count(void) {
    s_sign_count++;
    nvs_handle_t h;
    if (nvs_open(NS_SYS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u32(h, "sign_cnt", s_sign_count);
        nvs_commit(h);
        nvs_close(h);
    }
    return s_sign_count;
}

bool fido_storage_pin_is_set(void) {
    return s_pin_set;
}

uint8_t fido_storage_pin_get_retries(void) {
    return s_pin_retries;
}

bool fido_storage_pin_set_retries(uint8_t retries) {
    s_pin_retries = retries;
    nvs_handle_t h;
    if (nvs_open(NS_SYS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_u8(h, "pin_ret", retries);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

bool fido_storage_pin_set(const uint8_t pin_hash_16[16]) {
    nvs_handle_t h;
    if (nvs_open(NS_SYS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, "pin_hash", pin_hash_16, 16);
    if (err == ESP_OK) err = nvs_set_u8(h, "pin_set", 1);
    if (err == ESP_OK) err = nvs_set_u8(h, "pin_ret", FIDO_PIN_MAX_RETRIES);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) {
        memcpy(s_pin_hash, pin_hash_16, 16);
        s_pin_set = true;
        s_pin_retries = FIDO_PIN_MAX_RETRIES;
        return true;
    }
    return false;
}

bool fido_storage_pin_verify(const uint8_t pin_hash_16[16]) {
    if (!s_pin_set) return false;
    return fido_ct_equal(s_pin_hash, pin_hash_16, 16);
}

bool fido_storage_seal_cred(const uint8_t rp_id_hash[32],
                            const uint8_t priv_key[32],
                            uint8_t cred_id_out[FIDO_SEALED_CRED_LEN]) {
    cred_id_out[0] = SEALED_VERSION;
    uint8_t *nonce = cred_id_out + 1;
    uint8_t *ct_tag = cred_id_out + 13;
    fido_random(nonce, 12);
    return fido_aes256_gcm_encrypt(s_master_key, nonce,
                                   rp_id_hash, 32,
                                   priv_key, 32,
                                   ct_tag);
}

bool fido_storage_unseal_cred(const uint8_t rp_id_hash[32],
                              const uint8_t *cred_id, size_t cred_id_len,
                              uint8_t priv_key_out[32]) {
    if (cred_id_len != FIDO_SEALED_CRED_LEN || cred_id[0] != SEALED_VERSION) {
        return false;
    }
    const uint8_t *nonce = cred_id + 1;
    const uint8_t *ct_tag = cred_id + 13;
    return fido_aes256_gcm_decrypt(s_master_key, nonce,
                                   rp_id_hash, 32,
                                   ct_tag, 32 + 16,
                                   priv_key_out);
}

bool fido_storage_rk_save(const fido_rk_entry_t *entry_in) {
    nvs_handle_t h;
    if (nvs_open(NS_RK, NVS_READWRITE, &h) != ESP_OK) return false;

    int target_slot = -1;
    int first_free = -1;
    fido_rk_entry_t tmp;

    for (int i = 0; i < FIDO_MAX_RK_SLOTS; i++) {
        char key[8];
        rk_slot_key(i, key);
        size_t len = sizeof(tmp);
        if (nvs_get_blob(h, key, &tmp, &len) == ESP_OK && len == sizeof(tmp) && tmp.magic == RK_MAGIC) {
            if (memcmp(tmp.rp_id_hash, entry_in->rp_id_hash, 32) == 0 &&
                tmp.user_id_len == entry_in->user_id_len &&
                memcmp(tmp.user_id, entry_in->user_id, tmp.user_id_len) == 0) {
                target_slot = i;
                break;
            }
        } else if (first_free < 0) {
            first_free = i;
        }
    }

    if (target_slot < 0) {
        target_slot = first_free;
    }
    if (target_slot < 0) {
        nvs_close(h);
        return false; // Store full
    }

    fido_rk_entry_t entry = *entry_in;
    entry.magic = RK_MAGIC;
    s_rk_seq++;
    entry.created_seq = s_rk_seq;

    char key[8];
    rk_slot_key(target_slot, key);
    esp_err_t err = nvs_set_blob(h, key, &entry, sizeof(entry));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);

    if (err == ESP_OK) {
        nvs_handle_t hs;
        if (nvs_open(NS_SYS, NVS_READWRITE, &hs) == ESP_OK) {
            nvs_set_u32(hs, "rk_seq", s_rk_seq);
            nvs_commit(hs);
            nvs_close(hs);
        }
        return true;
    }
    return false;
}

bool fido_storage_rk_find_by_cred_id(const uint8_t rp_id_hash[32],
                                     const uint8_t *cred_id, size_t cred_id_len,
                                     fido_rk_entry_t *out) {
    if (cred_id_len != FIDO_RK_CRED_ID_LEN) return false;
    nvs_handle_t h;
    if (nvs_open(NS_RK, NVS_READONLY, &h) != ESP_OK) return false;

    fido_rk_entry_t tmp;
    bool found = false;
    for (int i = 0; i < FIDO_MAX_RK_SLOTS; i++) {
        char key[8];
        rk_slot_key(i, key);
        size_t len = sizeof(tmp);
        if (nvs_get_blob(h, key, &tmp, &len) == ESP_OK && len == sizeof(tmp) && tmp.magic == RK_MAGIC) {
            if (memcmp(tmp.rp_id_hash, rp_id_hash, 32) == 0 &&
                memcmp(tmp.cred_id, cred_id, FIDO_RK_CRED_ID_LEN) == 0) {
                if (out) *out = tmp;
                found = true;
                break;
            }
        }
    }
    nvs_close(h);
    return found;
}

size_t fido_storage_rk_find_by_rp(const uint8_t rp_id_hash[32],
                                  fido_rk_entry_t *out_list, size_t max_items) {
    nvs_handle_t h;
    if (nvs_open(NS_RK, NVS_READONLY, &h) != ESP_OK) return 0;

    size_t count = 0;
    fido_rk_entry_t tmp;
    for (int i = 0; i < FIDO_MAX_RK_SLOTS && count < max_items; i++) {
        char key[8];
        rk_slot_key(i, key);
        size_t len = sizeof(tmp);
        if (nvs_get_blob(h, key, &tmp, &len) == ESP_OK && len == sizeof(tmp) && tmp.magic == RK_MAGIC) {
            if (memcmp(tmp.rp_id_hash, rp_id_hash, 32) == 0) {
                out_list[count++] = tmp;
            }
        }
    }
    nvs_close(h);

    // Sort newest first (descending created_seq) per CTAP2 spec
    for (size_t i = 0; i < count; i++) {
        for (size_t j = i + 1; j < count; j++) {
            if (out_list[j].created_seq > out_list[i].created_seq) {
                fido_rk_entry_t swap = out_list[i];
                out_list[i] = out_list[j];
                out_list[j] = swap;
            }
        }
    }
    return count;
}

size_t fido_storage_rk_list_all(fido_rk_entry_t *out_list, int *out_slots, size_t max_items) {
    nvs_handle_t h;
    if (nvs_open(NS_RK, NVS_READONLY, &h) != ESP_OK) return 0;

    size_t count = 0;
    fido_rk_entry_t tmp;
    for (int i = 0; i < FIDO_MAX_RK_SLOTS && count < max_items; i++) {
        char key[8];
        rk_slot_key(i, key);
        size_t len = sizeof(tmp);
        if (nvs_get_blob(h, key, &tmp, &len) == ESP_OK && len == sizeof(tmp) && tmp.magic == RK_MAGIC) {
            out_list[count] = tmp;
            if (out_slots) out_slots[count] = i;
            count++;
        }
    }
    nvs_close(h);
    return count;
}

bool fido_storage_rk_delete_slot(int slot) {
    if (slot < 0 || slot >= FIDO_MAX_RK_SLOTS) return false;
    nvs_handle_t h;
    if (nvs_open(NS_RK, NVS_READWRITE, &h) != ESP_OK) return false;
    char key[8];
    rk_slot_key(slot, key);
    esp_err_t err = nvs_erase_key(h, key);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

void fido_storage_wifi_get(char ssid_out[33], char pass_out[65]) {
    snprintf(ssid_out, 33, "%s", CONFIG_FIDO_ADMIN_WIFI_SSID);
    snprintf(pass_out, 65, "%s", CONFIG_FIDO_ADMIN_WIFI_PASS);

    nvs_handle_t h;
    if (nvs_open(NS_SYS, NVS_READONLY, &h) != ESP_OK) return;

    size_t slen = 33;
    char tmp_ssid[33];
    if (nvs_get_str(h, "wifi_ssid", tmp_ssid, &slen) == ESP_OK && tmp_ssid[0] != '\0') {
        memcpy(ssid_out, tmp_ssid, 33);
    }

    size_t plen = 65;
    char tmp_pass[65];
    if (nvs_get_str(h, "wifi_pass", tmp_pass, &plen) == ESP_OK && strlen(tmp_pass) >= 8) {
        memcpy(pass_out, tmp_pass, 65);
    }

    nvs_close(h);
}

bool fido_storage_wifi_set(const char *ssid, const char *pass) {
    if (!ssid || !pass) return false;
    size_t slen = strlen(ssid);
    size_t plen = strlen(pass);
    if (slen == 0 || slen > 32 || plen < 8 || plen > 63) return false;

    nvs_handle_t h;
    if (nvs_open(NS_SYS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_str(h, "wifi_ssid", ssid);
    if (err == ESP_OK) err = nvs_set_str(h, "wifi_pass", pass);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}
