#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIDO_MAX_RK_SLOTS       64
#define FIDO_SEALED_CRED_LEN    61
#define FIDO_RK_CRED_ID_LEN     32
#define FIDO_MAX_USER_ID_LEN    64
#define FIDO_MAX_STR_LEN        64
#define FIDO_PIN_MAX_RETRIES    8

typedef struct {
    uint32_t magic;
    uint32_t created_seq;
    uint8_t  rp_id_hash[32];
    uint8_t  cred_id[FIDO_RK_CRED_ID_LEN];
    uint8_t  priv_key[32];
    uint8_t  user_id[FIDO_MAX_USER_ID_LEN];
    uint8_t  user_id_len;
    char     rp_id[FIDO_MAX_STR_LEN + 1];
    char     user_name[FIDO_MAX_STR_LEN + 1];
    char     user_display_name[FIDO_MAX_STR_LEN + 1];
} fido_rk_entry_t;

bool fido_storage_init(void);
bool fido_storage_reset(void);

uint32_t fido_storage_next_sign_count(void);

// PIN state
bool    fido_storage_pin_is_set(void);
uint8_t fido_storage_pin_get_retries(void);
bool    fido_storage_pin_set_retries(uint8_t retries);
bool    fido_storage_pin_set(const uint8_t pin_hash_16[16]);
bool    fido_storage_pin_verify(const uint8_t pin_hash_16[16]);

// Non-resident (sealed) credentials
bool fido_storage_seal_cred(const uint8_t rp_id_hash[32],
                            const uint8_t priv_key[32],
                            uint8_t cred_id_out[FIDO_SEALED_CRED_LEN]);
bool fido_storage_unseal_cred(const uint8_t rp_id_hash[32],
                              const uint8_t *cred_id, size_t cred_id_len,
                              uint8_t priv_key_out[32]);

// Resident keys (Discoverable Credentials)
bool   fido_storage_rk_save(const fido_rk_entry_t *entry);
bool   fido_storage_rk_find_by_cred_id(const uint8_t rp_id_hash[32],
                                       const uint8_t *cred_id, size_t cred_id_len,
                                       fido_rk_entry_t *out);
// Finds all resident keys matching rp_id_hash, sorted newest-first. Returns count found.
size_t fido_storage_rk_find_by_rp(const uint8_t rp_id_hash[32],
                                  fido_rk_entry_t *out_list, size_t max_items);

// Lists all stored resident keys with their NVS slot indices (0..FIDO_MAX_RK_SLOTS-1).
size_t fido_storage_rk_list_all(fido_rk_entry_t *out_list, int *out_slots, size_t max_items);

// Deletes a single resident key by its NVS slot index.
bool   fido_storage_rk_delete_slot(int slot);

// Admin Wi-Fi credentials (stored in NVS, falls back to Kconfig defaults)
void   fido_storage_wifi_get(char ssid_out[33], char pass_out[65]);
bool   fido_storage_wifi_set(const char *ssid, const char *pass);

#ifdef __cplusplus
}
#endif
