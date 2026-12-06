#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// CBOR major types (top 3 bits of initial byte)
#define CBOR_MT_UINT   0
#define CBOR_MT_NEGINT 1
#define CBOR_MT_BYTES  2
#define CBOR_MT_TEXT   3
#define CBOR_MT_ARRAY  4
#define CBOR_MT_MAP    5
#define CBOR_MT_TAG    6
#define CBOR_MT_SIMPLE 7

// -------- Encoder --------
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool overflow;
} cbor_enc_t;

void cbor_enc_init(cbor_enc_t *enc, uint8_t *buf, size_t cap);
void cbor_enc_uint(cbor_enc_t *enc, uint64_t val);
void cbor_enc_int(cbor_enc_t *enc, int64_t val);
void cbor_enc_bytes(cbor_enc_t *enc, const uint8_t *data, size_t len);
void cbor_enc_text(cbor_enc_t *enc, const char *str);
void cbor_enc_text_len(cbor_enc_t *enc, const char *str, size_t len);
void cbor_enc_array(cbor_enc_t *enc, size_t count);
void cbor_enc_map(cbor_enc_t *enc, size_t pairs);
void cbor_enc_bool(cbor_enc_t *enc, bool val);
void cbor_enc_null(cbor_enc_t *enc);
void cbor_enc_raw(cbor_enc_t *enc, const uint8_t *raw, size_t len);

// -------- Decoder --------
typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} cbor_dec_t;

void cbor_dec_init(cbor_dec_t *dec, const uint8_t *buf, size_t len);
bool cbor_dec_eof(const cbor_dec_t *dec);
int  cbor_dec_peek_type(const cbor_dec_t *dec); // returns major type 0..7 or -1 on EOF

bool cbor_dec_uint(cbor_dec_t *dec, uint64_t *val);
bool cbor_dec_int(cbor_dec_t *dec, int64_t *val);
bool cbor_dec_bytes(cbor_dec_t *dec, const uint8_t **ptr, size_t *len);
bool cbor_dec_text(cbor_dec_t *dec, const char **ptr, size_t *len);
bool cbor_dec_array(cbor_dec_t *dec, size_t *count);
bool cbor_dec_map(cbor_dec_t *dec, size_t *pairs);
bool cbor_dec_bool(cbor_dec_t *dec, bool *val);
bool cbor_dec_skip(cbor_dec_t *dec);

#ifdef __cplusplus
}
#endif
