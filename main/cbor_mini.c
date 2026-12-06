#include "cbor_mini.h"
#include <string.h>

// ---------------- Encoder ----------------

void cbor_enc_init(cbor_enc_t *enc, uint8_t *buf, size_t cap) {
    enc->buf = buf;
    enc->cap = cap;
    enc->len = 0;
    enc->overflow = false;
}

static void enc_put_byte(cbor_enc_t *enc, uint8_t b) {
    if (enc->len < enc->cap) {
        enc->buf[enc->len++] = b;
    } else {
        enc->overflow = true;
    }
}

static void enc_put_bytes(cbor_enc_t *enc, const uint8_t *data, size_t len) {
    if (enc->len + len <= enc->cap) {
        if (len > 0) {
            memcpy(enc->buf + enc->len, data, len);
            enc->len += len;
        }
    } else {
        enc->overflow = true;
    }
}

static void enc_head(cbor_enc_t *enc, uint8_t major, uint64_t val) {
    uint8_t mt = (uint8_t)(major << 5);
    if (val < 24) {
        enc_put_byte(enc, (uint8_t)(mt | val));
    } else if (val <= 0xFF) {
        enc_put_byte(enc, (uint8_t)(mt | 24));
        enc_put_byte(enc, (uint8_t)val);
    } else if (val <= 0xFFFF) {
        enc_put_byte(enc, (uint8_t)(mt | 25));
        enc_put_byte(enc, (uint8_t)(val >> 8));
        enc_put_byte(enc, (uint8_t)val);
    } else if (val <= 0xFFFFFFFFULL) {
        enc_put_byte(enc, (uint8_t)(mt | 26));
        enc_put_byte(enc, (uint8_t)(val >> 24));
        enc_put_byte(enc, (uint8_t)(val >> 16));
        enc_put_byte(enc, (uint8_t)(val >> 8));
        enc_put_byte(enc, (uint8_t)val);
    } else {
        enc_put_byte(enc, (uint8_t)(mt | 27));
        for (int i = 7; i >= 0; i--) {
            enc_put_byte(enc, (uint8_t)(val >> (i * 8)));
        }
    }
}

void cbor_enc_uint(cbor_enc_t *enc, uint64_t val) {
    enc_head(enc, CBOR_MT_UINT, val);
}

void cbor_enc_int(cbor_enc_t *enc, int64_t val) {
    if (val >= 0) {
        enc_head(enc, CBOR_MT_UINT, (uint64_t)val);
    } else {
        enc_head(enc, CBOR_MT_NEGINT, (uint64_t)(-1 - val));
    }
}

void cbor_enc_bytes(cbor_enc_t *enc, const uint8_t *data, size_t len) {
    enc_head(enc, CBOR_MT_BYTES, len);
    enc_put_bytes(enc, data, len);
}

void cbor_enc_text(cbor_enc_t *enc, const char *str) {
    cbor_enc_text_len(enc, str, strlen(str));
}

void cbor_enc_text_len(cbor_enc_t *enc, const char *str, size_t len) {
    enc_head(enc, CBOR_MT_TEXT, len);
    enc_put_bytes(enc, (const uint8_t *)str, len);
}

void cbor_enc_array(cbor_enc_t *enc, size_t count) {
    enc_head(enc, CBOR_MT_ARRAY, count);
}

void cbor_enc_map(cbor_enc_t *enc, size_t pairs) {
    enc_head(enc, CBOR_MT_MAP, pairs);
}

void cbor_enc_bool(cbor_enc_t *enc, bool val) {
    enc_put_byte(enc, val ? 0xF5 : 0xF4);
}

void cbor_enc_null(cbor_enc_t *enc) {
    enc_put_byte(enc, 0xF6);
}

void cbor_enc_raw(cbor_enc_t *enc, const uint8_t *raw, size_t len) {
    enc_put_bytes(enc, raw, len);
}

// ---------------- Decoder ----------------

void cbor_dec_init(cbor_dec_t *dec, const uint8_t *buf, size_t len) {
    dec->buf = buf;
    dec->len = len;
    dec->pos = 0;
}

bool cbor_dec_eof(const cbor_dec_t *dec) {
    return dec->pos >= dec->len;
}

int cbor_dec_peek_type(const cbor_dec_t *dec) {
    if (dec->pos >= dec->len) return -1;
    return (dec->buf[dec->pos] >> 5) & 0x07;
}

static bool dec_head(cbor_dec_t *dec, uint8_t *major, uint64_t *val) {
    if (dec->pos >= dec->len) return false;
    uint8_t ib = dec->buf[dec->pos++];
    *major = (ib >> 5) & 0x07;
    uint8_t ai = ib & 0x1F;

    if (ai < 24) {
        *val = ai;
        return true;
    } else if (ai == 24) {
        if (dec->pos + 1 > dec->len) return false;
        *val = dec->buf[dec->pos++];
        return true;
    } else if (ai == 25) {
        if (dec->pos + 2 > dec->len) return false;
        *val = ((uint64_t)dec->buf[dec->pos] << 8) | dec->buf[dec->pos + 1];
        dec->pos += 2;
        return true;
    } else if (ai == 26) {
        if (dec->pos + 4 > dec->len) return false;
        *val = ((uint64_t)dec->buf[dec->pos] << 24) |
               ((uint64_t)dec->buf[dec->pos + 1] << 16) |
               ((uint64_t)dec->buf[dec->pos + 2] << 8) |
               ((uint64_t)dec->buf[dec->pos + 3]);
        dec->pos += 4;
        return true;
    } else if (ai == 27) {
        if (dec->pos + 8 > dec->len) return false;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | dec->buf[dec->pos + i];
        }
        dec->pos += 8;
        *val = v;
        return true;
    }
    return false; // indefinite length not supported in CTAP2 canonical CBOR
}

bool cbor_dec_uint(cbor_dec_t *dec, uint64_t *val) {
    uint8_t major;
    size_t saved = dec->pos;
    if (!dec_head(dec, &major, val) || major != CBOR_MT_UINT) {
        dec->pos = saved;
        return false;
    }
    return true;
}

bool cbor_dec_int(cbor_dec_t *dec, int64_t *val) {
    uint8_t major;
    uint64_t uval;
    size_t saved = dec->pos;
    if (!dec_head(dec, &major, &uval)) {
        dec->pos = saved;
        return false;
    }
    if (major == CBOR_MT_UINT) {
        if (uval > INT64_MAX) { dec->pos = saved; return false; }
        *val = (int64_t)uval;
        return true;
    } else if (major == CBOR_MT_NEGINT) {
        if (uval > INT64_MAX) { dec->pos = saved; return false; }
        *val = -1 - (int64_t)uval;
        return true;
    }
    dec->pos = saved;
    return false;
}

bool cbor_dec_bytes(cbor_dec_t *dec, const uint8_t **ptr, size_t *len) {
    uint8_t major;
    uint64_t uval;
    size_t saved = dec->pos;
    if (!dec_head(dec, &major, &uval) || major != CBOR_MT_BYTES) {
        dec->pos = saved;
        return false;
    }
    if (uval > dec->len - dec->pos) {
        dec->pos = saved;
        return false;
    }
    *ptr = dec->buf + dec->pos;
    *len = (size_t)uval;
    dec->pos += (size_t)uval;
    return true;
}

bool cbor_dec_text(cbor_dec_t *dec, const char **ptr, size_t *len) {
    uint8_t major;
    uint64_t uval;
    size_t saved = dec->pos;
    if (!dec_head(dec, &major, &uval) || major != CBOR_MT_TEXT) {
        dec->pos = saved;
        return false;
    }
    if (uval > dec->len - dec->pos) {
        dec->pos = saved;
        return false;
    }
    *ptr = (const char *)(dec->buf + dec->pos);
    *len = (size_t)uval;
    dec->pos += (size_t)uval;
    return true;
}

bool cbor_dec_array(cbor_dec_t *dec, size_t *count) {
    uint8_t major;
    uint64_t uval;
    size_t saved = dec->pos;
    if (!dec_head(dec, &major, &uval) || major != CBOR_MT_ARRAY) {
        dec->pos = saved;
        return false;
    }
    *count = (size_t)uval;
    return true;
}

bool cbor_dec_map(cbor_dec_t *dec, size_t *pairs) {
    uint8_t major;
    uint64_t uval;
    size_t saved = dec->pos;
    if (!dec_head(dec, &major, &uval) || major != CBOR_MT_MAP) {
        dec->pos = saved;
        return false;
    }
    *pairs = (size_t)uval;
    return true;
}

bool cbor_dec_bool(cbor_dec_t *dec, bool *val) {
    if (dec->pos >= dec->len) return false;
    uint8_t b = dec->buf[dec->pos];
    if (b == 0xF4) { *val = false; dec->pos++; return true; }
    if (b == 0xF5) { *val = true;  dec->pos++; return true; }
    return false;
}

static bool dec_skip_depth(cbor_dec_t *dec, int depth) {
    if (depth > 16) return false;
    uint8_t major;
    uint64_t val;
    if (!dec_head(dec, &major, &val)) return false;

    switch (major) {
        case CBOR_MT_UINT:
        case CBOR_MT_NEGINT:
        case CBOR_MT_SIMPLE:
            return true;
        case CBOR_MT_BYTES:
        case CBOR_MT_TEXT:
            if (val > dec->len - dec->pos) return false;
            dec->pos += (size_t)val;
            return true;
        case CBOR_MT_ARRAY:
            for (uint64_t i = 0; i < val; i++) {
                if (!dec_skip_depth(dec, depth + 1)) return false;
            }
            return true;
        case CBOR_MT_MAP:
            for (uint64_t i = 0; i < val; i++) {
                if (!dec_skip_depth(dec, depth + 1)) return false;
                if (!dec_skip_depth(dec, depth + 1)) return false;
            }
            return true;
        case CBOR_MT_TAG:
            return dec_skip_depth(dec, depth + 1);
        default:
            return false;
    }
}

bool cbor_dec_skip(cbor_dec_t *dec) {
    return dec_skip_depth(dec, 0);
}
