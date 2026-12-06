#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void ctap2_init(void);

// Processes a CTAP2 CBOR request (req[0] = command byte, req[1..] = CBOR params).
// Writes status byte at resp[0] and optional CBOR response at resp[1..].
// Returns total response length (>= 1).
size_t ctap2_process(uint32_t cid, const uint8_t *req, size_t req_len,
                     uint8_t *resp, size_t resp_cap);

#ifdef __cplusplus
}
#endif
