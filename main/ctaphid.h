#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CTAPHID_STATUS_PROCESSING 0x01
#define CTAPHID_STATUS_UPNEEDED   0x02

// Starts TinyUSB FIDO2 HID device and CTAPHID worker task
bool ctaphid_init(void);

// Called by CTAP2 layer to send keepalive while processing or waiting for button press
void ctaphid_send_keepalive(uint32_t cid, uint8_t status);

// Returns true if host sent CTAPHID_CANCEL for the active transaction
bool ctaphid_is_cancelled(void);

#ifdef __cplusplus
}
#endif
