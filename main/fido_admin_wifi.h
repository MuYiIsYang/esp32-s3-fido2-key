#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// Starts temporary Wi-Fi AP ("S3-Key-Admin") + HTTP server at 192.168.4.1
bool fido_admin_wifi_start(void);

// Stops HTTP server + Wi-Fi AP
void fido_admin_wifi_stop(void);

// Returns true if Admin Wi-Fi AP is currently running
bool fido_admin_wifi_is_active(void);

#ifdef __cplusplus
}
#endif
