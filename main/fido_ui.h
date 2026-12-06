#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    FIDO_UP_OK = 0,
    FIDO_UP_TIMEOUT,
    FIDO_UP_CANCELLED,
} fido_up_result_t;

void fido_ui_init(void);
fido_up_result_t fido_ui_wait_up(uint32_t cid);
void fido_ui_notify_success(void);
void fido_ui_set_admin_mode(bool active);
void fido_ui_wink(void);
uint32_t fido_ui_uptime_ms(void);

#ifdef __cplusplus
}
#endif
