#include "ctaphid.h"
#include "ctap2.h"
#include "fido_ui.h"

#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "class/hid/hid_device.h"

static const char *TAG = "ctaphid";

#define CTAPHID_PKT_SIZE        64
#define CTAPHID_MAX_MSG_SIZE    1536
#define CTAPHID_BROADCAST_CID   0xFFFFFFFFUL

#define CTAPHID_CMD_PING        0x81
#define CTAPHID_CMD_MSG         0x83
#define CTAPHID_CMD_INIT        0x86
#define CTAPHID_CMD_WINK        0x88
#define CTAPHID_CMD_CBOR        0x90
#define CTAPHID_CMD_CANCEL      0x91
#define CTAPHID_CMD_KEEPALIVE   0xBB
#define CTAPHID_CMD_ERROR       0xBF

#define CTAPHID_ERR_INVALID_CMD     0x01
#define CTAPHID_ERR_INVALID_PAR     0x02
#define CTAPHID_ERR_INVALID_LEN     0x03
#define CTAPHID_ERR_INVALID_SEQ     0x04
#define CTAPHID_ERR_MSG_TIMEOUT     0x05
#define CTAPHID_ERR_CHANNEL_BUSY    0x06
#define CTAPHID_ERR_INVALID_CHANNEL 0x0B

#define CTAPHID_CAP_WINK        0x01
#define CTAPHID_CAP_CBOR        0x04
#define CTAPHID_CAP_NMSG        0x08

// ---------------- USB Descriptors ----------------

#define TUSB_DESC_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN)

static const uint8_t s_fido_hid_report_desc[] = {
    0x06, 0xD0, 0xF1,       // Usage Page (FIDO Alliance)
    0x09, 0x01,             // Usage (U2F HID Authenticator Device)
    0xA1, 0x01,             // Collection (Application)
    0x09, 0x20,             //   Usage (Input Report Data)
    0x15, 0x00,             //   Logical Minimum (0)
    0x26, 0xFF, 0x00,       //   Logical Maximum (255)
    0x75, 0x08,             //   Report Size (8)
    0x95, 0x40,             //   Report Count (64)
    0x81, 0x02,             //   Input (Data, Var, Abs)
    0x09, 0x21,             //   Usage (Output Report Data)
    0x15, 0x00,             //   Logical Minimum (0)
    0x26, 0xFF, 0x00,       //   Logical Maximum (255)
    0x75, 0x08,             //   Report Size (8)
    0x95, 0x40,             //   Report Count (64)
    0x91, 0x02,             //   Output (Data, Var, Abs)
    0xC0                    // End Collection
};

static const tusb_desc_device_t s_device_desc = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = 0x0200,
    .bDeviceClass       = 0x00,
    .bDeviceSubClass    = 0x00,
    .bDeviceProtocol    = 0x00,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor           = 0x303A, // Espressif VID
    .idProduct          = 0x400F, // S3 FIDO2 Security Key PID
    .bcdDevice          = 0x0100,
    .iManufacturer      = 0x01,
    .iProduct           = 0x02,
    .iSerialNumber      = 0x03,
    .bNumConfigurations = 0x01
};

static const uint8_t s_config_desc[] = {
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, TUSB_DESC_TOTAL_LEN, TUSB_DESC_CONFIG_ATT_REMOTE_WAKEUP, 100),
    TUD_HID_INOUT_DESCRIPTOR(0, 4, HID_ITF_PROTOCOL_NONE,
                             sizeof(s_fido_hid_report_desc),
                             0x01, 0x81, CTAPHID_PKT_SIZE, 5),
};

static const char *s_string_desc[] = {
    (const char[]){0x09, 0x04}, // 0: English (US)
    "ESP32-S3 DIY",             // 1: Manufacturer
    "S3 FIDO2 Security Key",    // 2: Product
    "S3KEY-0001",               // 3: Serial
    "FIDO2 CTAPHID",            // 4: HID Interface
};

// TinyUSB HID callbacks
uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) {
    (void)instance;
    return s_fido_hid_report_desc;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id,
                               hid_report_type_t report_type,
                               uint8_t *buffer, uint16_t reqlen) {
    (void)instance; (void)report_id; (void)report_type; (void)buffer; (void)reqlen;
    return 0;
}

// ---------------- CTAPHID State & Queue ----------------

typedef struct {
    uint8_t data[CTAPHID_PKT_SIZE];
} hid_pkt_t;

static QueueHandle_t s_rx_queue = NULL;
static volatile uint32_t s_active_cbor_cid = 0;
static volatile bool s_cancel_flag = false;

static uint32_t s_next_cid = 1;
static uint8_t s_req_buf[CTAPHID_MAX_MSG_SIZE];
static uint8_t s_resp_buf[CTAPHID_MAX_MSG_SIZE];

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id,
                           hid_report_type_t report_type,
                           uint8_t const *buffer, uint16_t bufsize) {
    (void)instance; (void)report_id; (void)report_type;
    if (bufsize < CTAPHID_PKT_SIZE || s_rx_queue == NULL) return;

    // Detect immediate CTAPHID_CANCEL while a CBOR command is running
    uint32_t cid = read_be32(buffer);
    if (buffer[4] == CTAPHID_CMD_CANCEL && s_active_cbor_cid != 0 && cid == s_active_cbor_cid) {
        s_cancel_flag = true;
        return;
    }

    hid_pkt_t pkt;
    memcpy(pkt.data, buffer, CTAPHID_PKT_SIZE);
    xQueueSend(s_rx_queue, &pkt, 0);
}

bool ctaphid_is_cancelled(void) {
    return s_cancel_flag;
}

static bool send_raw_pkt(const uint8_t pkt[CTAPHID_PKT_SIZE]) {
    int wait_ms = 0;
    while (!tud_hid_ready()) {
        vTaskDelay(pdMS_TO_TICKS(1));
        if (++wait_ms > 500) {
            ESP_LOGW(TAG, "HID TX timeout");
            return false;
        }
    }
    return tud_hid_report(0, pkt, CTAPHID_PKT_SIZE);
}

static void send_msg(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len) {
    uint8_t pkt[CTAPHID_PKT_SIZE];
    memset(pkt, 0, sizeof(pkt));
    write_be32(pkt, cid);
    pkt[4] = cmd | 0x80;
    pkt[5] = (uint8_t)((len >> 8) & 0xFF);
    pkt[6] = (uint8_t)(len & 0xFF);

    size_t chunk = (len > 57) ? 57 : len;
    if (chunk > 0) {
        memcpy(pkt + 7, data, chunk);
    }
    if (!send_raw_pkt(pkt)) return;

    size_t offset = chunk;
    uint8_t seq = 0;
    while (offset < len) {
        memset(pkt, 0, sizeof(pkt));
        write_be32(pkt, cid);
        pkt[4] = seq++;
        chunk = len - offset;
        if (chunk > 59) chunk = 59;
        memcpy(pkt + 5, data + offset, chunk);
        if (!send_raw_pkt(pkt)) return;
        offset += chunk;
    }
}

static void send_error(uint32_t cid, uint8_t err_code) {
    send_msg(cid, CTAPHID_CMD_ERROR, &err_code, 1);
}

void ctaphid_send_keepalive(uint32_t cid, uint8_t status) {
    send_msg(cid, CTAPHID_CMD_KEEPALIVE, &status, 1);
}

static void handle_message(uint32_t cid, uint8_t cmd, const uint8_t *payload, size_t len) {
    switch (cmd) {
        case CTAPHID_CMD_INIT: {
            if (len != 8) {
                send_error(cid, CTAPHID_ERR_INVALID_LEN);
                return;
            }
            uint32_t new_cid = cid;
            if (cid == CTAPHID_BROADCAST_CID) {
                new_cid = s_next_cid++;
                if (s_next_cid == 0 || s_next_cid == CTAPHID_BROADCAST_CID) {
                    s_next_cid = 1;
                }
            }
            uint8_t resp[17];
            memcpy(resp, payload, 8);        // 8-byte nonce echoed back
            write_be32(resp + 8, new_cid);   // allocated CID
            resp[12] = 2;                    // CTAPHID protocol version 2
            resp[13] = 1;                    // major version
            resp[14] = 0;                    // minor version
            resp[15] = 0;                    // build version
            resp[16] = CTAPHID_CAP_WINK | CTAPHID_CAP_CBOR | CTAPHID_CAP_NMSG;
            send_msg(cid, CTAPHID_CMD_INIT, resp, sizeof(resp));
            break;
        }
        case CTAPHID_CMD_PING: {
            if (cid == 0 || cid == CTAPHID_BROADCAST_CID) {
                send_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
                return;
            }
            send_msg(cid, CTAPHID_CMD_PING, payload, len);
            break;
        }
        case CTAPHID_CMD_WINK: {
            if (cid == 0 || cid == CTAPHID_BROADCAST_CID) {
                send_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
                return;
            }
            fido_ui_wink();
            send_msg(cid, CTAPHID_CMD_WINK, NULL, 0);
            break;
        }
        case CTAPHID_CMD_CBOR: {
            if (cid == 0 || cid == CTAPHID_BROADCAST_CID) {
                send_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
                return;
            }
            if (len == 0) {
                send_error(cid, CTAPHID_ERR_INVALID_LEN);
                return;
            }
            s_cancel_flag = false;
            s_active_cbor_cid = cid;
            size_t resp_len = ctap2_process(cid, payload, len, s_resp_buf, sizeof(s_resp_buf));
            s_active_cbor_cid = 0;
            s_cancel_flag = false;
            send_msg(cid, CTAPHID_CMD_CBOR, s_resp_buf, resp_len);
            break;
        }
        case CTAPHID_CMD_CANCEL: {
            // Nothing active; ignore per spec
            break;
        }
        default: {
            send_error(cid, CTAPHID_ERR_INVALID_CMD);
            break;
        }
    }
}

static void ctaphid_task(void *arg) {
    (void)arg;
    bool in_rx = false;
    uint32_t rx_cid = 0;
    uint8_t rx_cmd = 0;
    uint16_t rx_total = 0;
    uint16_t rx_got = 0;
    uint8_t rx_seq = 0;
    TickType_t rx_last_tick = 0;

    hid_pkt_t pkt;
    while (true) {
        TickType_t wait = in_rx ? pdMS_TO_TICKS(100) : portMAX_DELAY;
        if (xQueueReceive(s_rx_queue, &pkt, wait) != pdTRUE) {
            if (in_rx && (xTaskGetTickCount() - rx_last_tick) > pdMS_TO_TICKS(500)) {
                send_error(rx_cid, CTAPHID_ERR_MSG_TIMEOUT);
                in_rx = false;
            }
            continue;
        }

        uint32_t cid = read_be32(pkt.data);
        if (cid == 0) {
            send_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
            continue;
        }

        bool is_init_pkt = (pkt.data[4] & 0x80) != 0;

        if (is_init_pkt) {
            uint8_t cmd = pkt.data[4];
            uint16_t bcnt = ((uint16_t)pkt.data[5] << 8) | pkt.data[6];

            if (in_rx) {
                if (cid != rx_cid) {
                    send_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
                    continue;
                }
                // Same channel sending a new INIT resyncs transaction
                if (cmd != CTAPHID_CMD_INIT) {
                    send_error(cid, CTAPHID_ERR_INVALID_SEQ);
                    in_rx = false;
                    continue;
                }
                in_rx = false;
            }

            if (bcnt > CTAPHID_MAX_MSG_SIZE) {
                send_error(cid, CTAPHID_ERR_INVALID_LEN);
                continue;
            }

            rx_cid = cid;
            rx_cmd = cmd;
            rx_total = bcnt;
            rx_got = (bcnt > 57) ? 57 : bcnt;
            rx_seq = 0;
            if (rx_got > 0) {
                memcpy(s_req_buf, pkt.data + 7, rx_got);
            }
            rx_last_tick = xTaskGetTickCount();

            if (rx_got >= rx_total) {
                handle_message(rx_cid, rx_cmd, s_req_buf, rx_total);
            } else {
                in_rx = true;
            }
        } else {
            // Continuation packet
            if (!in_rx || cid != rx_cid) {
                // Spurious continuation packet: ignore per spec
                continue;
            }
            uint8_t seq = pkt.data[4];
            if (seq != rx_seq) {
                send_error(rx_cid, CTAPHID_ERR_INVALID_SEQ);
                in_rx = false;
                continue;
            }
            rx_seq++;
            uint16_t rem = rx_total - rx_got;
            uint16_t take = (rem > 59) ? 59 : rem;
            memcpy(s_req_buf + rx_got, pkt.data + 5, take);
            rx_got += take;
            rx_last_tick = xTaskGetTickCount();

            if (rx_got >= rx_total) {
                in_rx = false;
                handle_message(rx_cid, rx_cmd, s_req_buf, rx_total);
            }
        }
    }
}

bool ctaphid_init(void) {
    s_rx_queue = xQueueCreate(32, sizeof(hid_pkt_t));
    if (!s_rx_queue) {
        ESP_LOGE(TAG, "Failed to create RX queue");
        return false;
    }

    tinyusb_config_t tusb_cfg = TINYUSB_DEFAULT_CONFIG();
    tusb_cfg.descriptor.device = &s_device_desc;
    tusb_cfg.descriptor.full_speed_config = s_config_desc;
    tusb_cfg.descriptor.string = s_string_desc;
    tusb_cfg.descriptor.string_count = sizeof(s_string_desc) / sizeof(s_string_desc[0]);

    esp_err_t err = tinyusb_driver_install(&tusb_cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "tinyusb_driver_install failed: %s", esp_err_to_name(err));
        return false;
    }

    xTaskCreate(ctaphid_task, "ctaphid", 12288, NULL, 5, NULL);
    ESP_LOGI(TAG, "FIDO2 CTAPHID USB device ready");
    return true;
}
