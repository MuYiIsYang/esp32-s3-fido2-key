#include "ctap2.h"
#include "ctaphid.h"
#include "fido_crypto.h"
#include "fido_storage.h"
#include "fido_ui.h"

#include "esp_log.h"

static const char *TAG = "s3_seckey";

void app_main(void) {
    ESP_LOGI(TAG, "=== ESP32-S3 FIDO2 安全密钥启动中 ===");

    if (!fido_crypto_init()) {
        ESP_LOGE(TAG, "加密模块初始化失败!");
        return;
    }

    if (!fido_storage_init()) {
        ESP_LOGE(TAG, "NVS 存储初始化失败!");
        return;
    }

    fido_ui_init();
    ctap2_init();

    if (!ctaphid_init()) {
        ESP_LOGE(TAG, "CTAPHID USB 初始化失败!");
        return;
    }

    ESP_LOGI(TAG, "S3 安全密钥已就绪！请将 USB (OTG) 接口插入电脑。");
}
