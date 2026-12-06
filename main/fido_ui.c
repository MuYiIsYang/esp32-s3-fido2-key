#include "fido_ui.h"
#include "ctaphid.h"
#include "fido_admin_wifi.h"
#include "sdkconfig.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#if CONFIG_FIDO_RGB_LED_GPIO >= 0
#include "led_strip.h"
#endif

static const char *TAG = "fido_ui";

#if CONFIG_FIDO_RGB_LED_GPIO >= 0
static led_strip_handle_t s_led_strip = NULL;
static SemaphoreHandle_t  s_led_mutex = NULL;
static esp_timer_handle_t s_off_timer = NULL;

static void rgb_set_color(uint8_t r, uint8_t g, uint8_t b) {
    if (!s_led_strip || !s_led_mutex) return;
    if (xSemaphoreTake(s_led_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        if (r == 0 && g == 0 && b == 0) {
            led_strip_clear(s_led_strip);
        } else {
            led_strip_set_pixel(s_led_strip, 0, r, g, b);
            led_strip_refresh(s_led_strip);
        }
        xSemaphoreGive(s_led_mutex);
    }
}

static void rgb_off_timer_cb(void *arg) {
    (void)arg;
    rgb_set_color(0, 0, 0);
}

static void rgb_stop_off_timer(void) {
    if (s_off_timer && esp_timer_is_active(s_off_timer)) {
        esp_timer_stop(s_off_timer);
    }
}

static void rgb_set_yellow(bool on) {
    rgb_stop_off_timer();
    if (on) {
        uint8_t br = CONFIG_FIDO_RGB_BRIGHTNESS;
        uint8_t g = (uint8_t)((br * 7) / 10); // Warm yellow on WS2812
        if (g == 0 && br > 0) g = 1;
        rgb_set_color(br, g, 0);
    } else {
        rgb_set_color(0, 0, 0);
    }
}

static void rgb_set_green_timed(void) {
    rgb_stop_off_timer();
    rgb_set_color(0, CONFIG_FIDO_RGB_BRIGHTNESS, 0);
    if (s_off_timer) {
        esp_timer_start_once(s_off_timer, (uint64_t)CONFIG_FIDO_RGB_SUCCESS_MS * 1000ULL);
    }
}

static void rgb_set_blue(bool on) {
    rgb_stop_off_timer();
    rgb_set_color(0, 0, on ? CONFIG_FIDO_RGB_BRIGHTNESS : 0);
}
#else
static void rgb_set_yellow(bool on) { (void)on; }
static void rgb_set_green_timed(void) {}
static void rgb_set_blue(bool on) { (void)on; }
#endif

static volatile bool s_in_wait_up = false;
static bool button_is_pressed(void);

static void idle_button_task(void *arg) {
    (void)arg;
    int held_ms = 0;
    bool triggered = false;
    while (true) {
        if (!s_in_wait_up && button_is_pressed()) {
            held_ms += 50;
            if (held_ms >= 3000 && !triggered) {
                triggered = true;
                if (fido_admin_wifi_is_active()) {
                    fido_admin_wifi_stop();
                } else {
                    fido_admin_wifi_start();
                }
            }
        } else {
            held_ms = 0;
            triggered = false;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static bool button_is_pressed(void) {
    int level = gpio_get_level((gpio_num_t)CONFIG_FIDO_BUTTON_GPIO);
#ifdef CONFIG_FIDO_BUTTON_ACTIVE_LOW
    return level == 0;
#else
    return level != 0;
#endif
}

void fido_ui_init(void) {
    gpio_config_t btn_cfg = {
        .pin_bit_mask = 1ULL << CONFIG_FIDO_BUTTON_GPIO,
        .mode = GPIO_MODE_INPUT,
#ifdef CONFIG_FIDO_BUTTON_ACTIVE_LOW
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
#else
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_ENABLE,
#endif
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&btn_cfg);

#if CONFIG_FIDO_RGB_LED_GPIO >= 0
    s_led_mutex = xSemaphoreCreateMutex();

    led_strip_config_t strip_cfg = {
        .strip_gpio_num = CONFIG_FIDO_RGB_LED_GPIO,
        .max_leds = 1,
        .led_model = LED_MODEL_WS2812,
        .color_component_format = LED_STRIP_COLOR_COMPONENT_FMT_GRB,
        .flags = {
            .invert_out = false,
        },
    };
    led_strip_rmt_config_t rmt_cfg = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10 * 1000 * 1000, // 10 MHz
        .mem_block_symbols = 64,
        .flags = {
            .with_dma = false,
        },
    };

    esp_err_t err = led_strip_new_rmt_device(&strip_cfg, &rmt_cfg, &s_led_strip);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to init WS2812 RGB LED on GPIO%d: %s",
                 CONFIG_FIDO_RGB_LED_GPIO, esp_err_to_name(err));
        s_led_strip = NULL;
    } else {
        // Default idle state: OFF
        rgb_set_color(0, 0, 0);
    }

    const esp_timer_create_args_t timer_args = {
        .callback = rgb_off_timer_cb,
        .arg = NULL,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "rgb_off",
    };
    esp_timer_create(&timer_args, &s_off_timer);
#endif

    ESP_LOGI(TAG, "UI 初始化完成 (确认按键=GPIO%d, RGB灯=GPIO%d)",
             CONFIG_FIDO_BUTTON_GPIO, CONFIG_FIDO_RGB_LED_GPIO);
    xTaskCreate(idle_button_task, "ui_btn", 4096, NULL, 3, NULL);
}

uint32_t fido_ui_uptime_ms(void) {
    return (uint32_t)(esp_timer_get_time() / 1000ULL);
}

void fido_ui_notify_success(void) {
    rgb_set_green_timed();
}

void fido_ui_set_admin_mode(bool active) {
    rgb_set_blue(active);
}

void fido_ui_wink(void) {
    ESP_LOGI(TAG, "WINK!");
    for (int i = 0; i < 3; i++) {
        rgb_set_yellow(true);
        vTaskDelay(pdMS_TO_TICKS(100));
        rgb_set_yellow(false);
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

fido_up_result_t fido_ui_wait_up(uint32_t cid) {
    s_in_wait_up = true;
    ESP_LOGI(TAG, "等待用户确认 (请按下 GPIO%d 上的 BOOT 键)...",
             CONFIG_FIDO_BUTTON_GPIO);

    int64_t start_ms = esp_timer_get_time() / 1000LL;
    int64_t last_ka_ms = 0;
    int64_t last_blink_ms = 0;
    bool led_on = false;

    // Require button to be released first if already held
    bool wait_release = button_is_pressed();
    int pressed_ticks = 0;

    while (true) {
        if (ctaphid_is_cancelled()) {
            rgb_set_yellow(false);
            s_in_wait_up = false;
            ESP_LOGI(TAG, "主机已取消用户确认");
            return FIDO_UP_CANCELLED;
        }

        int64_t now_ms = esp_timer_get_time() / 1000LL;
        if ((now_ms - start_ms) >= CONFIG_FIDO_UP_TIMEOUT_MS) {
            rgb_set_yellow(false);
            s_in_wait_up = false;
            ESP_LOGW(TAG, "等待按键确认超时");
            return FIDO_UP_TIMEOUT;
        }

        if ((now_ms - last_ka_ms) >= 100) {
            ctaphid_send_keepalive(cid, CTAPHID_STATUS_UPNEEDED);
            last_ka_ms = now_ms;
        }

        if ((now_ms - last_blink_ms) >= 150) {
            led_on = !led_on;
            rgb_set_yellow(led_on);
            last_blink_ms = now_ms;
        }

        bool pressed = button_is_pressed();
        if (wait_release) {
            if (!pressed) {
                wait_release = false;
            }
        } else {
            if (pressed) {
                pressed_ticks++;
                if (pressed_ticks >= 2) { // ~20ms debounce
                    rgb_set_yellow(false);
                    s_in_wait_up = false;
                    ESP_LOGI(TAG, "用户已按键确认!");
                    return FIDO_UP_OK;
                }
            } else {
                pressed_ticks = 0;
            }
        }

        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
