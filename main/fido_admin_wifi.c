#include "fido_admin_wifi.h"
#include "fido_storage.h"
#include "fido_ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "fido_admin";

static bool s_netif_inited = false;
static esp_netif_t *s_ap_netif = NULL;
static httpd_handle_t s_httpd = NULL;
static volatile bool s_active = false;

// ---------------- Buffered HTML Escaping ----------------

static void send_html_escaped(httpd_req_t *req, const char *s) {
    char out[160];
    size_t pos = 0;
    for (const char *p = s; *p; p++) {
        const char *rep = NULL;
        switch (*p) {
            case '<': rep = "&lt;"; break;
            case '>': rep = "&gt;"; break;
            case '&': rep = "&amp;"; break;
            case '"': rep = "&quot;"; break;
            case '\'': rep = "&#39;"; break;
            default: break;
        }
        size_t need = rep ? strlen(rep) : 1;
        if (pos + need >= sizeof(out)) {
            httpd_resp_send_chunk(req, out, pos);
            pos = 0;
        }
        if (rep) {
            memcpy(out + pos, rep, need);
            pos += need;
        } else {
            out[pos++] = *p;
        }
    }
    if (pos > 0) {
        httpd_resp_send_chunk(req, out, pos);
    }
}

// ---------------- HTTP Handlers ----------------

static esp_err_t handle_index(httpd_req_t *req) {
    ESP_LOGI(TAG, "收到管理页面访问: %s", req->uri);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");

    httpd_resp_sendstr_chunk(req,
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>S3 安全密钥管理</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:640px;margin:24px auto;padding:0 16px;background:#0f172a;color:#e2e8f0}"
        "h1{font-size:1.35rem;margin-bottom:8px}"
        ".meta{color:#94a3b8;font-size:.9rem;margin-bottom:18px}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px 16px;margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:12px}"
        ".rp{font-weight:600;font-size:1rem;color:#f8fafc}"
        ".usr{color:#94a3b8;font-size:.88rem;margin-top:2px;word-break:break-all}"
        "button{border:0;border-radius:8px;padding:8px 14px;cursor:pointer;font-weight:600;font-size:.85rem}"
        ".del{background:#ef4444;color:#fff}"
        ".close{background:#3b82f6;color:#fff;width:100%;padding:12px;margin-top:16px;font-size:.95rem}"
        ".empty{text-align:center;padding:32px;color:#64748b;background:#1e293b;border-radius:10px}"
        "</style></head><body>"
        "<h1>ESP32-S3 安全密钥管理</h1>");

    fido_rk_entry_t *list = calloc(FIDO_MAX_RK_SLOTS, sizeof(fido_rk_entry_t));
    int *slots = calloc(FIDO_MAX_RK_SLOTS, sizeof(int));
    if (!list || !slots) {
        free(list);
        free(slots);
        httpd_resp_sendstr_chunk(req, "<p>内存不足</p></body></html>");
        httpd_resp_sendstr_chunk(req, NULL);
        return ESP_OK;
    }

    size_t count = fido_storage_rk_list_all(list, slots, FIDO_MAX_RK_SLOTS);

    char meta[192];
    snprintf(meta, sizeof(meta),
             "<div class='meta'>常驻通行密钥：%u / %d &nbsp;|&nbsp; PIN：%s &nbsp;|&nbsp; 私钥永不导出</div>",
             (unsigned)count, FIDO_MAX_RK_SLOTS,
             fido_storage_pin_is_set() ? "已设置" : "未设置");
    httpd_resp_sendstr_chunk(req, meta);

    if (count == 0) {
        httpd_resp_sendstr_chunk(req, "<div class='empty'>暂无常驻通行密钥（Passkey）</div>");
    } else {
        for (size_t i = 0; i < count; i++) {
            httpd_resp_sendstr_chunk(req, "<div class='card'><div><div class='rp'>");
            send_html_escaped(req, list[i].rp_id[0] ? list[i].rp_id : "(未知网站)");
            httpd_resp_sendstr_chunk(req, "</div><div class='usr'>");
            if (list[i].user_name[0]) {
                send_html_escaped(req, list[i].user_name);
            } else if (list[i].user_display_name[0]) {
                send_html_escaped(req, list[i].user_display_name);
            } else {
                httpd_resp_sendstr_chunk(req, "(无用户名)");
            }
            httpd_resp_sendstr_chunk(req, "</div></div><form method='POST' action='/delete' onsubmit=\"return confirm('确定删除该通行密钥吗？');\">");
            char hidden[48];
            snprintf(hidden, sizeof(hidden), "<input type='hidden' name='slot' value='%d'>", slots[i]);
            httpd_resp_sendstr_chunk(req, hidden);
            httpd_resp_sendstr_chunk(req, "<button class='del' type='submit'>删除</button></form></div>");
        }
    }

    free(list);
    free(slots);

    char cur_ssid[33], cur_pass[65];
    fido_storage_wifi_get(cur_ssid, cur_pass);

    httpd_resp_sendstr_chunk(req,
        "<div class='card' style='display:block;margin-top:18px'>"
        "<div class='rp' style='margin-bottom:10px'>Wi-Fi 热点设置</div>"
        "<form method='POST' action='/wifi'>"
        "<div style='margin-bottom:8px'><label class='usr'>Wi-Fi 名称（1-32位）</label><br>"
        "<input name='ssid' maxlength='32' required style='width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc;margin-top:4px' value='");
    send_html_escaped(req, cur_ssid);
    httpd_resp_sendstr_chunk(req,
        "'></div>"
        "<div style='margin-bottom:12px'><label class='usr'>Wi-Fi 密码（8-63位）</label><br>"
        "<input name='pass' minlength='8' maxlength='63' required style='width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc;margin-top:4px' value='");
    send_html_escaped(req, cur_pass);
    httpd_resp_sendstr_chunk(req,
        "'></div>"
        "<button style='background:#10b981;color:#fff;width:100%;padding:10px' type='submit'>保存并重启 Wi-Fi 热点</button>"
        "</form></div>");

    httpd_resp_sendstr_chunk(req,
        "<form method='POST' action='/close'>"
        "<button class='close' type='submit'>关闭管理 Wi-Fi（恢复纯 USB 模式）</button>"
        "</form></body></html>");
    httpd_resp_sendstr_chunk(req, NULL);
    return ESP_OK;
}

static esp_err_t handle_delete(httpd_req_t *req) {
    char buf[64] = {0};
    int len = httpd_req_recv(req, buf, sizeof(buf) - 1);
    if (len > 0) {
        char *p = strstr(buf, "slot=");
        if (p) {
            int slot = atoi(p + 5);
            fido_storage_rk_delete_slot(slot);
            ESP_LOGI(TAG, "已通过网页删除常驻密钥槽位 %d", slot);
        }
    }
    httpd_resp_set_status(req, "303 See Other");
    httpd_resp_set_hdr(req, "Location", "/");
    httpd_resp_send(req, NULL, 0);
    return ESP_OK;
}

static void stop_async_task(void *arg) {
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(300));
    fido_admin_wifi_stop();
    vTaskDelete(NULL);
}

static void url_decode(const char *src, char *dst, size_t dst_cap) {
    size_t di = 0;
    for (size_t si = 0; src[si] && di + 1 < dst_cap; si++) {
        if (src[si] == '+') {
            dst[di++] = ' ';
        } else if (src[si] == '%' && src[si + 1] && src[si + 2]) {
            char hex[3] = { src[si + 1], src[si + 2], 0 };
            dst[di++] = (char)strtol(hex, NULL, 16);
            si += 2;
        } else {
            dst[di++] = src[si];
        }
    }
    dst[di] = '\0';
}

static bool extract_form_field(const char *body, const char *key, char *out, size_t out_cap) {
    size_t klen = strlen(key);
    const char *p = body;
    while (p && *p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            const char *amp = strchr(val, '&');
            size_t raw_len = amp ? (size_t)(amp - val) : strlen(val);
            char raw[192];
            if (raw_len >= sizeof(raw)) raw_len = sizeof(raw) - 1;
            memcpy(raw, val, raw_len);
            raw[raw_len] = '\0';
            url_decode(raw, out, out_cap);
            return true;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return false;
}

static void restart_wifi_task(void *arg) {
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(400));
    fido_admin_wifi_stop();
    vTaskDelay(pdMS_TO_TICKS(200));
    fido_admin_wifi_start();
    vTaskDelete(NULL);
}

static esp_err_t handle_wifi(httpd_req_t *req) {
    char buf[256] = {0};
    int len = httpd_req_recv(req, buf, sizeof(buf) - 1);
    char ssid[33] = {0}, pass[65] = {0};

    if (len <= 0 ||
        !extract_form_field(buf, "ssid", ssid, sizeof(ssid)) ||
        !extract_form_field(buf, "pass", pass, sizeof(pass)) ||
        !fido_storage_wifi_set(ssid, pass)) {
        httpd_resp_set_type(req, "text/html; charset=utf-8");
        httpd_resp_sendstr(req,
            "<!DOCTYPE html><html><meta charset='utf-8'>"
            "<body style='font-family:sans-serif;text-align:center;margin-top:48px;background:#0f172a;color:#e2e8f0'>"
            "<h2>保存失败</h2><p>请确认 Wi-Fi 名称为 1~32 位，密码为 8~63 位。</p>"
            "<a href='/' style='color:#60a5fa'>返回</a></body></html>");
        return ESP_OK;
    }

    ESP_LOGI(TAG, "已更新管理 Wi-Fi 设置: SSID=%s", ssid);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_sendstr(req,
        "<!DOCTYPE html><html><meta charset='utf-8'>"
        "<body style='font-family:sans-serif;text-align:center;margin-top:48px;background:#0f172a;color:#e2e8f0'>"
        "<h2>Wi-Fi 设置已保存</h2><p>热点正在重启，请使用新的名称和密码重新连接后刷新页面。</p>"
        "</body></html>");
    xTaskCreate(restart_wifi_task, "wifi_rst", 4096, NULL, 4, NULL);
    return ESP_OK;
}

static esp_err_t handle_close(httpd_req_t *req) {
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_sendstr(req,
        "<!DOCTYPE html><html><meta charset='utf-8'>"
        "<body style='font-family:sans-serif;text-align:center;margin-top:48px;background:#0f172a;color:#e2e8f0'>"
        "<h2>管理 Wi-Fi 已关闭</h2><p>ESP32-S3 已恢复纯 USB 安全密钥模式。</p>"
        "</body></html>");
    xTaskCreate(stop_async_task, "wifi_stop", 3072, NULL, 4, NULL);
    return ESP_OK;
}

bool fido_admin_wifi_start(void) {
    if (s_active) return true;

    if (!s_netif_inited) {
        esp_err_t err = esp_netif_init();
        if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) return false;
        err = esp_event_loop_create_default();
        if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) return false;
        s_ap_netif = esp_netif_create_default_wifi_ap();
        wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
        if (esp_wifi_init(&cfg) != ESP_OK) return false;
        s_netif_inited = true;
    }

    char ssid[33], pass[65];
    fido_storage_wifi_get(ssid, pass);

    wifi_config_t ap_cfg = {
        .ap = {
            .channel = 1,
            .max_connection = 4,
            .authmode = WIFI_AUTH_WPA2_PSK,
            .pmf_cfg = {
                .capable = true,
                .required = false,
            },
        },
    };
    size_t slen = strlen(ssid);
    if (slen > sizeof(ap_cfg.ap.ssid)) slen = sizeof(ap_cfg.ap.ssid);
    memcpy(ap_cfg.ap.ssid, ssid, slen);
    ap_cfg.ap.ssid_len = (uint8_t)slen;

    size_t plen = strlen(pass);
    if (plen > sizeof(ap_cfg.ap.password)) plen = sizeof(ap_cfg.ap.password);
    memcpy(ap_cfg.ap.password, pass, plen);

    if (esp_wifi_set_mode(WIFI_MODE_AP) != ESP_OK) return false;
    if (esp_wifi_set_config(WIFI_IF_AP, &ap_cfg) != ESP_OK) return false;
    if (esp_wifi_start() != ESP_OK) return false;
    esp_wifi_set_ps(WIFI_PS_NONE);

    httpd_config_t hcfg = HTTPD_DEFAULT_CONFIG();
    hcfg.stack_size = 8192;
    hcfg.max_open_sockets = 7;
    hcfg.lru_purge_enable = true;
    hcfg.recv_wait_timeout = 5;
    hcfg.send_wait_timeout = 5;

    if (httpd_start(&s_httpd, &hcfg) != ESP_OK) {
        ESP_LOGE(TAG, "HTTP 服务器启动失败");
        esp_wifi_stop();
        return false;
    }

    static const httpd_uri_t u_index = { .uri = "/",       .method = HTTP_GET,  .handler = handle_index };
    static const httpd_uri_t u_del   = { .uri = "/delete", .method = HTTP_POST, .handler = handle_delete };
    static const httpd_uri_t u_wifi  = { .uri = "/wifi",   .method = HTTP_POST, .handler = handle_wifi };
    static const httpd_uri_t u_close = { .uri = "/close",  .method = HTTP_POST, .handler = handle_close };
    httpd_register_uri_handler(s_httpd, &u_index);
    httpd_register_uri_handler(s_httpd, &u_del);
    httpd_register_uri_handler(s_httpd, &u_wifi);
    httpd_register_uri_handler(s_httpd, &u_close);

    s_active = true;
    fido_ui_set_admin_mode(true);
    ESP_LOGI(TAG, "管理 Wi-Fi 已开启: SSID=%s 密码=%s 网址=http://192.168.4.1",
             ssid, pass);
    return true;
}

void fido_admin_wifi_stop(void) {
    if (!s_active) return;
    if (s_httpd) {
        httpd_stop(s_httpd);
        s_httpd = NULL;
    }
    esp_wifi_stop();
    s_active = false;
    fido_ui_set_admin_mode(false);
    ESP_LOGI(TAG, "管理 Wi-Fi 已关闭");
}

bool fido_admin_wifi_is_active(void) {
    return s_active;
}
