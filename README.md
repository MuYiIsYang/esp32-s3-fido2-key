# ESP32-S3 FIDO2 Security Key (`esp32-s3-fido2-key`)

[English](#english) | [中文说明](#中文说明)

---

## 中文说明

基于 **ESP32-S3** 与 **ESP-IDF** 的开源 **FIDO2 (CTAP2.0 + CTAPHID)** USB 硬件安全密钥固件，支持 **Google、GitHub、Microsoft** 等主流平台的 Passkey（通行密钥）与硬件 2FA 登录验证。

### 主要特性
- **标准 USB FIDO2 HID**：免驱即插即用，兼容 Windows 10/11、macOS、Linux 及 Chrome / Edge / Firefox。
- **CTAP2.0 核心协议**：支持 `GetInfo`、`MakeCredential`、`GetAssertion`、`GetNextAssertion`、`ClientPIN`（PIN 协议 1，支持设密/改密/8 次错误锁定）与 `Reset`。
- **常驻密钥（Passkey）与非驻留密钥**：
  - 常驻密钥（`rk: true`）最多支持 64 个槽位，存储在 NVS 中。
  - 非驻留密钥（`rk: false`）使用 `AES-256-GCM` 封装凭证 ID，数量无上限。
- **物理按键确认（User Presence）**：每次注册或登录必须按下 `BOOT` 键（默认 `GPIO0`）确认。
- **WS2812 RGB 状态指示灯**（默认 `GPIO48`）：
  - **待机**：熄灭
  - **等待按键确认**：黄色闪烁
  - **验证通过**：常亮绿色 1.5 秒后自动熄灭
  - **管理 Wi-Fi 开启**：蓝色常亮
- **临时 Wi-Fi 网页管理**：
  - 待机时长按 `BOOT` 键 **3 秒**开启临时热点（默认名称 `S3-Fido2-Key`，密码 `12345678`）。
  - 浏览器访问 `http://192.168.4.1` 可查看已绑定网站与用户名、删除单个常驻密钥、自定义修改 Wi-Fi 名称与密码（私钥永不导出）。

### 编译与烧录
1. 安装 **ESP-IDF v5.x / v6.x**。
2. 配置目标芯片并编译烧录：
   ```bash
   idf.py set-target esp32s3
   idf.py build
   idf.py -p COMx flash
   ```
3. **接线提示**：
   - 双 Type-C 开发板（如 DevKitC-1）：`UART/COM` 口用于烧录，`USB/OTG` 口（GPIO19/20）插电脑作为安全密钥使用。
   - 单 Type-C 开发板：再次烧录时需按住 `BOOT` 键再按 `RST` 键进入下载模式。

---

## English

An open-source **FIDO2 (CTAP2.0 + CTAPHID)** USB hardware security key firmware for **ESP32-S3** built with **ESP-IDF**. Works with **Google, GitHub, Microsoft**, and other WebAuthn / Passkey-enabled platforms.

### Features
- **Standard USB FIDO2 HID**: Driverless plug-and-play on Windows 10/11, macOS, Linux, Chrome, Edge, and Firefox.
- **CTAP2.0 Core**: Supports `GetInfo`, `MakeCredential`, `GetAssertion`, `GetNextAssertion`, `ClientPIN` (PIN Protocol 1 with 8-retry lockout), and `Reset`.
- **Discoverable (Passkey) & Non-Resident Credentials**:
  - Up to 64 Resident Keys (`rk: true`) stored in NVS.
  - Unlimited Non-Resident Keys (`rk: false`) sealed with `AES-256-GCM`.
- **Physical User Presence**: Requires pressing the `BOOT` button (default `GPIO0`) for every registration or sign-in.
- **WS2812 RGB Status LED** (default `GPIO48`):
  - **Idle**: Off
  - **Waiting for touch**: Blinking Yellow
  - **Verified**: Solid Green for 1.5s, then off
  - **Admin Wi-Fi active**: Solid Blue
- **On-Demand Wi-Fi Web Admin UI**:
  - Hold `BOOT` for **3 seconds** while idle to start a temporary AP (default SSID: `S3-Fido2-Key`, Password: `12345678`).
  - Open `http://192.168.4.1` to view stored RP IDs & usernames, delete individual passkeys, or customize the Wi-Fi SSID/password (private keys are never exported).

### Build & Flash
1. Install **ESP-IDF v5.x / v6.x**.
2. Build and flash:
   ```bash
   idf.py set-target esp32s3
   idf.py build
   idf.py -p COMx flash
   ```
3. **USB Port Note**:
   - Dual-USB boards (e.g., ESP32-S3-DevKitC-1): use `UART/COM` for flashing and `USB/OTG` (GPIO19/20) for FIDO2.
   - Single-USB boards: hold `BOOT` and press `RST` to enter download mode when re-flashing.
