/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Espressif */
#include <esp_log.h>
#include <string.h>

/* wolfSSL */
#ifdef WOLFSSL_USER_SETTINGS
#include <wolfssl/wolfcrypt/settings.h>
#ifndef WOLFSSL_ESPIDF
#warning "Problem with wolfSSL user_settings."
#warning "Check components/wolfssl/include"
#endif
#include <wolfssl/wolfcrypt/port/Espressif/esp32-crypt.h>
#else
#error "Missing WOLFSSL_USER_SETTINGS in CMakeLists or Makefile:\
    CFLAGS +=-DWOLFSSL_USER_SETTINGS"
#endif

/* wolfTPM */
#ifdef WOLFTPM_USER_SETTINGS
/* See wolfSSL user_settings.h for wolfTPM configuration */
#else
#include <wolftpm/options.h>
#endif

#include <hal/tpm_io.h> //must be included for TPM2_IoCb
#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/version.h>

/* project */
#include "attest_server.h"
#include "util.h"
#include "wifi_connect.h"
#include "ota_update.h"

static const char *const TAG = "app";
TaskHandle_t s_main_task_handle = NULL;

void app_main(void) {
  esp_log_level_set("wifi", ESP_LOG_ERROR);
  s_main_task_handle = xTaskGetCurrentTaskHandle();

  ESP_LOGI(TAG, "Hello from application stage!");

  /*print app version*/
  const esp_app_desc_t *app_desc = esp_app_get_description();
  ESP_LOGI(TAG, "Project: %s", app_desc->project_name);
  ESP_LOGI(TAG, "Version: %s", app_desc->version);

  /*connect to wifi*/
  esp_err_t err = wifi_connect();
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "WiFi failed: %s", esp_err_to_name(err));
    return;
  }

  /*print sha256 hash of firmware*/
  char sha256_str[2 * 32 + 1];
  get_app_sha256_hex(sha256_str);
  ESP_LOGI(TAG, "ELF file SHA256: %s", sha256_str);

  /*init tpm (the espressif i2c hal requires a non-NULL user context)*/
  static char userCtx[1024];
  static WOLFTPM2_DEV dev;
  int rc = wolfTPM2_Init(&dev, TPM2_IoCb, userCtx);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_Init failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return;
  }
  ESP_LOGI(TAG, "wolfTPM2_Init was successful.");

  /*read and print pcr registers (filled in bootloader; for reference)*/
  read_print_pcr(&dev, PCR_NUM_ATTEST);
  read_print_pcr(&dev, PCR_NUM_ATTEST_REBOOT);
  read_print_pcr(&dev, PCR_NUM_ATTEST_VERSION);

  /*keys are static since they are used by the http server task*/
  /*load ek*/
  static WOLFTPM2_KEY ek;
  memset(&ek, 0, sizeof(ek));
  rc = tpm_ek_read(&dev, &ek);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "tpm_ek_read failed: 0x%x %s", rc, TPM2_GetRCString(rc));
  }

  /*load srk*/
  static WOLFTPM2_KEY srk;
  memset(&srk, 0, sizeof(srk));
  rc = tpm_srk_init(&dev, &srk);
  if (rc != TPM_RC_SUCCESS){
    ESP_LOGE(TAG, "tpm_srk_init failed: 0x%x %s", rc, TPM2_GetRCString(rc));
  }

  /*load ak*/
  static WOLFTPM2_KEY ak;
  memset(&ak, 0, sizeof(ak));
  rc = tpm_ak_init(&dev, &ak, &srk);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "tpm_ak_init failed: 0x%x %s", rc, TPM2_GetRCString(rc));
  }

  /*start attestation server*/
  err = attest_server_start(&dev, &ak, &ek, &srk);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "attest_server_start failed: %s", esp_err_to_name(err));
    wolfTPM2_Cleanup(&dev);
    return;
  }
  ESP_LOGI(TAG, "server ready, listening on port 80");

  while (1) {
    /*waiting for manual ota trigger (see handler_trigger_ota)*/
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    ESP_LOGI(TAG, "Manual Update Check, Stopping Attestation Server.");
    attest_server_stop();
    err = ota_check_for_update();
    if (err != ESP_OK) {
      ESP_LOGW(TAG, "Update check failed: %s", esp_err_to_name(err));
    }
    err = attest_server_start(&dev, &ak, &ek, &srk);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "attest_server_start failed: %s", esp_err_to_name(err));
    }
  }
}
