/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "ssbl_util.h"

int tpm_hash_buffer(WOLFTPM2_DEV *dev, const uint8_t *data, size_t size,
                    uint8_t hash_out[32]) {
  int rc;

  rc = wolfTPM2_UnloadHandles_AllTransient(dev);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGW(TAG, "wolfTPM2_UnloadHandles: 0x%x %s", rc, TPM2_GetRCString(rc));
  }

  WOLFTPM2_HASH hash;
  memset(&hash, 0, sizeof(hash));

  rc = wolfTPM2_HashStart(dev, &hash, TPM_ALG_SHA256, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_HashStart failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  rc = wolfTPM2_HashUpdate(dev, &hash, data, (word32)size);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_HashUpdate failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  word32 digest_sz = 32;
  rc = wolfTPM2_HashFinish(dev, &hash, hash_out, &digest_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_HashFinish failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  return TPM_RC_SUCCESS;
}

int esp_hash_from_flash(uint32_t flash_offset, size_t size, uint8_t hash_out[32]) {
    esp_err_t err;

    uint8_t read_buf[HASH_CHUNK_SIZE];

    size_t offset = 0;

    wdt_hal_context_t rtc_wdt_ctx = RWDT_HAL_CONTEXT_DEFAULT();

    bootloader_sha256_handle_t ctx = bootloader_sha256_start();

    if (!ctx) {
        return ESP_FAIL;
    }

    while (offset < size) {
        size_t chunk = size - offset;
        if (chunk > HASH_CHUNK_SIZE) {
            chunk = HASH_CHUNK_SIZE;
        }

        err = bootloader_flash_read(
            flash_offset + offset,
            read_buf,
            chunk,
            true
        );

        if (err != ESP_OK) {
            bootloader_sha256_finish(ctx, NULL);
            return err;
        }

        bootloader_sha256_data(ctx, read_buf, chunk);

        offset += chunk;

        wdt_hal_write_protect_disable(&rtc_wdt_ctx);
        wdt_hal_feed(&rtc_wdt_ctx);
        wdt_hal_write_protect_enable(&rtc_wdt_ctx);
    }

    bootloader_sha256_finish(ctx, hash_out);

    return ESP_OK;
  }

int esp_hash_buffer(const uint8_t *data, size_t size,uint8_t hash_out[32]){
    if (!data || !hash_out) {
        return ESP_ERR_INVALID_ARG;
    }

    bootloader_sha256_handle_t ctx = bootloader_sha256_start();
    if (!ctx) {
        return ESP_FAIL;
    }

    bootloader_sha256_data(ctx, data, size);

    bootloader_sha256_finish(ctx, hash_out);

    return ESP_OK;
}

int tpm_hash_from_flash(WOLFTPM2_DEV *dev, uint32_t flash_offset, size_t size,
                        uint8_t hash_out[32]) {
  int rc;
  esp_err_t err;

  rc = wolfTPM2_UnloadHandles_AllTransient(dev);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGW(TAG, "wolfTPM2_UnloadHandles: 0x%x %s", rc, TPM2_GetRCString(rc));
  }

  WOLFTPM2_HASH hash;
  memset(&hash, 0, sizeof(hash));

  rc = wolfTPM2_HashStart(dev, &hash, TPM_ALG_SHA256, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_HashStart failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  uint8_t read_buf[HASH_CHUNK_SIZE];
  size_t offset = 0;
  wdt_hal_context_t rtc_wdt_ctx = RWDT_HAL_CONTEXT_DEFAULT();

  while (offset < size) {
    size_t chunk = size - offset;
    if (chunk > HASH_CHUNK_SIZE)
      chunk = HASH_CHUNK_SIZE;

    err = bootloader_flash_read(flash_offset + offset, read_buf, chunk, true);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "bootloader_flash_read failed at offset %u: 0x%x", offset,
               err);
      return -1;
    }

    rc = wolfTPM2_HashUpdate(dev, &hash, read_buf, (word32)chunk);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "wolfTPM2_HashUpdate failed: 0x%x %s", rc,
               TPM2_GetRCString(rc));
      return rc;
    }

    offset += chunk;

    wdt_hal_write_protect_disable(&rtc_wdt_ctx);
    wdt_hal_feed(&rtc_wdt_ctx);
    wdt_hal_write_protect_enable(&rtc_wdt_ctx);
  }

  word32 digest_sz = 32;
  rc = wolfTPM2_HashFinish(dev, &hash, hash_out, &digest_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_HashFinish failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  return TPM_RC_SUCCESS;
}

/*hash with the backend selected in menuconfig (SSBL_HASH_BACKEND)*/
static int hash_from_flash(WOLFTPM2_DEV *dev, uint32_t flash_offset, size_t size,
                           uint8_t hash_out[32]) {
#if CONFIG_SSBL_HASH_BACKEND_TPM
  return tpm_hash_from_flash(dev, flash_offset, size, hash_out);
#else
  return esp_hash_from_flash(flash_offset, size, hash_out);
#endif
}

static int hash_buffer(WOLFTPM2_DEV *dev, const uint8_t *data, size_t size,
                       uint8_t hash_out[32]) {
#if CONFIG_SSBL_HASH_BACKEND_TPM
  return tpm_hash_buffer(dev, data, size, hash_out);
#else
  return esp_hash_buffer(data, size, hash_out);
#endif
}

int hash_ssbl_image(WOLFTPM2_DEV *dev, uint8_t hash_out[32]) {

  int rc;
  esp_err_t err;
  ESP_LOGI(TAG, "hash_ssbl_image()");
  ESP_LOGI(TAG, "Bootloader offset: 0x%x", CONFIG_BOOTLOADER_OFFSET_IN_FLASH);

  esp_partition_pos_t part = {
      .offset = CONFIG_BOOTLOADER_OFFSET_IN_FLASH,
      .size = CONFIG_PARTITION_TABLE_OFFSET - CONFIG_BOOTLOADER_OFFSET_IN_FLASH,
  };
  esp_image_metadata_t meta;
  memset(&meta, 0, sizeof(meta));

  err = esp_image_get_metadata(&part, &meta);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "esp_image_get_metadata failed: 0x%x", err);
    return -1;
  }

  size_t image_size = meta.image_len;
  // remove sha256 footer
  if (meta.image.hash_appended) {
    image_size -= SHA_FOOTER_SIZE;
  }

  ESP_LOGI(TAG, "Image size (without footer): %u bytes (0x%x)", image_size,
           image_size);
  ESP_LOGI(TAG, "Footer SHA256:");
  for (int i = 0; i < 32; i++)
    esp_rom_printf("%02x", meta.image_digest[i]);
  esp_rom_printf("\n");

  rc = hash_from_flash(dev, CONFIG_BOOTLOADER_OFFSET_IN_FLASH, image_size, hash_out);

  if(rc != ESP_OK){
    return rc;
  }

  ESP_LOGI(TAG, "SSBL SHA256:");
  for (int i = 0; i < 32; i++)
    esp_rom_printf("%02x", hash_out[i]);
  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}

int hash_partition_table(WOLFTPM2_DEV *dev, uint8_t hash_out[32]) {
  int rc;

  ESP_LOGI(TAG, "hash_partition_table");
  ESP_LOGI(TAG, "Partition table offset: 0x%x size: 0x%x",
           CONFIG_PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE);

  rc = hash_from_flash(dev, CONFIG_PARTITION_TABLE_OFFSET,
                       PARTITION_TABLE_SIZE, hash_out);
  if (rc != ESP_OK)
    return rc;

  ESP_LOGI(TAG, "Partition Table SHA256:");
  for (int i = 0; i < 32; i++)
    esp_rom_printf("%02x", hash_out[i]);
  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}

int hash_efuse_config(WOLFTPM2_DEV *dev, uint8_t hash_out[32]) {
  int rc;
  esp_err_t err;

  ESP_LOGI(TAG, "hash_efuse_config");

  efuse_config_t config;
  memset(&config, 0, sizeof(config));

  /*flash encryption state*/
  config.flash_enc_enabled = esp_flash_encryption_enabled() ? 1 : 0;
  ESP_LOGI(TAG, "Flash enc enabled: %u", config.flash_enc_enabled);

  /*secure boot key digests*/
  esp_secure_boot_key_digests_t digests;
  memset(&digests, 0, sizeof(digests));

  err = esp_secure_boot_read_key_digests(&digests);
  if (err != ESP_OK) {
    ESP_LOGW(
        TAG,
        "esp_secure_boot_read_key_digests failed: 0x%x, secure boot inactive?",
        err);
  } else {
    ESP_LOGI(TAG, "Secure-Boot enabled: 1");
    for (int i = 0; i < SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS; i++) {
      if (digests.key_digests[i] != NULL) {
        memcpy(config.key_digests[i], digests.key_digests[i],
               ESP_SECURE_BOOT_KEY_DIGEST_SHA_256_LEN);
        ESP_LOGI(TAG, "Key digest [%d]:", i);
        for (int j = 0; j < ESP_SECURE_BOOT_KEY_DIGEST_SHA_256_LEN; j++) {
          esp_rom_printf("%02x", config.key_digests[i][j]);
        }
        esp_rom_printf("\n");
      } else {
        ESP_LOGI(TAG, "Key digest [%d]: (empty)", i);
      }
    }
  }

  ESP_LOGI(TAG, "eFuse config struct size: %u bytes", sizeof(efuse_config_t));

  rc = hash_buffer(dev, (const uint8_t *)&config, sizeof(config), hash_out);
  if (rc != ESP_OK)
    return rc;

  ESP_LOGI(TAG, "eFuse Config SHA256:");
  for (int i = 0; i < 32; i++)
    esp_rom_printf("%02x", hash_out[i]);
  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}

int extend_pcr(WOLFTPM2_DEV *dev, const uint8_t hash[32], uint8_t pcr_num) {
  ESP_LOGI(TAG, "extend_pcr");

  int rc = wolfTPM2_ExtendPCR(dev, pcr_num, TPM_ALG_SHA256, hash, 32);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "PCR[%u] extend failed: 0x%x %s", pcr_num, rc,
             TPM2_GetRCString(rc));
    return rc;
  }
  ESP_LOGI(TAG, "PCR[%u] extended successfully", pcr_num);
  return TPM_RC_SUCCESS;
}

int read_print_pcr(WOLFTPM2_DEV *dev, uint8_t pcr_num) {
  byte digest[32];
  int digest_len = 32;

  int rc = wolfTPM2_ReadPCR(dev, pcr_num, TPM_ALG_SHA256, digest, &digest_len);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "PCR[%u] read failed: 0x%x %s", pcr_num, rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  ESP_LOGI(TAG, "PCR[%u]: ", pcr_num);
  for (int i = 0; i < digest_len; i++) {
    esp_rom_printf("%02x", digest[i]);
  }
  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}

int is_pcr_zero_print(WOLFTPM2_DEV *dev, uint8_t pcr_num, bool *is_zero) {
  byte digest[32];
  int digest_len = 32;

  int rc = wolfTPM2_ReadPCR(dev, pcr_num, TPM_ALG_SHA256, digest, &digest_len);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "PCR[%u] read failed: 0x%x %s", pcr_num, rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  /*print*/
  ESP_LOGI(TAG, "PCR[%u]: ", pcr_num);
  for (int i = 0; i < digest_len; i++) {
    esp_rom_printf("%02x", digest[i]);
  }
  esp_rom_printf("\n");

  static const byte zero_pcr[32] = {0};
  *is_zero = (memcmp(digest, zero_pcr, 32) == 0);

  if (*is_zero) {
    ESP_LOGI(TAG, "PCR%u is zero.", pcr_num);
  } else {
    ESP_LOGI(TAG, "PCR%u is NOT zero.", pcr_num);
  }

  return TPM_RC_SUCCESS;
}

void init_and_test_tpm2(void) {
  /*initialize and test wolftpm*/
  char mydata[1024];
  int rc;
  int retries = 0;
  WOLFTPM2_CAPS caps;
  WOLFTPM2_DEV dev;

  /*proper init*/
  rc = wolfTPM2_Init(&dev, TPM2_IoCb_Espressif_I2C, mydata);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_Init failed: 0x%x %s", rc, TPM2_GetRCString(rc));
  } else {
    ESP_LOGI(TAG, "wolfTPM2_Init was successful.");
  }

  int tpmDevId;
  tpmDevId = wolfTPM2_GetTpmDevId(&dev);
  ESP_LOGI(TAG, "Device ID: %d", tpmDevId);

  rc = wolfTPM2_SelfTest(&dev);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "TPM2_SelfTest failed 0x%x: %s", rc, TPM2_GetRCString(rc));
  } else {
    ESP_LOGI(TAG, "wolfTPM2_SelfTest was successful.");
  }
  esp_rom_delay_us(100000);
  do {
    rc = wolfTPM2_Cleanup(&dev);
    if (rc == TPM_RC_RETRY) {
      ESP_LOGW(TAG, "TPM2_Cleanup retry %d ", retries + 1);
      esp_rom_delay_us(500000);
      retries++;
    }
  } while (rc == TPM_RC_RETRY && retries < MAX_RETRIES);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "TPM2_Cleanup failed 0x%x: %s", rc, TPM2_GetRCString(rc));
  } else {
    ESP_LOGI(TAG, "wolfTPM2_Cleanup was successful.");
  }

  /*complete, independent test*/
  rc = wolfTPM2_Test(TPM2_IoCb_Espressif_I2C, mydata,
                     &caps); // initializes and closes connection afterwards (!)
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "TPM2_Test failed 0x%x: %s", rc, TPM2_GetRCString(rc));
  } else {
    ESP_LOGI(TAG, "wolfTPM2_Test was successful.");
  }

  ESP_LOGI(TAG, "TPM Model: %s", caps.vendorStr);
  ESP_LOGI(TAG, "Firmware Version Vendor: %d", caps.fwVerVendor);
  ESP_LOGI(TAG, "Firmware Version Major: %d", caps.fwVerMajor);
  ESP_LOGI(TAG, "Firmware Version Minor: %d", caps.fwVerMinor);
  ESP_LOGI(TAG, "Manufacturer: %s", caps.mfgStr);
  ESP_LOGI(TAG, "WolfTPM Version: %s", LIBWOLFTPM_VERSION_STRING);
}

bool reboot_nonce_exists(WOLFTPM2_DEV *dev) {
  int rc;
  WOLFTPM2_NV nv;
  memset(&nv, 0, sizeof(nv));

  /*check if there is a nonce*/
  rc = wolfTPM2_NVOpen(dev, &nv, NV_REBOOT_NONCE_INDEX, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGI(TAG, "No reboot nonce in NV (rc=0x%x)", rc);
    return false;
  }
  return true;
}

int reboot_nonce_write_pcr(WOLFTPM2_DEV *dev) {
  int rc;
  WOLFTPM2_NV nv;
  memset(&nv, 0, sizeof(nv));

  rc = wolfTPM2_NVOpen(dev, &nv, NV_REBOOT_NONCE_INDEX, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGI(TAG, "No reboot nonce in NV (rc=0x%x)", rc);
    return rc;
  }

  /*read nonce*/
  uint8_t nonce[NV_REBOOT_NONCE_SIZE];
  word32 nonce_sz = sizeof(nonce);

  wolfTPM2_SetAuthHandle(dev, 0, &nv.handle);

  ESP_LOGI(TAG, "reading reboot nonce");
  rc = wolfTPM2_NVReadAuth(dev, &nv, NV_REBOOT_NONCE_INDEX, nonce, &nonce_sz, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "NVReadAuth failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return rc;
  }
  /*the index is filled by the app, check that it holds a full nonce*/
  if (nonce_sz != NV_REBOOT_NONCE_SIZE) {
    ESP_LOGE(TAG, "reboot nonce has %lu bytes, expected %d",
             (unsigned long)nonce_sz, NV_REBOOT_NONCE_SIZE);
    return TPM_RC_SIZE;
  }

  ESP_LOGI(TAG, "Reboot nonce read from NV (%lu bytes):", (unsigned long)nonce_sz);
  for (int i = 0; i < (int)nonce_sz; i++)
    esp_rom_printf("%02x", nonce[i]);
  esp_rom_printf("\n");

  /*write to pcr*/
  rc = wolfTPM2_ExtendPCR(dev, PCR_NUM_ATTEST_REBOOT, TPM_ALG_SHA256, nonce,
                          (int)nonce_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "ExtendPCR[%d] failed: 0x%x %s", PCR_NUM_ATTEST_REBOOT, rc,
             TPM2_GetRCString(rc));
    return rc;
  }
  ESP_LOGI(TAG, "PCR[%d] extended with reboot nonce", PCR_NUM_ATTEST_REBOOT);

  /*delete nonce from nv*/
  WOLFTPM2_HANDLE owner;
  memset(&owner, 0, sizeof(owner));
  owner.hndl = TPM_RH_OWNER;
  rc = wolfTPM2_NVDeleteAuth(dev, &owner, NV_REBOOT_NONCE_INDEX);
  if (rc != TPM_RC_SUCCESS) {
    /*pcr is already extended with the nonce. Dont abort hard, continue*/
    ESP_LOGW(TAG, "Deleting nonce from NV failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return TPM_RC_SUCCESS;
  }

  ESP_LOGI(TAG, "Reboot nonce deleted from NV");
  return TPM_RC_SUCCESS;
}

void system_hardware_reset(void) {
  ESP_LOGI(TAG, "Hardware resetting TPM and ESP via TPS3808 MR..");
  gpio_ll_pullup_en(&GPIO, GPIO_RESET_PIN);
  gpio_ll_output_enable(&GPIO, GPIO_RESET_PIN);
  /*MR low asserts the global reset bus, the esp is reset within this delay.
   *afterwards MR is released (internal pull-up) and the supervisor holds the reset for its 
   timeout before releasing esp and tpm*/
  gpio_ll_set_level(&GPIO, GPIO_RESET_PIN, 0);
  esp_rom_delay_us(5000);
  /*only reached if the reset bus did not reset the esp*/
  gpio_ll_set_level(&GPIO, GPIO_RESET_PIN, 1);
  ESP_LOGE(TAG, "hardware reset failed, software reset");
  esp_rom_software_reset_system();
  while (1) {
    ESP_LOGE(TAG, "Bootlooping, something is wrong with the TPS3808 Supervisor or the global reset bus.");
    esp_rom_delay_us(3000000);
  }
}

/*digits up to the next '-' or the end (an empty number, other characters or overflow will fail).*/
bool parse_build_number(const char *s, uint32_t *out) {
  const char *start = s;
  uint32_t result = 0;
  while (*s >= '0' && *s <= '9') {
    uint32_t digit = (uint32_t)(*s - '0');
    if (result > (UINT32_MAX - digit) / 10) {
      return false;
    }
    result = result * 10 + digit;
    s++;
  }
  if (s == start || (*s != '-' && *s != '\0')) {
    return false;
  }
  *out = result;
  return true;
}

int get_app_version(char version_out[32], uint32_t app_offset,
                    uint32_t *build_number_out) {
  ESP_LOGI(TAG, "Getting App Version at Offset: %u", app_offset);
  ssbl_app_desc_t app_desc;

  esp_err_t err = bootloader_flash_read(app_offset + APP_DESC_OFFSET, &app_desc,
                                        sizeof(ssbl_app_desc_t), true);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to read app_desc: 0x%x", err);
    return err;
  }
  if (app_desc.magic_word != ESP_APP_DESC_MAGIC_WORD) {
    ESP_LOGE(TAG, "Invalid app_desc magic: 0x%08lx", app_desc.magic_word);
    return -1;
  }

  memcpy(version_out, app_desc.version, 32);
  version_out[31] = '\0';

  ESP_LOGI(TAG, "Version of Image at offset %u is %s", app_offset, version_out);

  if (build_number_out != NULL) {
    const char *dash = strchr(version_out, '-');
    if (dash == NULL || !parse_build_number(dash + 1, build_number_out)) {
      ESP_LOGE(TAG, "no valid build number in version %s", version_out);
      return -1;
    }
    ESP_LOGI(TAG, "Build number is: %u", *build_number_out);
  }
  return ESP_OK;
}

int hash_version(WOLFTPM2_DEV *dev, const char version[32],
                 uint8_t digest_out[32]) {
  int rc = hash_buffer(dev, (const uint8_t *)version, 32, digest_out);
  if (rc != TPM_RC_SUCCESS) {
    return rc;
  }

  ESP_LOGI(TAG, "Version hash:");
  for (int i = 0; i < 32; i++)
    esp_rom_printf("%02x", digest_out[i]);
  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}
