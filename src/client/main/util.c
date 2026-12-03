/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "util.h"
#include "driver/gpio.h"
#include "esp_system.h"

static const char *TAG = "util";

/*expected pcr value if filled with 0x111.. by the bootloader:
 * sha256(0x00 * 32 || 0x11 * 32), pre-calculated*/
static const uint8_t expected_filler_pcr[32] = {
    0x88, 0x78, 0xb1, 0x5a, 0x7d, 0x6a, 0x3a, 0x4f, 0x46, 0x4e, 0x8f,
    0x9f, 0x42, 0x59, 0x1d, 0xbc, 0x0c, 0xf4, 0xbe, 0xde, 0xa0, 0xec,
    0x30, 0x90, 0x03, 0xd2, 0xb2, 0xee, 0x53, 0x65, 0x5e, 0xf8};

void get_app_sha256_hex(char *out_str) {
  const esp_app_desc_t *app_desc = esp_app_get_description();
  if (!app_desc || !out_str) {
    return;
  }

  for (int i = 0; i < sizeof(app_desc->app_elf_sha256); i++) {
    sprintf(&out_str[i * 2], "%02x", app_desc->app_elf_sha256[i]);
  }
  out_str[2 * sizeof(app_desc->app_elf_sha256)] = '\0';
}

void tpm_stack_size_check(void) {
#ifdef CONFIG_MAIN_TASK_STACK_SIZE
  if (CONFIG_MAIN_TASK_STACK_SIZE < MIN_TPM_TEST_STACK_SIZE) {
    ESP_LOGE(TAG, "CONFIG_MAIN_TASK_STACK_SIZE may be too small!");
  }
#else
  ESP_LOGE(TAG, "No CONFIG_MAIN_TASK_STACK_SIZE defined?");
#endif

#ifdef CONFIG_ESP_MAIN_TASK_STACK_SIZE
  if (CONFIG_ESP_MAIN_TASK_STACK_SIZE < MIN_TPM_TEST_STACK_SIZE) {
    ESP_LOGE(TAG, "CONFIG_ESP_MAIN_TASK_STACK_SIZE may be too small!");
  }
#else
  ESP_LOGE(TAG, "No CONFIG_ESP_MAIN_TASK_STACK_SIZE defined?");
#endif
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

void test_tpm2(void) {
  /*initialize and test wolftpm*/
  char mydata[1024];
  int rc;
  int retries = 0;
  WOLFTPM2_CAPS caps;
  WOLFTPM2_DEV dev;

  /*proper init*/
  rc = wolfTPM2_Init(&dev, TPM2_IoCb, mydata);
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
  esp_rom_delay_us(500000);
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
  rc = wolfTPM2_Test(TPM2_IoCb, mydata,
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

int reboot_nonce_write(WOLFTPM2_DEV *dev, const uint8_t nonce[32]) {
  int rc;

  /*owner handle (empty owner password)*/
  WOLFTPM2_HANDLE owner;
  memset(&owner, 0, sizeof(owner));
  owner.hndl = TPM_RH_OWNER;

  /*clear previous nv, but only if available*/
  WOLFTPM2_NV nv_check;
  memset(&nv_check, 0, sizeof(nv_check));
  if (wolfTPM2_NVOpen(dev, &nv_check, NV_REBOOT_NONCE_INDEX, NULL, 0) ==
      TPM_RC_SUCCESS) {
    wolfTPM2_NVDeleteAuth(dev, &owner, NV_REBOOT_NONCE_INDEX);
    ESP_LOGI(TAG, "Existing nonce NV deleted");
  }

  /*create nv area*/
  WOLFTPM2_NV nv;
  memset(&nv, 0, sizeof(nv));

  /*attributes: read/write with the (empty) index auth instead of owner auth,
   * no dictionary attack counter (no lockout rule)*/
  rc = wolfTPM2_NVCreateAuth(dev, &owner, &nv, NV_REBOOT_NONCE_INDEX,
                             TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD |
                                 TPMA_NV_NO_DA,
                             NV_REBOOT_NONCE_SIZE, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "NVCreateAuth failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return rc;
  }

  wolfTPM2_SetAuthHandle(dev, 0, &nv.handle);

  /*write nonce*/
  rc = wolfTPM2_NVWriteAuth(dev, &nv, NV_REBOOT_NONCE_INDEX, (byte *)nonce,
                            NV_REBOOT_NONCE_SIZE, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "NVWriteAuth failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return rc;
  }

  ESP_LOGI(TAG, "Reboot nonce written to NV 0x%08x:", NV_REBOOT_NONCE_INDEX);
  for (int i = 0; i < 32; i++)
    esp_rom_printf("%02x", nonce[i]);
  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}

bool reboot_pcr_nonce_exists(const uint8_t reboot_pcr[32]) {
  if (memcmp(reboot_pcr, expected_filler_pcr, 32) == 0) {
    ESP_LOGI(TAG, "PCR[%d] (reboot nonce pcr) was 0x111.. in ssbl, skipping "
                  "for quote", PCR_NUM_ATTEST_REBOOT);
    return false;
  }
  ESP_LOGI(TAG, "PCR[%d] (reboot nonce pcr) is valid, quoting this pcr too",
           PCR_NUM_ATTEST_REBOOT);
  return true;
}

int tpm_handle_exists(WOLFTPM2_DEV *dev, TPM_HANDLE handle) {
  WOLFTPM2_KEY key;
  memset(&key, 0, sizeof(key));
  int rc = wolfTPM2_ReadPublicKey(dev, &key, handle);
  return (rc == TPM_RC_SUCCESS) ? 1 : 0;
}

int tpm_ek_read(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *ek) {
  int rc;

  ESP_LOGI(TAG, "Loading EK from TPM_RH_ENDORSEMENT hierarchy...");

  /*createEK does not create a new key in the ek hierachy, but derives
  deterministically from the EK-Hierarchy. */
  rc = wolfTPM2_CreateEK(dev, ek, TPM_ALG_ECC);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "CreateEK failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return rc;
  }

  ESP_LOGI(TAG, "EK loaded (handle 0x%08x)", ek->handle.hndl);
  /*print public area of ek*/
  ESP_LOGI(TAG, "EK Public Key (ECC P-256):");
  ESP_LOGI(TAG, "  X: ");
  for (int i = 0; i < (int)ek->pub.publicArea.unique.ecc.x.size; i++)
    esp_rom_printf("%02x", ek->pub.publicArea.unique.ecc.x.buffer[i]);

  esp_rom_printf("\n");
  ESP_LOGI(TAG, "  Y: ");
  for (int i = 0; i < (int)ek->pub.publicArea.unique.ecc.y.size; i++)
    esp_rom_printf("%02x", ek->pub.publicArea.unique.ecc.y.buffer[i]);

  esp_rom_printf("\n");

  return TPM_RC_SUCCESS;
}

int tpm_srk_init(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *srk) {
  int rc;

  if (tpm_handle_exists(dev, SRK_PERSISTENT_HANDLE)) {
    ESP_LOGI(TAG, "SRK found at 0x%08x", SRK_PERSISTENT_HANDLE);
    rc = wolfTPM2_ReadPublicKey(dev, srk, SRK_PERSISTENT_HANDLE);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "ReadPublicKey (SRK) failed: 0x%x %s", rc,
               TPM2_GetRCString(rc));
      return rc;
    }
    srk->handle.hndl = SRK_PERSISTENT_HANDLE;
    return TPM_RC_SUCCESS;
  }

  ESP_LOGI(TAG, "SRK does not exist, creating one");

  /* wolfTPM2_GetKeyTemplate_ECC_SRK*/

  TPMT_PUBLIC srk_template;
  rc = wolfTPM2_GetKeyTemplate_ECC_SRK(&srk_template);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "GetKeyTemplate_ECC_SRK failed: 0x%x", rc);
    return rc;
  }

  rc = wolfTPM2_CreatePrimaryKey(dev, srk, TPM_RH_OWNER, &srk_template, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "CreatePrimaryKey (SRK) failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    return rc;
  }

  rc = wolfTPM2_NVStoreKey(dev, TPM_RH_OWNER, srk, SRK_PERSISTENT_HANDLE);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "NVStoreKey (SRK) failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    return rc;
  }

  ESP_LOGI(TAG, "SRK stored at 0x%08x", SRK_PERSISTENT_HANDLE);
  return TPM_RC_SUCCESS;
}

int tpm_ak_init(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *ak, WOLFTPM2_KEY *srk) {
  int rc;

  ESP_LOGI(TAG, "tpm_ak_init");

  if (tpm_handle_exists(dev, AK_PERSISTENT_HANDLE)) {
    ESP_LOGI(TAG, "AK found at 0x%x", AK_PERSISTENT_HANDLE);
    rc = wolfTPM2_ReadPublicKey(dev, ak, AK_PERSISTENT_HANDLE);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "ReadPublicKey (AK) failed: 0x%x %s", rc,
               TPM2_GetRCString(rc));
      return rc;
    }
    ak->handle.hndl = AK_PERSISTENT_HANDLE;
    ESP_LOGI(TAG, "AK loaded successfully");
    return TPM_RC_SUCCESS;
  }

  /*create ak with srk as parent*/
  rc = wolfTPM2_CreateAndLoadAIK(dev, ak, TPM_ALG_ECC, srk, NULL, 0);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "CreateAndLoadAIK failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    wolfTPM2_UnloadHandle(dev, &srk->handle);
    return rc;
  }

  ESP_LOGI(TAG, "AK created at transient handle 0x%08x", ak->handle.hndl);

  rc = wolfTPM2_NVStoreKey(dev, TPM_RH_OWNER, ak, AK_PERSISTENT_HANDLE);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "NVStoreKey (AK) failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    wolfTPM2_UnloadHandle(dev, &srk->handle);
    return rc;
  }

  ESP_LOGI(TAG, "AK stored at 0x%08x", AK_PERSISTENT_HANDLE);
  wolfTPM2_UnloadHandle(dev, &srk->handle);
  return TPM_RC_SUCCESS;
}

int tpm_key_export_pem(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key, uint8_t *buf,
                       int buf_sz) {
  word32 out_sz = (word32)buf_sz;
  int rc = wolfTPM2_ExportPublicKeyBuffer(dev, key, WOLFSSL_FILETYPE_PEM, buf,
                                          &out_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "ExportPublicKeyBuffer (PEM) failed: %d", rc);
    return rc;
  }
  ESP_LOGI(TAG, "Public key exported as PEM (%d bytes)", out_sz);
  return out_sz;
}

void system_hardware_reset(void) {
  ESP_LOGI(TAG, "Hardware resetting TPM and ESP via TPS3808 MR..");

  gpio_set_level(GPIO_RESET_PIN, 0);
  gpio_set_direction(GPIO_RESET_PIN, GPIO_MODE_OUTPUT);
  vTaskDelay(pdMS_TO_TICKS(100));

  /*only reached if the reset bus failed, the bootloader then resets the tpm*/
  ESP_LOGE(TAG, "hardware reset failed, falling back to esp_restart, bootloader catches if the tpm was not reset");
  esp_restart();
}
