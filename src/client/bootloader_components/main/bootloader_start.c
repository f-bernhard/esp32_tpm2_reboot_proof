/*
 * SPDX-FileCopyrightText: 2015-2021 Espressif Systems (Shanghai) CO LTD
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: Apache-2.0 AND GPL-3.0-or-later
 *
 * Based on the ESP-IDF custom bootloader example (bootloader_override),
 * modified to add TPM measurements, anti-rollback and partition selection.
 */

#include "anti_rollback.h"
#include "ssbl_util.h"
#include "util.h"
#include "wolftpm/tpm2.h"

static int select_partition_number(bootloader_state_t *bs);
static int select_boot_partition(const bootloader_state_t *bs, int selected,
                                 uint32_t counter, char version_out[32],
                                 uint32_t *build_out);

/* a measurement that failed must abort the boot process */
static void require_ok(int rc, const char *what) {
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "%s failed 0x%x, resetting", what, rc);
    system_hardware_reset();
  }
}

/*
 * We arrive here after the ROM bootloader finished loading this second stage
 * bootloader from flash. The hardware is mostly uninitialized, flash cache is
 * down and the app CPU is in reset. We do have a stack, so we can do the
 * initialization in C.
 */
void __attribute__((noreturn)) call_start_cpu0(void) {
  // 1. Hardware initialization
  if (bootloader_init() != ESP_OK) {
    bootloader_reset();
  }

#ifdef CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP
  // If this boot is a wake up from the deep sleep then go to the short way,
  // try to load the application which worked before deep sleep.
  // It skips a lot of checks due to it was done before (while first boot).
  bootloader_utility_load_boot_image_from_deep_sleep();
  // If it is not successful try to load an application as usual.
#endif

  // 2. Select the number of boot partition
  bootloader_state_t bs = {0};
  int boot_index = select_partition_number(&bs);
  if (boot_index == INVALID_INDEX) {
    bootloader_reset();
  }

  /* BEGIN CUSTOMIZED PART */
#if CONFIG_SSBL_HASH_BACKEND_TPM
  ESP_LOGI(TAG, "hash backend: tpm");
#else
  ESP_LOGI(TAG, "hash backend: sha");
#endif
  ESP_LOGI(TAG, "Hello from customized SSBL!");

  int rc;

  /* initialize tpm2 */
  WOLFTPM2_DEV dev;
  int retries = 0;
  do {
    rc = wolfTPM2_Init(&dev, TPM2_IoCb_Espressif_I2C, NULL);
    if (rc == TPM_RC_RETRY) {
      ESP_LOGW(TAG, "wolfTPM2_Init retry %d ", retries + 1);
      esp_rom_delay_us(500000); // 500ms
      retries++;
    }
  } while (rc == TPM_RC_RETRY && retries < MAX_RETRIES);

  /* reboot system if init failed after max_retries */
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "reset_system since wolfTPM2_Init failed %d times",
             MAX_RETRIES);
    esp_rom_software_reset_system();
  } else {
    ESP_LOGI(TAG, "wolfTPM2_Init was successful.");
  }

  /* read pcrs and check if the value is 0x00, otherwise the tpm kept its state */
  bool pcr0_zero = false, pcr1_zero = false, pcr2_zero = false;
  rc = is_pcr_zero_print(&dev, PCR_NUM_ATTEST, &pcr0_zero);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "is_pcr_zero of PCR[%u] failed", PCR_NUM_ATTEST);
  }
  rc = is_pcr_zero_print(&dev, PCR_NUM_ATTEST_REBOOT, &pcr1_zero);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "is_pcr_zero of PCR[%u] failed", PCR_NUM_ATTEST_REBOOT);
  }
  rc = is_pcr_zero_print(&dev, PCR_NUM_ATTEST_VERSION, &pcr2_zero);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "is_pcr_zero of PCR[%u] failed", PCR_NUM_ATTEST_VERSION);
  }

  if (!pcr0_zero || !pcr1_zero || !pcr2_zero) {
    ESP_LOGE(TAG, "PCR was not zero! Resetting TPM and system!");
    system_hardware_reset(); //resets both the esp and tpm
  }

  /* anti rollback: read the counter from the tpm (the policy requires PCR[0] == 0x00..)
   * and boot only a verified image with build >= counter */
  uint32_t counter = 0;
  bool counter_written = false;
  rc = anti_rollback_read_counter(&dev, &counter, &counter_written);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "reading rollback counter failed 0x%x, resetting", rc);
    system_hardware_reset();
  }

  char boot_version[32];
  uint32_t boot_build = 0;
  int selected_index = boot_index;
  ESP_LOGI(TAG, "verifying boot image");
  boot_index = select_boot_partition(&bs, selected_index, counter,
                                     boot_version, &boot_build);
  if (boot_index == INVALID_INDEX) {
    while (1) {
      ESP_LOGE(TAG, "no verified image with build >= %lu, bootlooping",
               (unsigned long)counter);
      esp_rom_delay_us(3000000);
    }
  }
  ESP_LOGI(TAG, "boot image selected");
  if (boot_index != selected_index) {
    ESP_LOGW(TAG, "falling back from boot index %d to %d (build %lu)",
             selected_index, boot_index, (unsigned long)boot_build);
  }

  if (!counter_written || boot_build > counter) {
    ESP_LOGI(TAG, "updating rollback counter %lu -> %lu",
             (unsigned long)counter, (unsigned long)boot_build);
    rc = nv_write(&dev, boot_build);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "updating rollback counter failed 0x%x, resetting", rc);
      system_hardware_reset();
    }
  }

  /* PCR_NUM_ATTEST_REBOOT must not stay 0x00.. when the app starts, otherwise
   * the app could extend it with a nonce of its choice and fake a reboot proof.
   * without a usable nonce the filler 0x11.. is extended (normal boot) */
  rc = TPM_RC_FAILURE;
  if (reboot_nonce_exists(&dev)) {
    ESP_LOGI(TAG, "nonce exists, extending it into pcr[%d]",
             PCR_NUM_ATTEST_REBOOT);
    rc = reboot_nonce_write_pcr(&dev);
  }
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGI(TAG, "no usable nonce, filling pcr[%d] with 0x111..",
             PCR_NUM_ATTEST_REBOOT);
    static const uint8_t filler[32] = {
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    };
    require_ok(extend_pcr(&dev, filler, PCR_NUM_ATTEST_REBOOT),
               "extend_pcr (reboot filler)");
  }

  /* read and hash ssbl image (without sha256 footer), partition table and
   * efuse config, extend them into PCR_NUM_ATTEST */
  uint8_t ssbl_image_hash[32];
  require_ok(hash_ssbl_image(&dev, ssbl_image_hash), "hash_ssbl_image");

  uint8_t part_table_hash[32];
  require_ok(hash_partition_table(&dev, part_table_hash),
             "hash_partition_table");

  uint8_t efuse_config_hash[32];
  require_ok(hash_efuse_config(&dev, efuse_config_hash), "hash_efuse_config");

  require_ok(extend_pcr(&dev, ssbl_image_hash, PCR_NUM_ATTEST),
             "extend_pcr (ssbl)");
  require_ok(extend_pcr(&dev, part_table_hash, PCR_NUM_ATTEST),
             "extend_pcr (partition table)");
  require_ok(extend_pcr(&dev, efuse_config_hash, PCR_NUM_ATTEST),
             "extend_pcr (efuse config)");

  /* version of the image that is actually booted */
  uint8_t version_hash[32];
  require_ok(hash_version(&dev, boot_version, version_hash), "hash_version");
  require_ok(extend_pcr(&dev, version_hash, PCR_NUM_ATTEST_VERSION),
             "extend_pcr (app version)");

  /* read and print pcr registers (for reference) */
  read_print_pcr(&dev, PCR_NUM_ATTEST);
  read_print_pcr(&dev, PCR_NUM_ATTEST_REBOOT);
  read_print_pcr(&dev, PCR_NUM_ATTEST_VERSION);

  /* lock the platform hierarchy before the app runs, so that it cannot delete
   * or redefine the rollback index. */
  rc = platform_hierarchy_disable(&dev);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "platform hierarchy still enabled, restarting");
    system_hardware_reset();
  }

  /* cleanup tpm */
  rc = wolfTPM2_Cleanup(&dev);
  if (rc != TPM_RC_SUCCESS){
    ESP_LOGE(TAG, "wolfTPM2_Cleanup failed 0x%x", rc);
  }

  /* END CUSTOMIZED PART */

  // 3. Load the app image for booting
  bootloader_utility_load_boot_image(&bs, boot_index);
}

static const esp_partition_pos_t *partition_pos(const bootloader_state_t *bs,
                                                int index) {
  if (index == FACTORY_INDEX) {
    return &bs->factory;
  }
  if (index == TEST_APP_INDEX) {
    return &bs->test;
  }
  return &bs->ota[index];
}

/* an image is bootable if it passes the full verification (hash and secure
 * boot signature) and its build number is not lower than the rollback
 * counter. the build number is read only after the verification, so an
 * unsigned image cannot raise the counter */
static bool image_bootable(const esp_partition_pos_t *pos, uint32_t counter,
                           char version[32], uint32_t *build) {
  esp_image_metadata_t data;

  if (pos->size == 0) {
    return false;
  }
  if (esp_image_verify(ESP_IMAGE_VERIFY_SILENT, pos, &data) != ESP_OK) {
    ESP_LOGW(TAG, "image at 0x%lx failed verification",
             (unsigned long)pos->offset);
    return false;
  }
  if (get_app_version(version, pos->offset, build) != ESP_OK) {
    return false;
  }
  if (*build < counter) {
    ESP_LOGE(TAG, "ROLLBACK: image at 0x%lx has build %lu < counter %lu",
             (unsigned long)pos->offset, (unsigned long)*build,
             (unsigned long)counter);
    return false;
  }
  return true;
}

/*boot the selected partition if it is bootable, otherwise the bootable image
 * with the highest build number. INVALID_INDEX if there is none*/
static int select_boot_partition(const bootloader_state_t *bs, int selected,
                                 uint32_t counter, char version_out[32],
                                 uint32_t *build_out) {
  if (image_bootable(partition_pos(bs, selected), counter, version_out,
                     build_out)) {
    return selected;
  }

  ESP_LOGE(TAG, "selected boot index %d is not bootable, searching fallback",
           selected);
  int best = INVALID_INDEX;
  char version[32];
  uint32_t build;
  /*candidates: factory and all ota slots, except the selected one*/
  for (int i = FACTORY_INDEX; i < (int)bs->app_count; i++) {
    if (i == selected) {
      continue;
    }
    if (image_bootable(partition_pos(bs, i), counter, version, &build) &&
        (best == INVALID_INDEX || build > *build_out)) {
      best = i;
      *build_out = build;
      memcpy(version_out, version, 32);
    }
  }
  return best;
}

// Select the number of boot partition
static int select_partition_number(bootloader_state_t *bs) {
  // 1. Load partition table
  if (!bootloader_utility_load_partition_table(bs)) {
    ESP_LOGE(TAG, "load partition table error!");
    return INVALID_INDEX;
  }

  // 2. Select the number of boot partition
  return bootloader_utility_get_selected_boot_partition(bs);
}

#if CONFIG_LIBC_NEWLIB
// Return global reent struct if any newlib functions are linked to bootloader
struct _reent *__getreent(void) { return _GLOBAL_REENT; }
#endif