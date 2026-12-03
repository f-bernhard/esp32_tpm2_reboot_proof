/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef _SSBL_UTIL_H_
#define _SSBL_UTIL_H_

static const char *TAG = "custom-boot";

/*espressif bootloader*/
#include "bootloader_common.h"
#include "bootloader_init.h"
#include "bootloader_utility.h"
#include "bootloader_sha.h"
#include "bootloader_flash.h"
#include "bootloader_flash_priv.h"

/*wolftpm*/
#include <hal/tpm_io.h> //must be included for TPM2_IoCb
#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/version.h>

/*espressif*/
#include "esp_image_format.h"
#include "esp_flash_encrypt.h"
#include "esp_secure_boot.h"
#include "esp_flash_partitions.h"
#include "esp_rom_sys.h"
#include "esp_efuse.h"
#include "hal/wdt_hal.h"
#include "hal/gpio_ll.h"
#include "soc/gpio_struct.h"
#include "esp_err.h"

/*generic*/
#include <stdbool.h>
#include <sys/reent.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

/* fixed format constants, not configurable */
#define PARTITION_TABLE_SIZE    ESP_PARTITION_TABLE_MAX_LEN //0xC00
#define SHA_FOOTER_SIZE         32
#define NV_REBOOT_NONCE_SIZE    32   /* SHA-256 digest size */

/* app version: sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) */
#define APP_DESC_OFFSET         32

/* values from Kconfig.projbuild (can be overridden via compiler flags) */
#ifndef MAX_RETRIES
#define MAX_RETRIES             CONFIG_SSBL_MAX_RETRIES
#endif

#ifndef HASH_CHUNK_SIZE
#define HASH_CHUNK_SIZE         CONFIG_SSBL_HASH_CHUNK_SIZE
#endif

#ifndef PCR_NUM_ATTEST
#define PCR_NUM_ATTEST          CONFIG_SSBL_PCR_NUM_ATTEST
#endif

#ifndef PCR_NUM_ATTEST_REBOOT
#define PCR_NUM_ATTEST_REBOOT   CONFIG_SSBL_PCR_NUM_ATTEST_REBOOT
#endif

#ifndef PCR_NUM_ATTEST_VERSION
#define PCR_NUM_ATTEST_VERSION  CONFIG_SSBL_PCR_NUM_ATTEST_VERSION
#endif

#if PCR_NUM_ATTEST == PCR_NUM_ATTEST_REBOOT || \
    PCR_NUM_ATTEST == PCR_NUM_ATTEST_VERSION || \
    PCR_NUM_ATTEST_REBOOT == PCR_NUM_ATTEST_VERSION
#error "attestation PCRs must differ"
#endif

#ifndef NV_REBOOT_NONCE_INDEX
#define NV_REBOOT_NONCE_INDEX   CONFIG_SSBL_NV_REBOOT_NONCE_INDEX
#endif

#ifndef GPIO_RESET_PIN
#define GPIO_RESET_PIN          CONFIG_SSBL_GPIO_RESET_PIN
#endif

typedef struct {
    uint8_t  flash_enc_enabled;
    uint8_t  key_digests[SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS][ESP_SECURE_BOOT_KEY_DIGEST_SHA_256_LEN];
} __attribute__((packed)) efuse_config_t;

/* copied from #include "esp_app_desc.h" since it is not available at bootloader stage */
#define ESP_APP_DESC_MAGIC_WORD  0xABCD5432UL
typedef struct {
    uint32_t magic_word;
    uint32_t secure_version;
    uint32_t reserv1[2];
    char     version[32];
    char     project_name[32];
    char     time[16];
    char     date[16];
    char     idf_ver[32];
    uint8_t  app_elf_sha256[32];
    uint16_t min_efuse_blk_rev_full;
    uint16_t max_efuse_blk_rev_full;
    uint8_t  mmu_page_size;
    uint8_t  reserv3[3];
    uint32_t reserv2[18];
} ssbl_app_desc_t;

/* bit-banging i2c io callback, see wolftpm/hal/tpm_io_espressif_bootloader.c */
int TPM2_IoCb_Espressif_I2C(TPM2_CTX *ctx, long int isRead, word32 addr,
                            byte *xferBuf, word16 xferSz, void *userCtx);

/* full tpm2 test via. wolftpm api */
void init_and_test_tpm2(void);

/* read the ssbl image and hash (in chunks) */
int hash_ssbl_image(WOLFTPM2_DEV *dev, uint8_t hash_out[32]);

/* read and hash the partition table */
int hash_partition_table(WOLFTPM2_DEV *dev, uint8_t hash_out[32]);

/* read the efuse config and hash: secure version, flash_enc_enabled. Secure Boot keys are already hashed (digests) */
int hash_efuse_config(WOLFTPM2_DEV *dev, uint8_t hash_out[32]);

/* helper functions for hashing */
int tpm_hash_buffer(WOLFTPM2_DEV *dev,const uint8_t *data, size_t size,uint8_t hash_out[32]);
int tpm_hash_from_flash(WOLFTPM2_DEV *dev,uint32_t flash_offset, size_t size,uint8_t hash_out[32]);
int esp_hash_from_flash(uint32_t flash_offset, size_t size, uint8_t hash_out[32]); //using the platform sha accelerator
int esp_hash_buffer(const uint8_t *data, size_t size,uint8_t hash_out[32]); //using the platform sha accelerator

/* helper function for extending pcr */
int extend_pcr(WOLFTPM2_DEV *dev, const uint8_t hash[32], uint8_t pcr_num);
int read_print_pcr(WOLFTPM2_DEV *dev, uint8_t pcr_num);
int is_pcr_zero_print(WOLFTPM2_DEV *dev, uint8_t pcr_num, bool *is_zero);

bool reboot_nonce_exists(WOLFTPM2_DEV *dev);
int reboot_nonce_write_pcr(WOLFTPM2_DEV *dev);

/* hardware reset of tpm and esp: GPIO_RESET_PIN drives MR of a TPS3808
 * supervisor, whose RESET output is wired to both the esp's EN and the tpm's
 * RST pin. Can not return.*/
void __attribute__((noreturn)) system_hardware_reset(void);

/* get app version via image header */
int get_app_version(char version_out[32], uint32_t app_offset,  uint32_t *build_number_out);

/* parse the build number of a version string, false if it is missing or invalid.
 * strtoul is not available in the bootloader */
bool parse_build_number(const char *s, uint32_t *out);

/* hash app version string (32 bytes, zero padded) */
int hash_version(WOLFTPM2_DEV *dev, const char version[32], uint8_t digest_out[32]);

#endif