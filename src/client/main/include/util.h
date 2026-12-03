/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef _UTIL_H_
#define _UTIL_H_
#include "esp_app_desc.h"
#include "esp_log.h"
#include <hal/tpm_io.h> //must be included for TPM2_IoCb
#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/version.h>
#include <string.h>
#include "esp_partition.h"
#include "esp_flash.h"
#include "esp_flash_partitions.h"
#include "esp_image_format.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"

#define MIN_TPM_TEST_STACK_SIZE 45840

/* values from bootloader_components/main/Kconfig.projbuild, so that
 * bootloader and app use the same configuration */
#ifndef PCR_NUM_ATTEST
#define PCR_NUM_ATTEST          CONFIG_SSBL_PCR_NUM_ATTEST
#endif
#ifndef PCR_NUM_ATTEST_REBOOT
#define PCR_NUM_ATTEST_REBOOT   CONFIG_SSBL_PCR_NUM_ATTEST_REBOOT
#endif
#ifndef PCR_NUM_ATTEST_VERSION
#define PCR_NUM_ATTEST_VERSION  CONFIG_SSBL_PCR_NUM_ATTEST_VERSION
#endif

#ifndef MAX_RETRIES
#define MAX_RETRIES             CONFIG_SSBL_MAX_RETRIES
#endif

#ifndef NV_REBOOT_NONCE_INDEX
#define NV_REBOOT_NONCE_INDEX   CONFIG_SSBL_NV_REBOOT_NONCE_INDEX
#endif

/* MR input of the TPS3808 supervisor (global reset of esp and tpm) */
#ifndef GPIO_RESET_PIN
#define GPIO_RESET_PIN          CONFIG_SSBL_GPIO_RESET_PIN
#endif

#define NV_REBOOT_NONCE_SIZE    32   /* SHA-256 digest size */

#define QUOTE_HEX_MAX_SZ (512 * 2 + 1)
#define SIG_HEX_MAX_SZ (64 * 2 + 1)

/* persistent handle for the AK in TPM NV area */
#ifndef AK_PERSISTENT_HANDLE
#define AK_PERSISTENT_HANDLE   CONFIG_SSBL_AK_PERSISTENT_HANDLE
#endif

/* persistent handle for the SRK in TPM NV area */
#ifndef SRK_PERSISTENT_HANDLE
#define SRK_PERSISTENT_HANDLE  CONFIG_SSBL_SRK_PERSISTENT_HANDLE
#endif

#if CONFIG_SSBL_AK_PERSISTENT_HANDLE == CONFIG_SSBL_SRK_PERSISTENT_HANDLE
#error "AK and SRK persistent handles must differ"
#endif

/* image signaturue block */
#define SHA_FOOTER_SIZE 32

void get_app_sha256_hex(char *out_str);

void tpm_stack_size_check(void);

/*full tpm2 test via. wolftpm api*/
void test_tpm2(void);

int read_print_pcr(WOLFTPM2_DEV *dev, uint8_t pcr_num);

int reboot_nonce_write(WOLFTPM2_DEV *dev, const uint8_t nonce[32]);

/* true if a reboot nonce (and not the 0x111.. filler) was extended into the
 * reboot pcr by the bootloader*/
bool reboot_pcr_nonce_exists(const uint8_t reboot_pcr[32]);

/* read endorsement key */
int tpm_ek_read(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *ek);

/* init ak: check if already exists, if yes load, else create srk + ak */
int tpm_ak_init(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *ak, WOLFTPM2_KEY *srk);

/* return the specific key as PEM-String */
int tpm_key_export_pem(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key,
                       uint8_t *buf, int buf_sz);

/* helper functions */
int tpm_handle_exists(WOLFTPM2_DEV *dev, TPM_HANDLE handle);
int tpm_srk_init(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *srk);

/* global hardware reset of esp and tpm via MR of the TPS3808, so that the
 * bootloader starts with a fresh tpm (zero pcrs) */
void __attribute__((noreturn)) system_hardware_reset(void);

#endif /* _UTIL_H_ */
