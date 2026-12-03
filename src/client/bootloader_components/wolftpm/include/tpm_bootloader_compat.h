/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef TPM_BOOTLOADER_COMPAT_H
#define TPM_BOOTLOADER_COMPAT_H

#ifdef BOOTLOADER_BUILD

/* disable freertos */
#ifdef FREERTOS
#undef FREERTOS
#endif

/* set single threaded (since freertos cant be used) */

#ifndef WOLFTPM_SINGLE_THREADED
#define WOLFTPM_SINGLE_THREADED
#endif

#ifndef SINGLE_THREADED
#define SINGLE_THREADED
#endif

/* set THREAD_LS to null*/
#ifdef HAVE_THREAD_LS
#  undef  HAVE_THREAD_LS
#endif
/* override XTPM_WAIT without vTaskDelay (FreeRTOS) */
#include "esp_rom_sys.h"
#define XTPM_WAIT() esp_rom_delay_us(1000)

/* override and "disable" malloc*/
#ifdef XMALLOC_USER
#include <stddef.h>
static inline void *tpm_bl_malloc(size_t sz, void *h, int t) {
  (void)sz;
  (void)h;
  (void)t;
  return NULL;
}
static inline void tpm_bl_free(void *p, void *h, int t) {
  (void)p;
  (void)h;
  (void)t;
}
static inline void *tpm_bl_realloc(void *p, size_t sz, void *h, int t) {
  (void)p;
  (void)sz;
  (void)h;
  (void)t;
  return NULL;
}

#define XMALLOC(s, h, t) tpm_bl_malloc((s), (h), (t))
#define XFREE(p, h, t) tpm_bl_free((p), (h), (t))
#define XREALLOC(p, s, h, t) tpm_bl_realloc((p), (s), (h), (t))
#endif

#endif /* BOOTLOADER_BUILD */
#endif /* TPM_BOOTLOADER_COMPAT_H */
