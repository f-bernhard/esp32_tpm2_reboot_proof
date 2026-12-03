/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef ANTI_ROLLBACK_H
#define ANTI_ROLLBACK_H

#include <string.h>
#include "esp_log.h"
#include "wolftpm/tpm2_wrap.h"
#include "wolftpm/tpm2.h"
#include <stdbool.h>
#include "bootloader_utility.h"

/* platform-created index, read/write only via policy PCR[0] == 0x00..
 * (only in the bootloader). Only the platform hierarchy can delete it,
 * which is disabled before the app starts*/
#define NV_ATTRS (TPMA_NV_PLATFORMCREATE | TPMA_NV_POLICYREAD | \
                  TPMA_NV_POLICYWRITE | TPMA_NV_NO_DA)

#define NV_STATE_ATTRS (TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED | \
                        TPMA_NV_READLOCKED)

#ifndef NV_ROLLBACK_INDEX
#define NV_ROLLBACK_INDEX  CONFIG_SSBL_NV_ROLLBACK_INDEX
#endif

#define NV_ROLLBACK_SIZE 4

typedef enum {
  NV_INDEX_OK,        /* defined by the bootloader */
  NV_INDEX_UNDEFINED, /* does not exist yet (first boot on this tpm) */
  NV_INDEX_TAMPERED,  /* exists, but with unexpected attributes or policy */
  NV_INDEX_ERROR,     /* tpm communication error */
} nv_index_state_t;

/* make sure the rollback index exists (created on first boot) and read the
 * counter. *written is false if the counter was never written (counter = 0) */
int anti_rollback_read_counter(WOLFTPM2_DEV *dev, uint32_t *counter,
                               bool *written);

/* compute policy digest of PCR[0], pcrs must be zero */
int compute_policy(WOLFTPM2_DEV *dev, byte digest[32]);

/* verify the public area of the rollback index against the expected policy */
nv_index_state_t nv_check_public(WOLFTPM2_DEV *dev, const byte policy[32]);

/* create the rollback index under the platform hierarchy */
int nv_define(WOLFTPM2_DEV *dev, const byte policy[32]);

/* disable the platform hierarchy until the next tpm reset, so that the app can
 * neither delete nor redefine nv indices */
int platform_hierarchy_disable(WOLFTPM2_DEV *dev);

/* start policy session, register as active auth session for the whole device (used by nv_read and nv_write) */
int nv_session(WOLFTPM2_DEV *dev, WOLFTPM2_SESSION *s);

int nv_read(WOLFTPM2_DEV *dev, uint32_t *out);

int nv_write(WOLFTPM2_DEV *dev, uint32_t v);

#endif /* ANTI_ROLLBACK_H */
