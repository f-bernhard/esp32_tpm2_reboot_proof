/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "esp_log.h"
#include "wolftpm/tpm2.h"
#include "wolftpm/tpm2_wrap.h"
#include <string.h>

#include "anti_rollback.h"

static const char *TAG = "anti_rollback";

/* pcr of the policy */
static const byte POLICY_PCRS[1] = {CONFIG_SSBL_PCR_NUM_ATTEST};

int compute_policy(WOLFTPM2_DEV *dev, byte digest[32])
{
    WOLFTPM2_SESSION trial = {0};
    PolicyGetDigest_In  in  = {0};
    PolicyGetDigest_Out out = {0};

    /* compute in a trial session */
    int rc = wolfTPM2_StartSession(dev, &trial, NULL, NULL,
                                   TPM_SE_TRIAL, TPM_ALG_NULL);
    if (rc != TPM_RC_SUCCESS) {
       ESP_LOGE(TAG, "wolfTPM2_StartSession failed: 0x%x", rc);
       return rc;
    }

    rc = wolfTPM2_PolicyPCR(dev, trial.handle.hndl,
                            TPM_ALG_SHA256, (byte*)POLICY_PCRS, 1);
    if (rc == TPM_RC_SUCCESS) {
        in.policySession = trial.handle.hndl;
        rc = TPM2_PolicyGetDigest(&in, &out);
        if (rc == TPM_RC_SUCCESS){
          memcpy(digest, out.policyDigest.buffer, 32);
        }
    }
    wolfTPM2_UnloadHandle(dev, &trial.handle);
    return rc;
}

nv_index_state_t nv_check_public(WOLFTPM2_DEV *dev, const byte policy[32])
{
    TPMS_NV_PUBLIC pub;
    memset(&pub, 0, sizeof(pub));

    int rc = wolfTPM2_NVReadPublic(dev, NV_ROLLBACK_INDEX, &pub);
    /*index does not exist (TPM_RC_HANDLE, reported for handle 1)*/
    if (rc == (TPM_RC_HANDLE | TPM_RC_1)) {
        return NV_INDEX_UNDEFINED;
    }
    if (rc != TPM_RC_SUCCESS) {
        ESP_LOGE(TAG, "NVReadPublic failed 0x%x", rc);
        return NV_INDEX_ERROR;
    }

    if ((pub.attributes & ~NV_STATE_ATTRS) != NV_ATTRS ||
        pub.nameAlg != TPM_ALG_SHA256 ||
        pub.dataSize != NV_ROLLBACK_SIZE ||
        pub.authPolicy.size != 32 ||
        memcmp(pub.authPolicy.buffer, policy, 32) != 0) {
        ESP_LOGE(TAG, "rollback index 0x%08x has unexpected attributes 0x%08lx "
                      "or unexpected policy", NV_ROLLBACK_INDEX,
                 (unsigned long)pub.attributes);
        return NV_INDEX_TAMPERED;
    }
    return NV_INDEX_OK;
}

int nv_define(WOLFTPM2_DEV *dev, const byte policy[32])
{
    /* platform auth is empty after every tpm reset, until the bootloader
     * disables the platform hierarchy */
    WOLFTPM2_HANDLE platform = {
      .hndl = TPM_RH_PLATFORM
    };
    WOLFTPM2_NV nv = {0};

    /* never delete and recreate an existing index, reset the counter */
    int rc = wolfTPM2_NVCreateAuthPolicy(dev, &platform, &nv,
        NV_ROLLBACK_INDEX, NV_ATTRS, NV_ROLLBACK_SIZE,
        NULL, 0, policy, 32);
    if (rc != TPM_RC_SUCCESS){
      ESP_LOGE(TAG, "nv_define failed 0x%x", rc);
    }
    else {
      ESP_LOGI(TAG, "rollback index 0x%08x defined", NV_ROLLBACK_INDEX);
    }
    return rc;
}

int platform_hierarchy_disable(WOLFTPM2_DEV *dev)
{
    WOLFTPM2_HANDLE platform = {
      .hndl = TPM_RH_PLATFORM
    };
    HierarchyControl_In in = {
      .authHandle = TPM_RH_PLATFORM,
      .enable = TPM_RH_PLATFORM,
      .state = NO,
    };

    /* password session with empty platform auth */
    int rc = wolfTPM2_SetAuthHandle(dev, 0, &platform);
    if (rc == TPM_RC_SUCCESS) {
      rc = TPM2_HierarchyControl(&in);
    }
    /* already disabled, tpm was not reset since the last boot
     * (TPM_RC_HIERARCHY, reported for handle 1) */
    if (rc == (TPM_RC_HIERARCHY | TPM_RC_1)) {
      rc = TPM_RC_SUCCESS;
    }
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "disabling platform hierarchy failed 0x%x", rc);
    }
    else {
      ESP_LOGI(TAG, "platform hierarchy disabled until next tpm reset");
    }
    return rc;
}

int nv_session(WOLFTPM2_DEV *dev, WOLFTPM2_SESSION *s)
{
    int rc = wolfTPM2_StartSession(dev, s, NULL, NULL,
                                   TPM_SE_POLICY, TPM_ALG_NULL);
    if (rc != TPM_RC_SUCCESS){
      return rc;
    }

    return wolfTPM2_SetAuthSession(dev, 0, s, TPMA_SESSION_continueSession);
}

int nv_read(WOLFTPM2_DEV *dev, uint32_t *out)
{
    WOLFTPM2_SESSION s = {0};
    WOLFTPM2_NV nv = {0};
    byte buf[4];
    word32 sz = 4;

    int rc = wolfTPM2_NVOpen(dev, &nv, NV_ROLLBACK_INDEX, NULL, 0);
    if (rc != TPM_RC_SUCCESS){
      return rc;
    }

    rc = nv_session(dev, &s);
    if (rc != TPM_RC_SUCCESS){
      return rc;
    }

    rc = wolfTPM2_NVReadAuthPolicy(dev, &s, TPM_ALG_SHA256,
        (byte*)POLICY_PCRS, 1, &nv, NV_ROLLBACK_INDEX, buf, &sz, 0);
    wolfTPM2_UnloadHandle(dev, &s.handle);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "NVReadAuthPolicy failed 0x%x", rc);
      return rc;
    }

    *out = ((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|((uint32_t)buf[2]<<8)|buf[3];

    ESP_LOGI(TAG,"Read Counter from Sealed NV: %u", *out);
    return rc;
}

int nv_write(WOLFTPM2_DEV *dev, uint32_t v)
{
    WOLFTPM2_SESSION s = {0};
    WOLFTPM2_NV nv = {0};
    byte buf[4] = { v>>24, v>>16, v>>8, v };

    int rc = wolfTPM2_NVOpen(dev, &nv, NV_ROLLBACK_INDEX, NULL, 0);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "wolfTPM2_NVOpen failed 0x%x", rc);
      return rc;
    }

    rc = nv_session(dev, &s);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "nv_session failed 0x%x", rc);
      return rc;
    }

    rc = wolfTPM2_NVWriteAuthPolicy(dev, &s, TPM_ALG_SHA256,
        (byte*)POLICY_PCRS, 1, &nv, NV_ROLLBACK_INDEX, buf, 4, 0);

    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "wolfTPM2_NVWriteAuthPolicy failed 0x%x", rc);
      return rc;
    }

    rc = wolfTPM2_UnloadHandle(dev, &s.handle);
    if (rc != TPM_RC_SUCCESS) {
      ESP_LOGE(TAG, "wolfTPM2_UnloadHandle failed 0x%x", rc);
      return rc;
    }    

    ESP_LOGI(TAG, "successfully wrote counter to nv area: %lu", (unsigned long)v);
    return rc;
}

int anti_rollback_read_counter(WOLFTPM2_DEV *dev, uint32_t *counter,
                               bool *written)
{
    *counter = 0;
    *written = false;

    /*expected policy digest, PCR[0] == 0x00..*/
    byte policy[32];
    int rc = compute_policy(dev, policy);
    if (rc != TPM_RC_SUCCESS) {
        ESP_LOGE(TAG, "compute_policy failed: 0x%x", rc);
        return rc;
    }

    switch (nv_check_public(dev, policy)) {
    case NV_INDEX_OK:
        break;
    case NV_INDEX_UNDEFINED:
        /*first boot on this tpm, the caller writes the booted build*/
        ESP_LOGW(TAG, "rollback index 0x%08x not defined, creating it",
                 NV_ROLLBACK_INDEX);
        rc = nv_define(dev, policy);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        break;
    case NV_INDEX_TAMPERED:
        /*the counter cannot be trusted, recreating it would allow a rollback*/
        while (1) {
          ESP_LOGE(TAG, "Bootlooping, rollback index was tampered.");
          esp_rom_delay_us(3000000);
        }
    default:
        return TPM_RC_FAILURE;
    }

    rc = nv_read(dev, counter);
    if (rc == TPM_RC_NV_UNINITIALIZED) {
        ESP_LOGW(TAG, "rollback counter not written yet (first boot)");
        *counter = 0;
        return TPM_RC_SUCCESS;
    }
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    *written = true;
    return TPM_RC_SUCCESS;
}
