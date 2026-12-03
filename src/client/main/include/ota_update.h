/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef OTA_UPDATE_H
#define OTA_UPDATE_H

#include "cJSON.h"
#include "esp_app_format.h"
#include "esp_err.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <limits.h>
#include <string.h>
#include "esp_crt_bundle.h"

#define OTA_MANIFEST_URL        CONFIG_OTA_MANIFEST_URL

/* check for a new version and install it (reboots on success) */
esp_err_t ota_check_for_update(void);

/* get current firmware version */
const char *ota_get_current_version(void);

/* fetch ota manifest from git */
esp_err_t fetch_ota_manifest(const char *url, char *firmware_url, char *version,
                             char *sha256);

/* perform ota update */
esp_err_t perform_ota_update(const char *firmware_url);

bool is_newer_version(const char *current, const char *new_ver);

int extract_build_number(const char *version);

esp_err_t http_event_handler(esp_http_client_event_t *evt);

#endif