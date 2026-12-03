/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "ota_update.h"
#include "util.h"

static const char *TAG = "OTA_UPDATE";

/* CA chain of the OTA server */

extern const uint8_t ota_server_cert_pem_start[]
    asm("_binary_ota_server_cert_pem_start");
extern const uint8_t ota_server_cert_pem_end[]
    asm("_binary_ota_server_cert_pem_end");

esp_err_t fetch_ota_manifest(const char *url, char *firmware_url, char *version,
                             char *sha256) {


  esp_err_t err = ESP_FAIL;
  char *response_buffer = NULL;
  cJSON *json = NULL;

  esp_http_client_config_t config = {
    .url           = url,
    .cert_pem      = (const char *)ota_server_cert_pem_start,
    .event_handler = http_event_handler,
    .timeout_ms    = 10000,
  };

  esp_http_client_handle_t client = esp_http_client_init(&config);
  if (!client) {
    ESP_LOGE(TAG, "Failed to initialize HTTP client");
    return ESP_FAIL;
  }

  /*start download*/
  err = esp_http_client_open(client, 0);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open HTTP connection: %s", esp_err_to_name(err));
    goto cleanup;
  }

  /*get http content length*/
  int content_length = esp_http_client_fetch_headers(client);
  if (content_length <= 0) {
    ESP_LOGE(TAG, "Invalid content length: %d", content_length);
    err = ESP_FAIL;
    goto cleanup;
  }

  /*allocate content buffer*/
  response_buffer = malloc(content_length + 1);
  if (!response_buffer) {
    ESP_LOGE(TAG, "Failed to allocate response buffer");
    err = ESP_FAIL;
    goto cleanup;
  }

  /*read response data*/
  int response_len =
      esp_http_client_read_response(client, response_buffer, content_length);
  if (response_len <= 0) {
    ESP_LOGE(TAG, "Failed to read response");
    err = ESP_FAIL;
    goto cleanup;
  }
  response_buffer[response_len] = '\0';

  /*parse json*/
  json = cJSON_Parse(response_buffer);
  if (!json) {
    ESP_LOGE(TAG, "Failed to parse JSON");
    err = ESP_FAIL;
    goto cleanup;
  }

  /*validate json format*/
  cJSON *ver = cJSON_GetObjectItem(json, "version");
  cJSON *firmware = cJSON_GetObjectItem(json, "firmware");
  if (!cJSON_IsString(ver) || !cJSON_IsObject(firmware)) {
    ESP_LOGE(TAG, "Invalid manifest format");
    err = ESP_FAIL;
    goto cleanup;
  }

  cJSON *url_obj = cJSON_GetObjectItem(firmware, "download_url");
  cJSON *sha_obj = cJSON_GetObjectItem(firmware, "sha256");

  if (!cJSON_IsString(url_obj) || !cJSON_IsString(sha_obj)) {
    ESP_LOGE(TAG, "Missing firmware info in manifest");
    err = ESP_FAIL;
    goto cleanup;
  }

  /*extract data from json*/
  strncpy(version, ver->valuestring, 63);
  version[63] = '\0';
  strncpy(firmware_url, url_obj->valuestring, 511);
  firmware_url[511] = '\0';
  strncpy(sha256, sha_obj->valuestring, 64);
  sha256[64] = '\0';

  ESP_LOGI(TAG, "Received Manifest: version=%s url=%s", version, firmware_url);

cleanup:
  if(json){
    cJSON_Delete(json);
  }
  if(response_buffer){
    free(response_buffer);
  }
  esp_http_client_close(client);
  esp_http_client_cleanup(client);
  return err;
}


esp_err_t perform_ota_update(const char *firmware_url) {
  ESP_LOGI(TAG, "performing OTA update from: %s", firmware_url);

  /*validate firmware url*/
  if (!firmware_url || strlen(firmware_url) == 0) {
    ESP_LOGE(TAG, "Invalid firmware URL");
    return ESP_ERR_INVALID_ARG;
  }

  if (strncmp(firmware_url, "https://", 8) != 0) {
    ESP_LOGE(TAG, "URL must be HTTPS");
    return ESP_ERR_INVALID_ARG;
  }

  /*check if there is a valid ota partition*/
  const esp_partition_t *update_partition = esp_ota_get_next_update_partition(NULL);

  if (update_partition == NULL) {
    ESP_LOGE(TAG, "No OTA partition found");
    return ESP_ERR_NOT_FOUND;
  }

  ESP_LOGI(TAG, "Target OTA partition: %s (0x%x, size: %d KB)",
           update_partition->label,
           update_partition->address,
           update_partition->size / 1024);

  esp_http_client_config_t http_config = {
      .url = firmware_url,
      .cert_pem = (const char *)ota_server_cert_pem_start,
      .event_handler = http_event_handler,
      .timeout_ms = 30000,
      .buffer_size = 4096,
  };

  esp_https_ota_config_t ota_config = {
      .http_config = &http_config,
  };

  esp_https_ota_handle_t ota_handle = NULL;

  esp_err_t err = esp_https_ota_begin(&ota_config, &ota_handle);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "OTA begin failed: %s", esp_err_to_name(err));
    return err;
  }

  /*download and flash*/
  int last_progress = -1;
  while (1) {
    err = esp_https_ota_perform(ota_handle);
    if (err != ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
      break;
    }

    /*progress*/
    int dl_bytes = esp_https_ota_get_image_len_read(ota_handle);
    int progress = (dl_bytes * 100) / update_partition->size;
    if (progress != last_progress && progress % 10 == 0) {
      ESP_LOGI(TAG, "Progress: %d%% (%d KB)", progress, dl_bytes / 1024);
      last_progress = progress;
    }
  }

  if (err != ESP_OK) {
    ESP_LOGE(TAG, "OTA download failed: %s", esp_err_to_name(err));
    esp_https_ota_abort(ota_handle);
    return err;
  }

  ESP_LOGI(TAG, "Download complete, finishing...");

  esp_err_t ota_finish_err = esp_https_ota_finish(ota_handle);
  if (ota_finish_err != ESP_OK) {
    ESP_LOGE(TAG, "OTA finish failed: %s", esp_err_to_name(ota_finish_err));
    return ota_finish_err;
  }

  ESP_LOGI(TAG, "OTA update successful! Rebooting in 2 seconds.");
  vTaskDelay(pdMS_TO_TICKS(2000));
  system_hardware_reset();
}

esp_err_t ota_check_for_update(void) {
  const char *current_version = esp_app_get_description()->version;
  char new_version[64] = {0};
  char firmware_url[512] = {0};
  char sha256[65] = {0};

  ESP_LOGI(TAG, "Checking for updates...");
  ESP_LOGI(TAG, "Current version: %s", current_version);

  /*load manifest*/
  esp_err_t err = fetch_ota_manifest(OTA_MANIFEST_URL, firmware_url,
                                     new_version, sha256);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to fetch manifest");
    return err;
  }

  /*compare versions*/
  if (!is_newer_version(current_version, new_version)) {
    ESP_LOGI(TAG, "Already on latest version: %s", current_version);
    return ESP_OK;
  }

  ESP_LOGI(TAG, "New version available: %s, current is: %s", new_version,
           current_version);

  /*perform update*/
  /*only returns on failure, reboots on success*/
  return perform_ota_update(firmware_url);
}

bool is_newer_version(const char *current, const char *new_ver) {
  if (!current || !new_ver) {
    ESP_LOGE(TAG, "Invalid version strings");
    return false;
  }

  int current_build = extract_build_number(current);
  int new_build = extract_build_number(new_ver);

  if (current_build < 0 || new_build < 0) {
    ESP_LOGW(TAG, "Could not extract build numbers, just comparing strings");
    return strcmp(new_ver, current) != 0;
  }

  bool is_newer = new_build > current_build;

  return is_newer;
}

int extract_build_number(const char *version) {
  if (!version) {
    return -1;
  }

  char *version_copy = strdup(version);
  if (!version_copy) {
    return -1;
  }

  int build_number = -1;

  //Format: branch-BUILD_NUMBER-commithash
  //skip first token
  char *token = strtok(version_copy, "-");
  if (token) {
    //second token is build number
    token = strtok(NULL, "-");
    if (token) {
      char *endptr;
      long num = strtol(token, &endptr, 10);

      if (*endptr == '\0' && num >= 0 && num <= INT_MAX) {
        build_number = (int)num;
      }
    }
  }

  free(version_copy);
  return build_number;
}

const char *ota_get_current_version(void){
  return esp_app_get_description()->version;
}

esp_err_t http_event_handler(esp_http_client_event_t *evt) {
  switch (evt->event_id) {
  case HTTP_EVENT_ERROR:
    ESP_LOGE(TAG, "HTTP Error");
    break;
  case HTTP_EVENT_ON_CONNECTED:
    ESP_LOGI(TAG, "Connected to server");
    /*optional access token, e.g. for private git repositories*/
    if (strlen(CONFIG_OTA_AUTH_TOKEN) > 0) {
      esp_http_client_set_header(evt->client, "Authorization",
                                 "token " CONFIG_OTA_AUTH_TOKEN);
    }
    break;
  case HTTP_EVENT_HEADER_SENT:
    ESP_LOGD(TAG, "Headers sent");
    break;
  case HTTP_EVENT_ON_HEADER:
    ESP_LOGD(TAG, "Header: %s: %s", evt->header_key, evt->header_value);
    break;
  case HTTP_EVENT_ON_DATA:
    /*data is processed by the caller*/
    break;
  case HTTP_EVENT_ON_FINISH:
    ESP_LOGI(TAG, "HTTP Session finished");
    break;
  case HTTP_EVENT_DISCONNECTED:
    ESP_LOGI(TAG, "Disconnected");
    break;
  default:
    break;
  }
  return ESP_OK;
}
