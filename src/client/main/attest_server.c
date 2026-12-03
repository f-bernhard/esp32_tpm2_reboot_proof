/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "attest_server.h"
#include "ota_update.h"

#define NONCE_SIZE 32

static const char *TAG = "attest_server";
static httpd_handle_t s_server = NULL;
static WOLFTPM2_DEV *s_dev = NULL;
static WOLFTPM2_KEY *s_ak = NULL;
static WOLFTPM2_KEY *s_ek = NULL;
static WOLFTPM2_KEY *s_srk = NULL;

extern TaskHandle_t s_main_task_handle;

/*hex encode len bytes of in, out must hold 2 * len + 1 chars*/
static void to_hex(const uint8_t *in, size_t len, char *out) {
  for (size_t i = 0; i < len; i++) {
    sprintf(out + i * 2, "%02x", in[i]);
  }
  out[len * 2] = '\0';
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

/* read the request body {"nonce": "<64 hex chars>"} and decode the nonce.
 * sends an error response and returns ESP_FAIL on invalid input*/
static esp_err_t recv_nonce(httpd_req_t *req, uint8_t nonce[NONCE_SIZE]) {
  char body[256];
  int body_len = httpd_req_recv(req, body, sizeof(body) - 1);
  if (body_len <= 0) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "empty body, must contain nonce");
    return ESP_FAIL;
  }
  body[body_len] = '\0';

  cJSON *json = cJSON_Parse(body);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON in body");
    return ESP_FAIL;
  }

  /* check if nonce is 32 bytes, 64 hex chars */
  cJSON *jn = cJSON_GetObjectItem(json, "nonce");
  if (!cJSON_IsString(jn) || strlen(jn->valuestring) != NONCE_SIZE * 2) {
    cJSON_Delete(json);
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Nonce must be 32 bytes, 64 hex chars");
    return ESP_FAIL;
  }

  for (int i = 0; i < NONCE_SIZE; i++) {
    int hi = hex_nibble(jn->valuestring[i * 2]);
    int lo = hex_nibble(jn->valuestring[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "Nonce contains non-hex characters");
      return ESP_FAIL;
    }
    nonce[i] = (uint8_t)((hi << 4) | lo);
  }

  cJSON_Delete(json);
  return ESP_OK;
}

/* serialize r, send it as json response and free it */
static esp_err_t send_json(httpd_req_t *req, cJSON *r) {
  char *j = cJSON_PrintUnformatted(r);
  cJSON_Delete(r);
  if (!j) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "JSON serialization failed");
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_sendstr(req, j);
  free(j);
  return ESP_OK;
}

/* export public key as PEM and send it */
static esp_err_t send_key_pem(httpd_req_t *req, WOLFTPM2_KEY *key,
                              const char *err_msg) {
  static uint8_t pem[1024];
  int sz = tpm_key_export_pem(s_dev, key, pem, sizeof(pem));
  if (sz <= 0) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, err_msg);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/x-pem-file");
  httpd_resp_send(req, (char *)pem, sz);
  return ESP_OK;
}

/* ECDSA signature as hex r||s, out must hold 2 * (|r| + |s|) + 1 chars */
static void ecdsa_sig_to_hex(const TPMT_SIGNATURE *sig, char *out) {
  int r_sz = sig->signature.ecdsa.signatureR.size;
  int s_sz = sig->signature.ecdsa.signatureS.size;
  to_hex(sig->signature.ecdsa.signatureR.buffer, r_sz, out);
  to_hex(sig->signature.ecdsa.signatureS.buffer, s_sz, out + r_sz * 2);
}

esp_err_t handler_status(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_status");
  const esp_app_desc_t *app_desc = esp_app_get_description();

  cJSON *r = cJSON_CreateObject();
  cJSON_AddStringToObject(r, "status", "ready");
  cJSON_AddStringToObject(r, "device", "ESP32 TPM Attestation Server");
  cJSON_AddStringToObject(r, "version", app_desc->version);
  return send_json(req, r);
}

esp_err_t handler_srk(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_srk");
  return send_key_pem(req, s_srk, "SRK export failed");
}

esp_err_t handler_ek(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_ek");
  return send_key_pem(req, s_ek, "EK export failed");
}

esp_err_t handler_ek_cert(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_ek_cert");
  static uint8_t cert[2048];
  uint32_t cert_sz = sizeof(cert);

  int rc = wolfTPM2_NVReadCert(s_dev, TPM2_NV_ECC_EK_CERT, cert, &cert_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "NVReadCert (EK cert) failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "EK cert not available");
    return ESP_FAIL;
  }

  ESP_LOGI(TAG, "EK cert read (%lu bytes)", (unsigned long)cert_sz);
  httpd_resp_set_type(req, "application/x-x509-ca-cert");
  httpd_resp_send(req, (char *)cert, (int)cert_sz);
  return ESP_OK;
}

esp_err_t handler_pcr(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_pcr");
  char query[32];
  int pcr_idx = 0;
  if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK) {
    char val[8];
    if (httpd_query_key_value(query, "index", val, sizeof(val)) == ESP_OK) {
      pcr_idx = atoi(val);
    }
  }

  /* check if idx is valid */
  if (pcr_idx < 0 || pcr_idx > 23) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid PCR index (0-23)");
    return ESP_FAIL;
  }

  byte digest[32];
  int digest_sz = sizeof(digest);
  int rc = wolfTPM2_ReadPCR(s_dev, pcr_idx, TPM_ALG_SHA256, digest, &digest_sz);
  if (rc != TPM_RC_SUCCESS) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "PCR read failed");
    return ESP_FAIL;
  }

  char hex[sizeof(digest) * 2 + 1];
  to_hex(digest, sizeof(digest), hex);

  cJSON *r = cJSON_CreateObject();
  cJSON_AddNumberToObject(r, "pcr", pcr_idx);
  cJSON_AddStringToObject(r, "value", hex);
  cJSON_AddStringToObject(r, "alg", "SHA256");
  return send_json(req, r);
}

esp_err_t handler_ak_name(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_ak_name");
  const TPM2B_NAME *name = &s_ak->handle.name;

  char hex_name[sizeof(name->name) * 2 + 1];
  to_hex(name->name, name->size, hex_name);

  cJSON *r = cJSON_CreateObject();
  cJSON_AddStringToObject(r, "ak_name", hex_name);
  return send_json(req, r);
}

esp_err_t handler_ak(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_ak");
  static uint8_t pem[1024];
  /* transient handle needed for export public key buffer */
  WOLFTPM2_KEY tmp;
  memset(&tmp, 0, sizeof(tmp));

  int rc = wolfTPM2_LoadPublicKey(s_dev, &tmp, &s_ak->pub);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "LoadPublicKey failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "AK load failed");
    return ESP_FAIL;
  }

  word32 pem_sz = sizeof(pem);
  rc = wolfTPM2_ExportPublicKeyBuffer(s_dev, &tmp, WOLFSSL_FILETYPE_PEM, pem,
                                      &pem_sz);

  wolfTPM2_UnloadHandle(s_dev, &tmp.handle);

  if (rc != 0) {
    ESP_LOGE(TAG, "ExportPublicKeyBuffer failed: %d", rc);
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "AK export failed");
    return ESP_FAIL;
  }

  httpd_resp_set_type(req, "application/x-pem-file");
  httpd_resp_send(req, (char *)pem, (int)pem_sz);
  return ESP_OK;
}

void reboot_task(void *arg) {
  /*give the http server some time to deliver the response before rebooting*/
  vTaskDelay(pdMS_TO_TICKS(2000));
  ESP_LOGI(TAG, "Rebooting..");

  int rc = wolfTPM2_UnloadHandles_AllTransient(s_dev);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_UnloadHandles_AllTransient failed 0x%x: %s", rc,
             TPM2_GetRCString(rc));
  }
  system_hardware_reset();
}

esp_err_t handler_reboot(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_reboot");
  httpd_resp_sendstr(req, "rebooting..");
  xTaskCreate(reboot_task, "reboot", 2048, NULL, 10, NULL);
  return ESP_OK;
}

esp_err_t handler_reboot_nonce(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_reboot_nonce");
  uint8_t nonce[NONCE_SIZE];
  if (recv_nonce(req, nonce) != ESP_OK) {
    return ESP_FAIL;
  }

  char nonce_hex[NONCE_SIZE * 2 + 1];
  to_hex(nonce, NONCE_SIZE, nonce_hex);
  ESP_LOGI(TAG, "Reboot requested with nonce: %s", nonce_hex);

  /*write nonce into nv area of tpm*/
  int rc = reboot_nonce_write(s_dev, nonce);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "reboot_nonce_write failed: 0x%x %s", rc,
             TPM2_GetRCString(rc));
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "Failed to store nonce");
    return ESP_FAIL;
  }

  cJSON *r = cJSON_CreateObject();
  cJSON_AddStringToObject(r, "status", "rebooting");
  cJSON_AddStringToObject(r, "nonce", nonce_hex);
  cJSON_AddNumberToObject(r, "pcr", PCR_NUM_ATTEST_REBOOT);
  esp_err_t err = send_json(req, r);

  /*reboot in a separate task to make sure that the response is sent first*/
  xTaskCreate(reboot_task, "reboot", 2048, NULL, 10, NULL);
  return err;
}

esp_err_t handler_attest(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_attest");
  int64_t t_attest_start = esp_timer_get_time();

  uint8_t nonce[NONCE_SIZE];
  if (recv_nonce(req, nonce) != ESP_OK) {
    return ESP_FAIL;
  }

  /*read PCR_NUM_ATTEST*/
  byte pcr_num_attest_val[32];
  int pcr_sz = sizeof(pcr_num_attest_val);
  int rc = wolfTPM2_ReadPCR(s_dev, PCR_NUM_ATTEST, TPM_ALG_SHA256,
                            pcr_num_attest_val, &pcr_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_ReadPCR[%d] failed: 0x%x", PCR_NUM_ATTEST, rc);
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "PCR read failed");
    return ESP_FAIL;
  }

  /* if there was no reboot nonce at bootloader stage, 0x111.. was extended into
   * PCR_NUM_ATTEST_REBOOT. compare against the reference value
   * sha256(0x000.. || 0x111..). 
   * this pcr is only included in the quote if a nonce-based reboot happened. */
  byte pcr_num_attest_reboot_val[32];
  rc = wolfTPM2_ReadPCR(s_dev, PCR_NUM_ATTEST_REBOOT, TPM_ALG_SHA256,
                        pcr_num_attest_reboot_val, &pcr_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_ReadPCR[%d] failed: 0x%x", PCR_NUM_ATTEST_REBOOT,
             rc);
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "PCR read failed");
    return ESP_FAIL;
  }
  bool reboot_pcr_set = reboot_pcr_nonce_exists(pcr_num_attest_reboot_val);

  /* read PCR_NUM_ATTEST_VERSION */
  byte pcr_num_attest_version_val[32];
  rc = wolfTPM2_ReadPCR(s_dev, PCR_NUM_ATTEST_VERSION, TPM_ALG_SHA256,
                        pcr_num_attest_version_val, &pcr_sz);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "wolfTPM2_ReadPCR[%d] failed: 0x%x", PCR_NUM_ATTEST_VERSION,
             rc);
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "PCR read failed");
    return ESP_FAIL;
  }

  /* tpm2_quote */
  Quote_In in;
  Quote_Out out;
  memset(&in, 0, sizeof(in));
  memset(&out, 0, sizeof(out));

  /* sign quote with ak (restricted signing key) */
  in.signHandle = s_ak->handle.hndl;

  /* qualifying data: nonce */
  in.qualifyingData.size = NONCE_SIZE;
  memcpy(in.qualifyingData.buffer, nonce, NONCE_SIZE);

  /* ECDSA with SHA256 */
  in.inScheme.scheme = TPM_ALG_ECDSA;
  in.inScheme.details.ecdsa.hashAlg = TPM_ALG_SHA256;

  /*pcr select is a bitmask*/
  /*pcrSelect[0]: Bits 0-7: PCR 0-7*/
  /*pcrSelect[1]: Bits 0-7: PCR 8-15*/
  /*pcrSelect[2]: Bits 0-7: PCR 16-23*/
  in.PCRselect.count = 1;
  in.PCRselect.pcrSelections[0].hash = TPM_ALG_SHA256;
  in.PCRselect.pcrSelections[0].sizeofSelect = 3;
  in.PCRselect.pcrSelections[0].pcrSelect[PCR_NUM_ATTEST / 8] |=
      (1 << (PCR_NUM_ATTEST % 8));
  in.PCRselect.pcrSelections[0].pcrSelect[PCR_NUM_ATTEST_VERSION / 8] |=
      (1 << (PCR_NUM_ATTEST_VERSION % 8));

  if (reboot_pcr_set) {
    in.PCRselect.pcrSelections[0].pcrSelect[PCR_NUM_ATTEST_REBOOT / 8] |=
        (1 << (PCR_NUM_ATTEST_REBOOT % 8));
    ESP_LOGI(TAG, "Included PCR[%d] (reboot nonce) in quote",
             PCR_NUM_ATTEST_REBOOT);
  }

  int64_t t_quote_start = esp_timer_get_time();
  rc = TPM2_Quote(&in, &out);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "TPM2_Quote failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "TPM2_Quote failed");
    return ESP_FAIL;
  }
  int64_t t_quote_end = esp_timer_get_time();

  /*pcrs, quote and signature to hex*/
  char pcr_num_attest_hex[65];
  to_hex(pcr_num_attest_val, 32, pcr_num_attest_hex);

  char pcr_num_attest_reboot_hex[65];
  to_hex(pcr_num_attest_reboot_val, 32, pcr_num_attest_reboot_hex);

  char pcr_num_attest_version_hex[65];
  to_hex(pcr_num_attest_version_val, 32, pcr_num_attest_version_hex);

  char quoted_hex[out.quoted.size * 2 + 1];
  to_hex(out.quoted.attestationData, out.quoted.size, quoted_hex);

  char sig_hex[(out.signature.signature.ecdsa.signatureR.size +
                out.signature.signature.ecdsa.signatureS.size) * 2 + 1];
  ecdsa_sig_to_hex(&out.signature, sig_hex);

  cJSON *r = cJSON_CreateObject();
  const esp_app_desc_t *app_desc = esp_app_get_description();
  cJSON_AddStringToObject(r, "version", app_desc->version);

  cJSON_AddNumberToObject(r, "pcr_num_attest_idx", PCR_NUM_ATTEST);
  cJSON_AddStringToObject(r, "pcr_num_attest_hex", pcr_num_attest_hex);

  if (reboot_pcr_set) {
    cJSON_AddStringToObject(r, "pcr_num_attest_reboot_hex",
                            pcr_num_attest_reboot_hex);
    cJSON_AddNumberToObject(r, "pcr_num_attest_reboot_idx",
                            PCR_NUM_ATTEST_REBOOT);
    cJSON_AddNumberToObject(r, "reboot_pcr_set", 1);
  }

  cJSON_AddNumberToObject(r, "pcr_num_attest_version_idx",
                          PCR_NUM_ATTEST_VERSION);
  cJSON_AddStringToObject(r, "pcr_num_attest_version_hex",
                          pcr_num_attest_version_hex);

  cJSON_AddStringToObject(r, "quoted", quoted_hex);
  cJSON_AddStringToObject(r, "signature", sig_hex); /*r||s*/

  esp_err_t err = send_json(req, r);

  ESP_LOGI(TAG, "Quote PCR[%d] sent", PCR_NUM_ATTEST);
  int64_t t_attest_end = esp_timer_get_time();
  ESP_LOGI("TIMING", "TPM2_Quote: %lld ms",
           (long long)(t_quote_end - t_quote_start) / 1000);
  ESP_LOGI("TIMING", "ATTEST_HANDLER: %lld ms",
           (long long)(t_attest_end - t_attest_start) / 1000);
  return err;
}

esp_err_t handler_ak_certify(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_ak_certify");
  uint8_t nonce[NONCE_SIZE];
  if (recv_nonce(req, nonce) != ESP_OK) {
    return ESP_FAIL;
  }

  /* tpm2 certify */
  Certify_In in;
  Certify_Out out;
  memset(&in, 0, sizeof(in));
  memset(&out, 0, sizeof(out));

  /* objectHandle: AK to be certified */
  /* signHandle: AK signs the certification */

  /* TPM Checks:
  - objectHandle exists on TPM
  - signHandle is a restricted signing key
  - Result: certifyInfo contains the cryptographic name of ak (hash of pubkey)
  */

  in.objectHandle = s_ak->handle.hndl;
  in.signHandle = s_ak->handle.hndl;

  in.qualifyingData.size = NONCE_SIZE;
  memcpy(in.qualifyingData.buffer, nonce, NONCE_SIZE);

  in.inScheme.scheme = TPM_ALG_ECDSA;
  in.inScheme.details.ecdsa.hashAlg = TPM_ALG_SHA256;

  wolfTPM2_SetAuthHandle(s_dev, 0, &s_ak->handle); /*objectHandle*/
  wolfTPM2_SetAuthHandle(s_dev, 1, &s_ak->handle); /*signHandle*/

  int rc = TPM2_Certify(&in, &out);
  if (rc != TPM_RC_SUCCESS) {
    ESP_LOGE(TAG, "TPM2_Certify failed: 0x%x %s", rc, TPM2_GetRCString(rc));
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "TPM2_Certify failed");
    return ESP_FAIL;
  }

  /* calculate ak_name */
  TPM2B_NAME ak_name;
  memset(&ak_name, 0, sizeof(ak_name));
  wolfTPM2_ComputeName(&s_ak->pub, &ak_name);

  char certify_hex[out.certifyInfo.size * 2 + 1];
  to_hex(out.certifyInfo.attestationData, out.certifyInfo.size, certify_hex);

  char sig_hex[(out.signature.signature.ecdsa.signatureR.size +
                out.signature.signature.ecdsa.signatureS.size) * 2 + 1];
  ecdsa_sig_to_hex(&out.signature, sig_hex);

  char name_hex[ak_name.size * 2 + 1];
  to_hex(ak_name.name, ak_name.size, name_hex);

  cJSON *r = cJSON_CreateObject();
  cJSON_AddStringToObject(r, "certify_info", certify_hex);
  cJSON_AddStringToObject(r, "signature", sig_hex);
  cJSON_AddStringToObject(r, "ak_name", name_hex);
  esp_err_t err = send_json(req, r);

  ESP_LOGI(TAG, "AK Certify response sent");
  return err;
}

esp_err_t handler_trigger_ota(httpd_req_t *req) {
  ESP_LOGI(TAG, "in handler_trigger_ota");
  httpd_resp_sendstr(req, "Manually checking for new ota updates..\n");
  /*the update check runs in the main task (see app_main)*/
  xTaskNotifyGive(s_main_task_handle);
  return ESP_OK;
}

esp_err_t attest_server_start(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *ak,
                              WOLFTPM2_KEY *ek, WOLFTPM2_KEY *srk) {
  s_dev = dev;
  s_ak = ak;
  s_ek = ek;
  s_srk = srk;

  static const httpd_uri_t uris[] = {
      {.uri = "/", .method = HTTP_GET, .handler = handler_status},
      {.uri = "/ek", .method = HTTP_GET, .handler = handler_ek},
      {.uri = "/ek_cert", .method = HTTP_GET, .handler = handler_ek_cert},
      {.uri = "/ak", .method = HTTP_GET, .handler = handler_ak},
      {.uri = "/ak_name", .method = HTTP_GET, .handler = handler_ak_name},
      {.uri = "/srk", .method = HTTP_GET, .handler = handler_srk},
      {.uri = "/pcr", .method = HTTP_GET, .handler = handler_pcr},
      {.uri = "/reboot_nonce", .method = HTTP_POST, .handler = handler_reboot_nonce},
      {.uri = "/reboot", .method = HTTP_GET, .handler = handler_reboot},
      {.uri = "/attest", .method = HTTP_POST, .handler = handler_attest},
      {.uri = "/ak_certify", .method = HTTP_POST, .handler = handler_ak_certify},
      {.uri = "/trigger_ota", .method = HTTP_GET, .handler = handler_trigger_ota},
  };

  httpd_config_t config = HTTPD_DEFAULT_CONFIG();
  config.stack_size = 32768;
  config.max_uri_handlers = sizeof(uris) / sizeof(uris[0]);
  config.server_port = 80;

  if (httpd_start(&s_server, &config) != ESP_OK) {
    ESP_LOGE(TAG, "Failed to start HTTP server");
    return ESP_FAIL;
  }

  for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
    if (httpd_register_uri_handler(s_server, &uris[i]) != ESP_OK) {
      ESP_LOGE(TAG, "Failed to register %s", uris[i].uri);
    }
  }

  ESP_LOGI(TAG, "HTTP Attestation Server started on port %d",
           config.server_port);
  ESP_LOGI(TAG, "Endpoints:");
  ESP_LOGI(TAG, "GET  /             - Status");
  ESP_LOGI(TAG, "GET  /ek           - Public part of the endorsement key");
  ESP_LOGI(TAG, "GET  /ek_cert      - EK certificate (DER)");
  ESP_LOGI(TAG, "GET  /ak           - Public part of the attestation key");
  ESP_LOGI(TAG, "GET  /ak_name      - Name of the attestation key");
  ESP_LOGI(TAG, "GET  /srk          - Public part of the storage root key");
  ESP_LOGI(TAG, "GET  /pcr?index=N  - Value of PCR[N]");
  ESP_LOGI(TAG, "POST /reboot_nonce - {\"nonce\": <hex>} reboot with nonce");
  ESP_LOGI(TAG, "GET  /reboot       - Normal reboot (no nonce)");
  ESP_LOGI(TAG, "POST /attest       - {\"nonce\": <hex>} TPM2_Quote of "
                "PCR[%d,%d] (+PCR[%d] after nonce reboot)",
           PCR_NUM_ATTEST, PCR_NUM_ATTEST_VERSION, PCR_NUM_ATTEST_REBOOT);
  ESP_LOGI(TAG, "POST /ak_certify   - {\"nonce\": <hex>} TPM2_Certify of AK");
  ESP_LOGI(TAG, "GET  /trigger_ota  - Check for and install OTA update");
  return ESP_OK;
}

void attest_server_stop(void) {
  if (s_server) {
    httpd_stop(s_server);
    s_server = NULL;
    ESP_LOGI(TAG, "HTTP server stopped");
  }
}
