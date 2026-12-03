/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef ATTEST_SERVER_H
#define ATTEST_SERVER_H

#include "esp_err.h"
#include "wolftpm/tpm2_wrap.h"
#include "esp_http_server.h"
#include "cJSON.h"
#include "esp_log.h"
#include "wolfssl/wolfcrypt/coding.h"
#include "esp_timer.h"
#include "util.h"

esp_err_t attest_server_start(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *ak, WOLFTPM2_KEY *ek, WOLFTPM2_KEY *srk);
void attest_server_stop(void);
void reboot_task(void *arg);

/*handlers*/
esp_err_t handler_status(httpd_req_t *req);
esp_err_t handler_ek(httpd_req_t *req);
esp_err_t handler_ek_cert(httpd_req_t *req);
esp_err_t handler_ak(httpd_req_t *req);
esp_err_t handler_ak_name(httpd_req_t *req);
esp_err_t handler_srk(httpd_req_t *req);
esp_err_t handler_pcr(httpd_req_t *req);
esp_err_t handler_reboot_nonce(httpd_req_t *req);
esp_err_t handler_reboot(httpd_req_t *req);
esp_err_t handler_attest(httpd_req_t *req);
esp_err_t handler_ak_certify(httpd_req_t *req);
esp_err_t handler_trigger_ota(httpd_req_t *req);

#endif /* ATTEST_SERVER_H */
