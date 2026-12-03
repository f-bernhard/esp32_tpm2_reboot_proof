# SPDX-FileCopyrightText: 2026 Fabian Bernhard
#
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.16)

#ca chain of the ota server: a local copy in secrets/ (not in git) overrides the placeholder in certs/
if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/../secrets/ota_server_cert.pem")
    set(OTA_CERT "../secrets/ota_server_cert.pem")
else()
    set(OTA_CERT "certs/ota_server_cert.pem")
endif()

idf_component_register(
    SRCS
        "main.c"
        "util.c"
        "wifi_connect.c"
        "attest_server.c"
        "ota_update.c"
    INCLUDE_DIRS
        "."
        "./include"
    REQUIRES
        wolftpm esp_wifi nvs_flash esp_netif esp_event esp_app_format json
        esp_http_server efuse app_update esp_https_ota esp-tls esp_timer
        spi_flash esp_driver_gpio
    EMBED_TXTFILES
        "${OTA_CERT}"
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    WOLFSSL_USER_SETTINGS
    WOLFTPM_USER_SETTINGS
)