/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef WIFI_CONNECT_H
#define WIFI_CONNECT_H

#include "esp_err.h"

esp_err_t wifi_connect(void);
void wifi_disconnect(void);

#endif