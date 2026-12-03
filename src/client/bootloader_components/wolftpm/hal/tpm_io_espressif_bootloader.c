/*
 * SPDX-FileCopyrightText: 2026 Fabian Bernhard
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * Drop-in replacement for wolfTPM/hal/tpm_io_espressif.c
 * for use within bootloader-context.
 *
 * Uses bit-banging I2C via gpio_ll to avoid dependency on
 * i2c_ll hardware FIFO/interrupt registers
 * https://www.bitbanging.space/posts/bitbang-i2c
 *
 */

static const char *TAG = "tpm_io";

#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_packet.h>
#include "sdkconfig.h"

/*tpm and i2c config from Kconfig.projbuild*/
#ifndef TPM_I2C_ADDR_7BIT
#define TPM_I2C_ADDR_7BIT      CONFIG_TPM_I2C_ADDR_7BIT
#endif

#ifndef TPM_I2C_PORT
#define TPM_I2C_PORT           CONFIG_TPM_I2C_PORT
#endif
#ifndef TPM_I2C_SDA_PIN
#define TPM_I2C_SDA_PIN        CONFIG_TPM_I2C_SDA_PIN
#endif
#ifndef TPM_I2C_SCL_PIN
#define TPM_I2C_SCL_PIN        CONFIG_TPM_I2C_SCL_PIN
#endif

#ifndef TPM_I2C_FREQ_HZ
#define TPM_I2C_FREQ_HZ        ((unsigned long)CONFIG_TPM_I2C_FREQ_HZ)
#endif
#ifndef TPM_I2C_GUARD_TIME_US
#define TPM_I2C_GUARD_TIME_US  CONFIG_TPM_I2C_GUARD_TIME_US
#endif

#include "esp_log.h"
#include "esp_rom_gpio.h"
#include "esp_rom_sys.h"
#include "hal/gpio_ll.h"
#include "soc/gpio_struct.h"

/* BIT BANG I2C */
/* Half-period in microseconds*/
#define BB_HALF_US (1000000UL / (TPM_I2C_FREQ_HZ) / 2)
#define BB_DELAY() esp_rom_delay_us(BB_HALF_US > 0 ? BB_HALF_US : 1)

#define BB_SDA_HIGH() gpio_ll_set_level(&GPIO, TPM_I2C_SDA_PIN, 1)
#define BB_SDA_LOW() gpio_ll_set_level(&GPIO, TPM_I2C_SDA_PIN, 0)
#define BB_SCL_HIGH() gpio_ll_set_level(&GPIO, TPM_I2C_SCL_PIN, 1)
#define BB_SCL_LOW() gpio_ll_set_level(&GPIO, TPM_I2C_SCL_PIN, 0)
#define BB_SDA_READ() gpio_ll_get_level(&GPIO, TPM_I2C_SDA_PIN)

static int s_bb_initialized = 0;

static void bb_init(void) {
  if (s_bb_initialized)
    return;

  /* SDA - open-drain output + input + pull-up */
  gpio_ll_output_enable(&GPIO, TPM_I2C_SDA_PIN);
  gpio_ll_od_enable(&GPIO, TPM_I2C_SDA_PIN);
  gpio_ll_input_enable(&GPIO, TPM_I2C_SDA_PIN);
  gpio_ll_pullup_en(&GPIO, TPM_I2C_SDA_PIN);

  /* SCL - open-drain output + input + pull-up */
  gpio_ll_output_enable(&GPIO, TPM_I2C_SCL_PIN);
  gpio_ll_od_enable(&GPIO, TPM_I2C_SCL_PIN);
  gpio_ll_input_enable(&GPIO, TPM_I2C_SCL_PIN);
  gpio_ll_pullup_en(&GPIO, TPM_I2C_SCL_PIN);

  /* Bus idle: both lines high */
  BB_SDA_HIGH();
  BB_SCL_HIGH();
  BB_DELAY();

  s_bb_initialized = 1;
  ESP_LOGI(TAG, "I2C bit-bang init: sda=%d scl=%d freq=%lu Hz", TPM_I2C_SDA_PIN,
           TPM_I2C_SCL_PIN, (unsigned long)TPM_I2C_FREQ_HZ);
}

/* SDA low while SCL high = START condition */
static void bb_start(void) {
  BB_SDA_HIGH();
  BB_DELAY();
  BB_SCL_HIGH();
  BB_DELAY();
  BB_SDA_LOW();
  BB_DELAY();
  BB_SCL_LOW();
  BB_DELAY();
}

/* SDA high while SCL high = STOP condition */
static void bb_stop(void) {
  BB_SDA_LOW();
  BB_DELAY();
  BB_SCL_HIGH();
  BB_DELAY();
  BB_SDA_HIGH();
  BB_DELAY();
}

/* Write one byte. Returns 0 on ACK, -1 on NACK */
static int bb_write_byte(uint8_t byte) {
  for (int i = 7; i >= 0; i--) {
    if (byte & (1 << i)) {
      BB_SDA_HIGH();
    } else {
      BB_SDA_LOW();
    }
    BB_DELAY();
    BB_SCL_HIGH();
    BB_DELAY();
    BB_SCL_LOW();
    BB_DELAY();
  }

  /* Release SDA to read ACK from slave */
  BB_SDA_HIGH();
  BB_DELAY();
  BB_SCL_HIGH();
  BB_DELAY();
  int ack = BB_SDA_READ(); /* 0 = ACK, 1 = NACK */
  BB_SCL_LOW();
  BB_DELAY();

  return (ack == 0) ? 0 : -1;
}

/* Read one byte. send_ack=1: send ACK (more bytes), send_ack=0: send NACK (last
 * byte) */
static uint8_t bb_read_byte(int send_ack) {
  uint8_t byte = 0;
  BB_SDA_HIGH(); /* release SDA for input */

  for (int i = 7; i >= 0; i--) {
    BB_DELAY();
    BB_SCL_HIGH();
    BB_DELAY();
    if (BB_SDA_READ())
      byte |= (1 << i);
    BB_SCL_LOW();
  }

  /* Send ACK or NACK */
  if (send_ack) {
    BB_SDA_LOW();
  } else {
    BB_SDA_HIGH();
  }
  BB_DELAY();
  BB_SCL_HIGH();
  BB_DELAY();
  BB_SCL_LOW();
  BB_DELAY();
  BB_SDA_HIGH();

  return byte;
}

/* Write data[0..len-1] to device after address byte */
static int bb_write(uint8_t addr7, const uint8_t *data, size_t len) {
  bb_start();

  if (bb_write_byte((uint8_t)((addr7 << 1) | 0x00)) != 0) {
    // ESP_LOGI(TAG, "bb_write: NACK on address 0x%02x", addr7);
    bb_stop();
    return TPM_RC_RETRY;
  }

  for (size_t i = 0; i < len; i++) {
    if (bb_write_byte(data[i]) != 0) {
      // ESP_LOGI(TAG, "bb_write: NACK on data byte %d (0x%02x)", (int)i, data[i]);
      bb_stop();
      return -1;
    }
  }

  bb_stop();
  return 0;
}

/* Write register address, repeated START, then read len bytes into buf */
static int bb_write_read(uint8_t addr7, uint8_t reg, uint8_t *buf, size_t len) {
  /* Phase 1: write register address */
  bb_start();

  if (bb_write_byte((uint8_t)((addr7 << 1) | 0x00)) != 0) {
    // ESP_LOGI(TAG, "bb_write_read: NACK on addr+W (0x%02x)", addr7);
    bb_stop();
    return TPM_RC_RETRY;
  }

  if (bb_write_byte(reg) != 0) {
    // ESP_LOGI(TAG, "bb_write_read: NACK on reg 0x%02x", reg);
    bb_stop();
    return TPM_RC_RETRY;
  }

  /* Phase 2: repeat START then read */
  bb_start();

  if (bb_write_byte((uint8_t)((addr7 << 1) | 0x01)) != 0) {
    // ESP_LOGI(TAG, "bb_write_read: NACK on addr+R (0x%02x)", addr7);
    bb_stop();
    return TPM_RC_RETRY;
  }

  for (size_t i = 0; i < len; i++) {
    int is_last = (i == len - 1);
    buf[i] = bb_read_byte(!is_last); /* ACK all bytes except last */
  }

  bb_stop();

  /* Guard time per TCG I2C spec */
  esp_rom_delay_us(TPM_I2C_GUARD_TIME_US);

  return 0;
}

/* override wolfTPM IO Callback */
int TPM2_IoCb_Espressif_I2C(TPM2_CTX *ctx, long int isRead, word32 addr,
                            byte *xferBuf, word16 xferSz, void *userCtx) {
  int rc;
  uint8_t reg = (uint8_t)(addr & 0xFF);

  (void)ctx;
  (void)userCtx;

  if (xferBuf == NULL || xferSz == 0)
    return BAD_FUNC_ARG;

  bb_init();

  // ESP_LOGI(TAG, "IO %s reg=0x%02x sz=%d", isRead ? "READ " : "WRITE", reg, (int)xferSz);

  if (isRead) {
    rc = bb_write_read(TPM_I2C_ADDR_7BIT, reg, xferBuf, xferSz);
  } else {
    #define _WRITE_BUF_MAX 512
    if ((size_t)(xferSz + 1) > _WRITE_BUF_MAX) {
      ESP_LOGI(TAG, "Write buffer too large: %d", (int)xferSz);
      return BAD_FUNC_ARG;
    }
    uint8_t txbuf[_WRITE_BUF_MAX];
    txbuf[0] = reg;
    XMEMCPY(txbuf + 1, xferBuf, xferSz);
    rc = bb_write(TPM_I2C_ADDR_7BIT, txbuf, (size_t)(xferSz + 1));
  }

  return rc;
}
