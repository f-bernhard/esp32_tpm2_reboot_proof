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
 * Supports clock stretching: after releasing SCL, the master waits until
 * the line is high, since the TPM may hold it low while it is busy.
 * Retries accessing Registers after TPM NACKs and keeps the guard time after
 * every transfer, see SLB 9673 datasheet 3.2.8 and TCG PTP 8.1.10.
 *
 * Datasheet: https://www.infineon.com/assets/row/public/documents/30/49/infineon-slb9673-tpm20-i2c-fw26xx-ds-rev1-5-2026-01-07-datasheet-en.pdf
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

/*maximum time the TPM may hold SCL low before the transfer is aborted.*/
#ifndef TPM_I2C_STRETCH_TIMEOUT_US
#ifdef CONFIG_TPM_I2C_STRETCH_TIMEOUT_US
#define TPM_I2C_STRETCH_TIMEOUT_US  CONFIG_TPM_I2C_STRETCH_TIMEOUT_US
#else
#define TPM_I2C_STRETCH_TIMEOUT_US  30000
#endif
#endif

/*NACK handling of the SLB 9673 (datasheet 3.2.8): repeat the access at least
 *50 times with at least 250 us between the attempts*/
#ifndef TPM_I2C_NACK_RETRIES
#define TPM_I2C_NACK_RETRIES   50
#endif
#ifndef TPM_I2C_NACK_DELAY_US
#define TPM_I2C_NACK_DELAY_US  250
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
#define BB_SCL_READ() gpio_ll_get_level(&GPIO, TPM_I2C_SCL_PIN)

/* return codes of the bus primitives */
#define BB_OK       0
#define BB_NACK     1
#define BB_TIMEOUT  (-1)

/* result of a NACK before any data was transferred. Means that transmission can be repeated.*/
#define BB_XFER_NACK_RETRY  1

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

/* Release SCL and wait until it is high. The TPM stretches the clock by holding SCL low */
static int bb_scl_release(void) {
  uint32_t waited_us = 0;

  BB_SCL_HIGH();
  while (BB_SCL_READ() == 0) {
    if (waited_us >= TPM_I2C_STRETCH_TIMEOUT_US) {
      return BB_TIMEOUT;
    }
    esp_rom_delay_us(1);
    waited_us++;
  }
  return BB_OK;
}

/* SDA low while SCL high = START condition*/
static int bb_start(void) {
  BB_SDA_HIGH();
  BB_DELAY();
  if (bb_scl_release() != BB_OK)
    return BB_TIMEOUT;
  BB_DELAY();
  BB_SDA_LOW();
  BB_DELAY();
  BB_SCL_LOW();
  BB_DELAY();
  return BB_OK;
}

/* SDA high while SCL high = STOP condition */
static int bb_stop(void) {
  int rc;

  BB_SDA_LOW();
  BB_DELAY();
  rc = bb_scl_release();
  BB_DELAY();
  BB_SDA_HIGH();
  BB_DELAY();
  return rc;
}

/* Bus recovery after a timeout: up to 9 clocks with SDA released, so that a
 * TPM holding SDA low can finish a byte, followed by a STOP. */
static void bb_recover(void) {
  BB_SDA_HIGH();
  for (int i = 0; i < 9 && BB_SDA_READ() == 0; i++) {
    BB_SCL_LOW();
    BB_DELAY();
    if (bb_scl_release() != BB_OK)
      break;
    BB_DELAY();
  }
  (void)bb_stop();
}

/* Write one bit, SDA changes only while SCL is low */
static int bb_write_bit(int bit) {
  if (bit) {
    BB_SDA_HIGH();
  } else {
    BB_SDA_LOW();
  }
  BB_DELAY();
  if (bb_scl_release() != BB_OK)
    return BB_TIMEOUT;
  BB_DELAY();
  BB_SCL_LOW();
  BB_DELAY();
  return BB_OK;
}

/* Write one byte. Returns BB_OK on ACK, BB_NACK or BB_TIMEOUT */
static int bb_write_byte(uint8_t byte) {
  int ack;

  for (int i = 7; i >= 0; i--) {
    if (bb_write_bit(byte & (1 << i)) != BB_OK)
      return BB_TIMEOUT;
  }

  /* Release SDA to read ACK from slave */
  BB_SDA_HIGH();
  BB_DELAY();
  if (bb_scl_release() != BB_OK)
    return BB_TIMEOUT;
  BB_DELAY();
  ack = BB_SDA_READ(); /* 0 = ACK, 1 = NACK */
  BB_SCL_LOW();
  BB_DELAY();

  return (ack == 0) ? BB_OK : BB_NACK;
}

/* Read one byte into *out. send_ack=1: send ACK, send_ack=0:
 * send NACK (last byte). Returns BB_OK or BB_TIMEOUT */
static int bb_read_byte(int send_ack, uint8_t *out) {
  uint8_t byte = 0;
  BB_SDA_HIGH(); /* release SDA for input */

  for (int i = 7; i >= 0; i--) {
    BB_DELAY();
    if (bb_scl_release() != BB_OK)
      return BB_TIMEOUT;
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
  if (bb_scl_release() != BB_OK)
    return BB_TIMEOUT;
  BB_DELAY();
  BB_SCL_LOW();
  BB_DELAY();
  BB_SDA_HIGH();

  *out = byte;
  return BB_OK;
}

/* abort a transfer after a stretching timeout */
static int bb_timeout(const char *where) {
  ESP_LOGE(TAG, "SCL held low for more than %d us (%s), recovering bus",
           TPM_I2C_STRETCH_TIMEOUT_US, where);
  bb_recover();
  return TPM_RC_FAILURE;
}

/* Write data[0..len-1] to device after address byte. A NACK of the address
 * returns BB_XFER_NACK_RETRY. A NACK of a data byte is not repeated, since
 * the TPM may already have accepted the preceding bytes*/
static int bb_write(uint8_t addr7, const uint8_t *data, size_t len) {
  int rc;

  if (bb_start() != BB_OK)
    return bb_timeout("start");

  rc = bb_write_byte((uint8_t)((addr7 << 1) | 0x00));
  if (rc == BB_TIMEOUT)
    return bb_timeout("addr+W");
  if (rc == BB_NACK) {
    bb_stop();
    return BB_XFER_NACK_RETRY;
  }

  for (size_t i = 0; i < len; i++) {
    rc = bb_write_byte(data[i]);
    if (rc == BB_TIMEOUT)
      return bb_timeout("write data");
    if (rc == BB_NACK) {
      bb_stop();
      return -1;
    }
  }

  if (bb_stop() != BB_OK)
    return bb_timeout("stop");
  return 0;
}

/* Write register address, repeated START, then read len bytes into buf.
 * A NACK before the data phase returns BB_XFER_NACK_RETRY */
static int bb_write_read(uint8_t addr7, uint8_t reg, uint8_t *buf, size_t len) {
  int rc;

  /* Phase 1: write register address */
  if (bb_start() != BB_OK)
    return bb_timeout("start");

  rc = bb_write_byte((uint8_t)((addr7 << 1) | 0x00));
  if (rc == BB_TIMEOUT)
    return bb_timeout("addr+W");
  if (rc == BB_NACK) {
    bb_stop();
    return BB_XFER_NACK_RETRY;
  }

  rc = bb_write_byte(reg);
  if (rc == BB_TIMEOUT)
    return bb_timeout("reg");
  if (rc == BB_NACK) {
    bb_stop();
    return BB_XFER_NACK_RETRY;
  }

  /* Phase 2: repeat START then read */
  if (bb_start() != BB_OK)
    return bb_timeout("repeated start");

  rc = bb_write_byte((uint8_t)((addr7 << 1) | 0x01));
  if (rc == BB_TIMEOUT)
    return bb_timeout("addr+R");
  if (rc == BB_NACK) {
    bb_stop();
    return BB_XFER_NACK_RETRY;
  }

  for (size_t i = 0; i < len; i++) {
    int is_last = (i == len - 1);
    /* ACK all bytes except last */
    if (bb_read_byte(!is_last, &buf[i]) != BB_OK)
      return bb_timeout("read data");
  }

  if (bb_stop() != BB_OK)
    return bb_timeout("stop");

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

  #define _WRITE_BUF_MAX 512
  uint8_t txbuf[_WRITE_BUF_MAX];
  if (!isRead) {
    if ((size_t)(xferSz + 1) > _WRITE_BUF_MAX) {
      ESP_LOGI(TAG, "Write buffer too large: %d", (int)xferSz);
      return BAD_FUNC_ARG;
    }
    txbuf[0] = reg;
    XMEMCPY(txbuf + 1, xferBuf, xferSz);
  }

  for (int attempt = 0; attempt < TPM_I2C_NACK_RETRIES; attempt++) {
    if (isRead) {
      rc = bb_write_read(TPM_I2C_ADDR_7BIT, reg, xferBuf, xferSz);
    } else {
      rc = bb_write(TPM_I2C_ADDR_7BIT, txbuf, (size_t)(xferSz + 1));
    }

    /* Guard time after every transfer (STOP to the next START), also after failed ones */
    esp_rom_delay_us(TPM_I2C_GUARD_TIME_US);

    if (rc != BB_XFER_NACK_RETRY)
      return rc;

    /* TPM busy (NACK): wait at least TPM_I2C_NACK_DELAY_US in total */
    if (TPM_I2C_GUARD_TIME_US < TPM_I2C_NACK_DELAY_US)
      esp_rom_delay_us(TPM_I2C_NACK_DELAY_US - TPM_I2C_GUARD_TIME_US);
  }

  ESP_LOGE(TAG, "%s reg 0x%02x: TPM sent NACK %d times",
           isRead ? "read" : "write", reg, TPM_I2C_NACK_RETRIES);
  return TPM_RC_RETRY;
}
