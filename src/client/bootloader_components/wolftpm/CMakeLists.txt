# SPDX-FileCopyrightText: 2026 Fabian Bernhard
#
# SPDX-License-Identifier: GPL-3.0-or-later

#wolfTPM sources from the submodule (src/wolfTPM)
set(WOLFTPM_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../wolfTPM")

set(WOLFTPM_SRCS
    ${WOLFTPM_ROOT}/src/tpm2.c
    ${WOLFTPM_ROOT}/src/tpm2_wrap.c
    ${WOLFTPM_ROOT}/src/tpm2_packet.c
    ${WOLFTPM_ROOT}/src/tpm2_param_enc.c
    ${WOLFTPM_ROOT}/src/tpm2_tis.c
    hal/tpm_io_espressif_bootloader.c
)

idf_component_register(
    SRCS
        ${WOLFTPM_SRCS}
    INCLUDE_DIRS
        "${WOLFTPM_ROOT}"
        "include" #user_settings.h
    PRIV_INCLUDE_DIRS
        "hal"
    PRIV_REQUIRES
        esp_rom
        hal
        soc
        bootloader_support
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC
    # WOLFSSL_ESPIDF
    WOLFSSL_USER_SETTINGS
    WOLFTPM_USER_SETTINGS #include/user_settings.h instead of a generated options.h
    WOLFTPM2_NO_WOLFCRYPT
    WOLFTPM_ADV_IO
    WOLFTPM_I2C
    WOLFTPM_CHECK_WAIT_STATE
    WOLFTPM_SMALL_STACK
    SINGLE_THREADED
    NO_FILESYSTEM
    WOLFTPM_NO_MALLOC
    WOLFTPM2_NO_HEAP
    WOLFTPM_SINGLE_THREADED
    WOLFSSL_NO_MALLOC
    NO_WOLFSSL_MEMORY
    XMALLOC_USER #XMALLOC defined by user

    #reduce size
    WOLFTPM_NO_PARAM_ENC
    WOLFTPM_NO_WOLFCRYPT
    NO_ASN
)

target_compile_options(${COMPONENT_LIB} PRIVATE
    -UFREERTOS
    -UHAVE_THREAD_LS
    -Os
    -g3
    -gdwarf-4
    # -g
    -ffunction-sections
    -fdata-sections
    # -fno-inline
    # -mtext-section-literals
    $<$<STREQUAL:${IDF_TARGET},esp32>:-mtext-section-literals>
    $<$<STREQUAL:${IDF_TARGET},esp32s2>:-mtext-section-literals>
    $<$<STREQUAL:${IDF_TARGET},esp32s3>:-mtext-section-literals>
    # False-Positive auf RISC-V GCC in wolfTPM2_SignHashScheme
    -Wno-stringop-overflow    
    -include "${CMAKE_CURRENT_LIST_DIR}/include/tpm_bootloader_compat.h"
)

target_link_options(${COMPONENT_LIB} INTERFACE
    -Wl,--defsym=end=0
    -Wl,--gc-sections
)
