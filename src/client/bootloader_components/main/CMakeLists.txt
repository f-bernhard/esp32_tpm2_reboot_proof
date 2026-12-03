# SPDX-FileCopyrightText: 2026 Fabian Bernhard
#
# SPDX-License-Identifier: GPL-3.0-or-later

idf_component_register(SRCS "bootloader_start.c" "ssbl_util.c" "anti_rollback.c"
                    REQUIRES bootloader bootloader_support wolftpm spi_flash efuse mbedtls
                    INCLUDE_DIRS "include")

# Use the default linker scripts
idf_build_get_property(scripts BOOTLOADER_LINKER_SCRIPT)

target_link_options(${COMPONENT_LIB} INTERFACE
    -L${CMAKE_CURRENT_LIST_DIR}/ld/${IDF_TARGET}
    -Wl,--defsym=end=0,--no-relax
)