# ESP32 TPM 2.0 Reboot Proof

Reference implementation of the *Nonce-PCR Reboot Protocol* (NPRP) on an
ESP32C5 with an external Infineon OPTIGA TPM SLB 9673. NPRP gives a remote
verifier a cryptographic lower bound on the time of a device's last verified
boot without relying on any device-side clock.

The design, the security argument and the evaluation are described in:

> F. Bernhard and J.-M. Bohli, "Proving Boot Freshness Without a Trusted Clock:
> A Nonce-PCR Reboot Protocol for Bare-Metal IoT Devices" (to be published).

The implementation was developed as part of the master's thesis
"Kryptografischer Nachweis des letzten verifizierten Bootvorgangs: Ein Framework
für Bare-Metal TPM 2.0 Attestation auf ressourcenarmen IoT-Geräten"
(Mannheim Technical University of Applied Sciences, Germany).

## Overview

### Reboot proof (NPRP)

1. The verifier sends a fresh 256-bit nonce to `POST /reboot_nonce` and
   records its creation time.
2. The application stores the nonce in the TPM NV-Area and resets
   microcontroller and TPM together through the TPS3808 supervisor.
3. The bootloader reads the nonce, extends it into PCR[1] and deletes it from
   NV memory before any application code runs.
4. The verifier requests a quote via `POST /attest`. PCR[1] can only hold
   SHA-256(0 || nonce) if the nonce was extended into a freshly reset
   register, so a matching quote proves that a verified boot took place after
   the nonce was created.

### Bootloader

The custom second-stage bootloader (`src/client/bootloader_components`)
runs a TPM stack without operating system, heap or driver framework, using a
bit-banged I2C implementation. On every boot it

1. checks that PCR[0..2] hold their reset values and otherwise resets the board
2. reads the anti-rollback counter from a TPM NV index whose policy requires
   PCR[0] to be zero, so that only the bootloader can access it
3. verifies the selected application image and boots it only if its build
   number is equal or above the counter; otherwise it falls back to the verified
   image with the highest build number and halts if none exists. The counter
   is raised to the build number of the booted image
4. extends the reboot nonce into PCR[1], or a constant filler value on a normal
   boot
5. extends the hashes of the bootloader, the partition table and the security
   eFuses into PCR[0], and the hash of the application version into PCR[2]
6. disables the TPM platform hierarchy, so that the application can neither
   delete nor redefine the counter index, and starts the application.

If any of these steps fails, the board resets.

### Application and OTA updates

The application (`src/client/main`) connects to Wi-Fi, loads the TPM keys
(EK, SRK, AK) and serves the device API over HTTP. A quote covers PCR[0..2]. PCR[1]
holds either the reboot nonce or, after a normal boot, the filler value.

`GET /trigger_ota` checks the manifest at `CONFIG_OTA_MANIFEST_URL`:

```json
{
  "version": "main-42-1a2b3c4d",
  "firmware": {
    "download_url": "https://example.com/releases/download/latest/wolfTPM_test_signed.bin",
    "sha256": "..."
  }
}
```

If the announced build number is higher than the running one, the signed but
unencrypted image is written to the free OTA
slot (the device applies flash encryption transparently while writing). The platform verifies the
Secure Boot signature before the slot is accepted, and the bootloader checks
signature and build number again on the next boot. The server certificate is
validated against the embedded `ota_server_cert.pem`. An optional access
token, e.g. for a private git repository, can be configured in menuconfig.

## Repository layout

```
src/client/bootloader_components/  custom bootloader, bit-banged I2C driver, trimmed wolfTPM
src/client/main/                   application: attestation server, OTA, Wi-Fi
src/client/build.sh                build, sign, encrypt, flash
src/client/custom_partitions.csv   custom partition layout (factory + two OTA slots)
src/server/                        verifier and web UI (Flask)
src/wolfTPM, src/wolfSSL           submodules
```

## Hardware

- ESP32-C5-DevKitC-1 (8 MB flash)
- Infineon OPTIGA TPM SLB 9673 RPI evaluation board (I2C): SDA GPIO 8,
  SCL GPIO 9, address 0x2E
- TI TPS3808 supervisor: GPIO 26 drives MR, and its RESET output drives EN of
  the ESP32 and RST of the TPM, so that neither chip can be reset alone

![Schematic of ESP32-C5, TPS3808 and SLB 9673](docs/schematics.svg)

Pins and the I2C address are configurable in menuconfig.

## Setup

Requirements: ESP-IDF v5.5.4 (or higher, not tested), and Python >= 3.10 with `flask`, `requests` and
`cryptography` for the verifier.

```bash
git clone --recursive https://github.com/mldytech/esp32_tpm2_reboot_proof
cd esp32_tpm2_reboot_proof/src/client
idf.py set-target esp32c5
idf.py menuconfig
```

Relevant menuconfig sections:

| Section | Settings |
|---|---|
| WiFi Configuration | SSID and password |
| OTA Configuration | manifest URL, optional access token |
| Bootloader: TPM Attestation Configuration | PCR and NV indices, reset GPIO, key handles, hash backend |
| TPM I2C Configuration | bootloader I2C: pins, address, timing |
| APP: I2C WolfTPM Configuration | application I2C pins |

Changed PCR indices must also be applied to `PCR_NUM_ATTEST*` in
`src/server/verifier.py`. Bootloader and application access the TPM through separate drivers with
separate pin settings, which must match.

The hash backend determines where the boot components are hashed. The default
uses the ESP32's SHA accelerator and sends only the 32-byte digests to the
TPM. The alternative streams the components to the TPM, which is considerably
slower over the bit-banged I2C bus.

For OTA, the CA chain of the update server is expected in
`src/client/secrets/ota_server_cert.pem` and is embedded in place of the
placeholder in `main/certs/`.

### Secure Boot and flash encryption

The project requires Secure Boot V2 (ECDSA P-256) and flash encryption
(XTS-AES-128) to be enabled on the chip. The keys are (obviously) not
part of the repository. `build.sh` expects them at

```
src/client/secrets/sb_signing_key.pem
src/client/secrets/flash_encryption_key.bin
```

Key generation and eFuse provisioning on a new chip:

```bash
cd src/client
idf.py secure-generate-flash-encryption-key secrets/flash_encryption_key.bin
espsecure.py generate_signing_key --version 2 --scheme ecdsa256 secrets/sb_signing_key.pem

espefuse.py --port /dev/ttyUSB0 --chip esp32c5 burn_key BLOCK_KEY0 secrets/flash_encryption_key.bin XTS_AES_128_KEY
espefuse.py --port /dev/ttyUSB0 --chip esp32c5 burn_key_digest BLOCK_KEY1 secrets/sb_signing_key.pem SECURE_BOOT_DIGEST0
espefuse.py --port /dev/ttyUSB0 --chip esp32c5 burn_efuse SPI_BOOT_CRYPT_CNT 0x1
espefuse.py --port /dev/ttyUSB0 --chip esp32c5 burn_efuse SECURE_BOOT_EN 1
```

Burning eFuses is irreversible, and the order of these steps matters. The
private signing key is required for every image and should remain on the
build machine. See the ESP-IDF documentation on
[Secure Boot V2](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32c5/security/secure-boot-v2.html)
and [flash encryption](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32c5/security/flash-encryption.html)
for details.

## Build and flash

```bash
cd src/client
./build.sh -n 42          # build, sign and encrypt
./build.sh -n 42 -f -m    # additionally flash and open the serial monitor
```

The application version has the form `<branch>-<build>-<commit>`, and the
bootloader uses the build number as an anti-rollback counter. Once an image has
booted, images with a lower build number are rejected, so build numbers must
only increase. ESP-IDF's own anti-rollback (`BOOTLOADER_APP_ROLLBACK_ENABLE`)
is disabled. Signed and encrypted images are written to `build/release/`.
To list all options, use `./build.sh -h`.

## Verifier

```bash
cd src/server
python3 app.py
```

The web UI is served at http://127.0.0.1:5000.

Validation of the EK certificate requires the public Infineon CA certificates
in `src/server/secrets/` (not in this repo):

- Root CA: http://pki.infineon.com/OptigaEccRootCA2/OptigaEccRootCA2.crt
- Intermediate CA: https://pki.infineon.com/OptigaEccMfrCA059/OptigaEccMfrCA059.crt

The intermediate CA depends on the specific TPM and is referenced in the EK
certificate:

    openssl x509 -inform der -in ek_cert.der -noout -ext authorityInfoAccess

If it differs from CA 059, `MFG_CA_PATH` in `src/server/app.py` has to be
adjusted.

Enrollment consists of the provisioning steps 1-5 in the UI: fetch AK, fetch
EK certificate, verify EK chain, set PCR[0] reference, certify AK. Afterwards,
"Verify TPM2_Quote" attests the device, and "Reboot with Nonce (NPRP)"
followed by another verification checks the reboot proof.

## Device API

```
GET  /              status and application version
GET  /ek /ak /srk   public keys (PEM)
GET  /ek_cert       EK certificate (DER)
GET  /ak_name       TPM name of the AK
GET  /pcr?index=N   value of PCR N
POST /attest        {"nonce": "<64 hex chars>"}, returns a TPM2_Quote
POST /ak_certify    {"nonce": "<64 hex chars>"}, TPM2_Certify of the AK
POST /reboot_nonce  {"nonce": "<64 hex chars>"}, stores the nonce and reboots
GET  /reboot        reboot without nonce
GET  /trigger_ota   check for an update and install it
```

## Security notice
This is a research prototype for test environments. The device API is
unauthenticated plain HTTP. Threat model and limitations are discussed in the paper.

## Citation

```bibtex
@unpublished{nprp,
  author = {Fabian Bernhard and Jens-Matthias Bohli},
  title  = {Proving Boot Freshness Without a Trusted Clock: A Nonce-PCR
            Reboot Protocol for Bare-Metal IoT Devices},
  note   = {To be published}
}
```

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). `bootloader_start.c` is based on the
ESP-IDF custom bootloader example (Apache-2.0, Espressif Systems). The project
CMake files and `components/` are based on the wolfTPM Espressif example.
wolfTPM and wolfSSL are licensed under GPL-3.0 by wolfSSL Inc.
