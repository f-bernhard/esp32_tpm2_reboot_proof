#!/usr/bin/env python3
#SPDX-FileCopyrightText: 2026 Fabian Bernhard
#SPDX-License-Identifier: GPL-3.0-or-later

# parsing the TPMS_ATTEST Structure
# https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-2-Structures_Version-185_pub.pdf
# see 10.11.12 TPMS_ATTEST
class TPMSAttestParser:

    @staticmethod
    def parse(quoted_hex: str) -> dict:
        data = bytes.fromhex(quoted_hex)
        offset = 0

        def read(n):
            nonlocal offset
            if offset + n > len(data):
                raise ValueError("TPMS_ATTEST truncated")
            v = data[offset:offset+n]
            offset += n
            return v

        def u16():
            return int.from_bytes(read(2), 'big')

        def u32():
            return int.from_bytes(read(4), 'big')

        def tpm2b():
            size = u16()
            return read(size)

        r = {}

        #header
        r['magic'] = hex(u32())
        r['magic_valid'] = (int(r['magic'], 16) == 0xff544347)
        r['type'] = hex(u16())
        r['qualifiedSigner'] = tpm2b().hex()
        r['nonce'] = tpm2b().hex()

        #TPMS_CLOCK_INFO
        r['clock'] = int.from_bytes(read(8), 'big')
        r['resetCount'] = u32()
        r['restartCount'] = u32()
        r['safe'] = read(1)[0]

        #firmwareVersion
        r['firmwareVersion'] = hex(int.from_bytes(read(8), 'big'))

        #attested
        attest_type = int(r['type'], 16)

        if attest_type == 0x8018:
            #TPM_ST_ATTEST_QUOTE
            #TPMS_QUOTE_INFO: pcrSelect + pcrDigest
            r['type_valid'] = True
            pcr_sel_count = u32()
            sels = []
            for _ in range(pcr_sel_count):
                hash_alg   = u16()
                sizeof_sel = read(1)[0]
                pcr_select = read(sizeof_sel)
                sels.append({
                    'hashAlg': hex(hash_alg),
                    'pcrSelect': pcr_select.hex()
                })
            r['pcrSelections'] = sels
            r['pcrDigest'] = tpm2b().hex()

        elif attest_type == 0x8017:
            #TPM_ST_ATTEST_CERTIFY
            #TPMS_CERTIFY_INFO: name + qualifiedName of certified key
            r['type_valid'] = True
            r['certified_name'] = tpm2b().hex()
            r['certified_qualified_name'] = tpm2b().hex()

        else:
            r['type_valid']  = False
            r['attested_raw'] = data[offset:].hex()

        return r