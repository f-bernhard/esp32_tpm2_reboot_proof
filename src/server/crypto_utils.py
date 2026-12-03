#!/usr/bin/env python3
#SPDX-FileCopyrightText: 2026 Fabian Bernhard
#SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

class CryptoUtils:
    @staticmethod
    def load_pubkey_from_arg(arg: str) -> bytes:
        s = arg.strip()
        if s.startswith("-----BEGIN"):
            return s.encode()
        return Path(arg).read_bytes()

    @staticmethod
    def load_cert_from_bytes(data: bytes) -> x509.Certificate:
        try:
            return x509.load_der_x509_certificate(data)
        except Exception:
            return x509.load_pem_x509_certificate(data)

    @staticmethod
    def read_cert_from_path(arg) -> x509.Certificate:
        p = Path(arg)
        if not p.exists():
            raise FileNotFoundError(f"certificate not found: {p}")
        return CryptoUtils.load_cert_from_bytes(p.read_bytes())

    @staticmethod
    def verify_quote_signature(ak_pem: bytes, quoted_hex: str, sig_hex: str) -> bool:
        ak_pub = serialization.load_pem_public_key(ak_pem)
        try:
            quoted = bytes.fromhex(quoted_hex)
            sig = bytes.fromhex(sig_hex)
        except ValueError:
            return False
        if len(sig) == 64:
            r = int.from_bytes(sig[:32],'big'); s = int.from_bytes(sig[32:],'big')
            der = encode_dss_signature(r,s)
        else:
            der = sig
        try:
            #check if signature was signed with ak
            ak_pub.verify(der, quoted, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    @staticmethod
    def verify_ecdsa_signature(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
        try:
            issuer.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm)
            )
            return True
        except Exception:
            return False

    @staticmethod
    def verify_pcr_digest(pcr_hex_list, pcr_digest_hex) -> bool:
        #pcrDigest of a quote is the hash over the concatenation of all selected pcrs
        concat = b"".join(bytes.fromhex(x) for x in pcr_hex_list)
        return hashlib.sha256(concat).hexdigest() == pcr_digest_hex

    @staticmethod
    def verify_ek_chain(ek_cert_obj: x509.Certificate, mfg_ca_obj: x509.Certificate, root_ca_obj: x509.Certificate) -> dict:
        out = {}
        try:
            ek_pub_bytes = ek_cert_obj.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint)
            out["ek_pub_x"] = ek_pub_bytes[1:33].hex()
            out["ek_pub_y"] = ek_pub_bytes[33:65].hex()
            out["ek_fingerprint_sha256"] = hashlib.sha256(ek_pub_bytes).hexdigest()
        except Exception:
            pass

        valid = True
        out["ek_signed_by_mfg"] = CryptoUtils.verify_ecdsa_signature(ek_cert_obj, mfg_ca_obj)
        if not out["ek_signed_by_mfg"]:
            valid = False
        out["mfg_signed_by_root"] = CryptoUtils.verify_ecdsa_signature(mfg_ca_obj, root_ca_obj)
        if not out["mfg_signed_by_root"]:
            valid = False
        out["chain_valid"] = valid
        return out
