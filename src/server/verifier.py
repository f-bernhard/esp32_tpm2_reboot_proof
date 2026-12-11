#!/usr/bin/env python3
#SPDX-FileCopyrightText: 2026 Fabian Bernhard
#SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import secrets
import time
from datetime import datetime, timezone
from typing import Optional

import requests

from tpms_attest_parser import TPMSAttestParser
from crypto_utils import CryptoUtils
from database import *

TPM_ST_ATTEST_QUOTE   = "0x8018"
TPM_ST_ATTEST_CERTIFY = "0x8017"
TPM_ALG_SHA256        = 0x000B

#pcr indices as configured in the bootloader (CONFIG_SSBL_PCR_NUM_ATTEST*).
#the verifier uses its own values, not the ones reported by the device
PCR_NUM_ATTEST         = 0
PCR_NUM_ATTEST_REBOOT  = 1
PCR_NUM_ATTEST_VERSION = 2

#pcr1 after a boot without reboot nonce: sha256(0x00*32 || 0x11*32)
REBOOT_PCR_FILLER = hashlib.sha256(bytes(32) + b"\x11" * 32).hexdigest()

class Verifier:
    def __init__(self, timeout: int = 20):
        self.timeout = timeout

    #get and verify tpm2_quote
    def attestation(self, device_url: str, device_id: str) -> dict:
        t_attest_start = time.perf_counter()
        ak_pem_str = db_get_ak(device_id)
        if not ak_pem_str:
            return {"error": "No AK in database. Provisioning must be run first."}

        ak_pem = ak_pem_str.encode()
        nonce = secrets.token_bytes(32).hex() #generate random nonce for freshness of quote

        out = {"device_url": device_url, "device_id": device_id, "nonce": nonce}

        try:
            resp = requests.post(f"{device_url.rstrip('/')}/attest", json={"nonce": nonce}, timeout=self.timeout)

        except Exception as e:
            return {"error": f"device request failed: {e}"}

        t_response = time.perf_counter()

        if resp.status_code != 200:
            return {"error": f"device returned HTTP {resp.status_code}", "body": resp.text}

        try:
            rj = resp.json()
            quoted_hex = rj["quoted"]
            sig_hex = rj["signature"]
            pcr_num_attest_reboot_hex = rj.get("pcr_num_attest_reboot_hex", "")
            pcr_num_attest_hex = rj.get("pcr_num_attest_hex", "")
            pcr_num_attest_version_hex = rj.get("pcr_num_attest_version_hex", "")
            version_str = rj.get("version", "")
        except Exception as e:
            return {"error": "invalid device response format", "detail": str(e), "body": resp.text}

        out["raw_response"] = rj

        #read before the timer, verification should not include file access
        expected_pcr_0 = db_get_expected_pcr_0(device_id)
        stored_reboot_nonce = db_get_latest_reboot_nonce(device_id)

        t_verify_start = time.perf_counter()
        #verify signature
        out["signature_valid"] = CryptoUtils.verify_quote_signature(ak_pem, quoted_hex, sig_hex)

        att = {}
        try:
            att = TPMSAttestParser.parse(quoted_hex)
            out["attested_data_parsed"] = att
        except Exception as e:
            out["attest_parse_error"] = str(e)

        #verify that this is a tpm generated quote structure
        out["magic_valid"] = att.get("magic_valid", False)
        out["type_valid"] = (att.get("type") == TPM_ST_ATTEST_QUOTE)

        #verify quote nonce (freshness)
        out["nonce_matches"] = (att.get("nonce") == nonce)

        #selected pcrs, the tpm hashes them in ascending index order
        selected = {PCR_NUM_ATTEST: pcr_num_attest_hex,
                    PCR_NUM_ATTEST_REBOOT: pcr_num_attest_reboot_hex,
                    PCR_NUM_ATTEST_VERSION: pcr_num_attest_version_hex}
        pcr_list = [selected[i] for i in sorted(selected)]

        #the quote must cover exactly these pcrs of the sha256 bank. otherwise a
        #compromised app could quote resettable pcrs (e.g. 16 and 23) filled with
        #values of its choice and report them as pcr 0-2
        out["pcr_selection_valid"] = self.verify_pcr_selection(att, sorted(selected))

        try:
            out["pcr_digest_matches"] = CryptoUtils.verify_pcr_digest(pcr_list, att.get("pcrDigest"))
        except ValueError as e:
            out["pcr_digest_matches"] = False
            out["pcr_digest_error"] = str(e)

        #verify pcr0 (attest) against rim
        out["expected_pcr_match"] = (pcr_num_attest_hex == expected_pcr_0)
        out["expected_pcr_0"] = expected_pcr_0

        #verify pcr1 (reboot): the filler means normal boot, any other value must match the most recent stored nonce
        reboot_pcr_set = (pcr_num_attest_reboot_hex != REBOOT_PCR_FILLER)
        out["reboot_pcr_set"] = reboot_pcr_set
        out["reboot_pcr"] = pcr_num_attest_reboot_hex
        if reboot_pcr_set:
            out["reboot_verification"] = self.verify_reboot_pcr(stored_reboot_nonce, pcr_num_attest_reboot_hex)

        #verify pcr2 (version)
        out["version_verification"] = self.verify_version_pcr(version_str, pcr_num_attest_version_hex)
        out["version_ok"] = out["version_verification"]["ok"]

        checks = [
            out.get("signature_valid", False),
            out.get("magic_valid", False),
            out.get("type_valid", False),
            out.get("nonce_matches", False),
            out.get("pcr_selection_valid", False),
            out.get("pcr_digest_matches", False),
            out.get("expected_pcr_match", False),
            out.get("version_ok", False),
        ]

        #a quoted reboot pcr must match the stored nonce, a missing nonce fails too
        if reboot_pcr_set:
            checks.append(out.get("reboot_verification", {}).get("ok", False))

        out["attestation_ok"] = all(checks)
        t_verify_end = time.perf_counter()
        db_set_trusted(device_id, out["attestation_ok"])

        if version_str:
            db_set_last_attested_version(device_id, version_str)

        if out["attestation_ok"] and reboot_pcr_set:
            rv = out.get("reboot_verification", {})
            if rv.get("ok"):
                db_set_last_verified_reboot(device_id, rv["reboot_timestamp"])
        t_attest_end = time.perf_counter()

        #printing timing results
        out["timing"] = {
            "request_ms": (t_response - t_attest_start) * 1000,
            "verify_ms":  (t_verify_end - t_verify_start) * 1000,
            "total_ms":   (t_attest_end - t_attest_start) * 1000,
        }
        print(f"[TIMING] {out['timing']}")

        return out

    def verify_ek(self, device_id: str, mfg_ca_path: str, root_ca_path: str) -> dict:
        ek_bytes = db_get_ek_cert(device_id)
        if not ek_bytes:
            return {"error": "No EK cert in database. Provisioning must be run first."}
        try:
            ek_cert_obj = CryptoUtils.load_cert_from_bytes(ek_bytes)
            mfg_ca_obj  = CryptoUtils.read_cert_from_path(mfg_ca_path)
            root_ca_obj = CryptoUtils.read_cert_from_path(root_ca_path)
            result      = CryptoUtils.verify_ek_chain(ek_cert_obj, mfg_ca_obj, root_ca_obj)
            result["source"] = "db:ek_cert"

            #save to db
            db_set_ek_chain_valid(device_id, bool(result.get("chain_valid")))
            return result
        except Exception as e:
            db_set_ek_chain_valid(device_id, False)
            return {"error": str(e), "chain_valid": False}

    #true if the quote selects exactly the given pcrs of the sha256 bank
    @staticmethod
    def verify_pcr_selection(att: dict, pcr_indices: list) -> bool:
        expected = bytearray(3) #pcr 0-23, 8 per byte
        for i in pcr_indices:
            expected[i // 8] |= 1 << (i % 8)
        sels = att.get("pcrSelections", [])
        try:
            return (len(sels) == 1 and
                    int(sels[0]["hashAlg"], 16) == TPM_ALG_SHA256 and
                    bytes.fromhex(sels[0]["pcrSelect"]) == bytes(expected))
        except (KeyError, ValueError):
            return False

    def verify_version_pcr(self, version_str: str, version_pcr_hex: str) -> dict:
        if not version_str or not version_pcr_hex:
            return {"ok": False, "error": "version or version_pcr missing"}

        v_padded         = version_str.encode().ljust(32, b'\x00')[:32]
        version_hash     = hashlib.sha256(v_padded).digest()
        initial          = bytes(32)
        expected_ver_pcr = hashlib.sha256(initial + version_hash).hexdigest()
        ok = (version_pcr_hex == expected_ver_pcr)

        return {
            "ok": ok,
            "version": version_str,
            "expected_ver_pcr": expected_ver_pcr,
            "actual_ver_pcr": version_pcr_hex,
        }

    def verify_reboot_pcr(self, stored: Optional[dict], reboot_pcr_hex: str) -> dict:
        if not stored:
            return {"ok": False, "error": "No reboot nonce in database"}

        nonce_hex = stored["nonce"]
        timestamp = stored["timestamp"]
        expected = hashlib.sha256(bytes(32) + bytes.fromhex(nonce_hex)).hexdigest()
        ok = (expected == reboot_pcr_hex)
        result = {}
        result["ok"] = ok
        result["nonce_used"] = nonce_hex
        result["reboot_timestamp"] = timestamp
        result["expected_reboot_pcr"] = expected
        result["actual_reboot_pcr"] = reboot_pcr_hex
        result["message"] = (f"Reboot verified, rebooted after {timestamp}" if ok else "PCR[1] does not match stored nonce. Failed.")
        return result

    def verify_ak_certify(self, device_url: str, device_id: str,nonce: Optional[str] = None) -> dict:
        ak_pem_str = db_get_ak(device_id)
        if not ak_pem_str:
            return {"error": "no AK in database. Provisioning must be run first."}

        certify_raw = self.ak_certify(device_url, nonce) #api call
        if "error" in certify_raw:
            return certify_raw

        ak_pem      = ak_pem_str.encode()
        certify_hex = certify_raw["certify_info"]
        sig_hex     = certify_raw["signature"]
        nonce_used  = certify_raw["nonce"]

        out = {}
        out["nonce"]    = nonce_used
        out["ak_name"]  = certify_raw["ak_name"]
        out["raw_response"] = certify_raw

        #verify signature
        out["signature_valid"] = CryptoUtils.verify_quote_signature(ak_pem, certify_hex, sig_hex)

        #parse certifyinfo
        try:
            att = TPMSAttestParser.parse(certify_hex)
            out["attested_data_parsed"] = att
            out["magic_valid"] = att.get("magic_valid", False)
            out["type_valid"] = (att.get("type") == TPM_ST_ATTEST_CERTIFY)
            out["nonce_matches"] = (att.get("nonce") == nonce_used)
        except Exception as e:
            out["parse_error"] = str(e)

        out["certify_ok"] = all([
            out.get("signature_valid", False),
            out.get("magic_valid", False),
            out.get("type_valid", False),
            out.get("nonce_matches", False),
        ])
        #save to db
        db_set_ak_certify_ok(device_id, out["certify_ok"])

        return out

    #http get, the result always contains status (None on connection errors)
    def get(self, device_url: str, path: str, keys: Optional[tuple] = None) -> dict:
        try:
            resp = requests.get(f"{device_url.rstrip('/')}{path}", timeout=self.timeout)
        except Exception as e:
            return {"status": None, "error": f"request failed: {e}"}

        result = {}
        result["status"] = resp.status_code
        result["text"] = resp.text
        result["content"] = resp.content

        try:
            result["json"] = resp.json()
        except ValueError:
            result["json"] = None

        if keys:
            result = {k: v for k, v in result.items() if k in keys + ("error",)}
        return result

    #specific endpoints
    def status(self, device_url: str) -> dict:
        return self.get(device_url, "/", ("status", "json"))

    def ek(self, device_url: str) -> dict:
        return self.get(device_url, "/ek", ("status", "text"))

    #raw der in "content", not json serializable
    def ek_cert(self, device_url: str) -> dict:
        return self.get(device_url, "/ek_cert")

    def ak(self, device_url: str) -> dict:
        return self.get(device_url, "/ak", ("status", "text"))

    def ak_name(self, device_url: str) -> dict:
        return self.get(device_url, "/ak_name", ("status", "text"))

    def srk(self, device_url: str) -> dict:
        return self.get(device_url, "/srk", ("status", "text"))

    def pcr(self, device_url: str, index: int = 0) -> dict:
        return self.get(device_url, f"/pcr?index={index}", ("status", "json"))

    # reboot_nonce: POST nonce (if nonce argument None, generate one)
    def reboot_nonce(self, device_url: str, device_id: str, nonce_hex: Optional[str] = None) -> dict:
        if nonce_hex is None:
            nonce_hex = secrets.token_bytes(32).hex()
        created_at = datetime.now(timezone.utc)
        try:
            resp = requests.post(f"{device_url.rstrip('/')}/reboot_nonce", json={"nonce": nonce_hex}, timeout=self.timeout)
        except Exception as e:
            return {"error": f"request failed: {e}"}

        #store nonce in db, only if the device accepted it
        stored = resp.status_code == 200
        if stored:
            db_store_reboot_nonce(device_id, nonce_hex, created_at)

        result = {
            "status": resp.status_code,
            "nonce_sent": nonce_hex,
            "stored_in_db": stored,
        }
        try:
            result["json"] = resp.json()
        except ValueError:
            result["text"] = resp.text
        return result

    def reboot(self, device_url: str) -> dict:
        return self.get(device_url, "/reboot", ("status", "text"))

    def trigger_ota(self, device_url: str) -> dict:
        return self.get(device_url, "/trigger_ota", ("status", "text"))

    def ak_certify(self, device_url: str, nonce: Optional[str] = None) -> dict:
        if nonce is None:
            nonce = secrets.token_bytes(32).hex()

        try:
            resp = requests.post(
                f"{device_url.rstrip('/')}/ak_certify",
                json={"nonce": nonce},
                timeout=self.timeout)
        except Exception as e:
            return {"error": f"request failed: {e}"}

        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}", "body": resp.text}

        try:
            rj = resp.json()
        except ValueError:
            return {"error": "invalid device response format", "body": resp.text}
        return {
            "nonce":        nonce,
            "certify_info": rj.get("certify_info", ""),
            "signature":    rj.get("signature", ""),
            "ak_name":      rj.get("ak_name", ""),
        }
