#!/usr/bin/env python3
#SPDX-FileCopyrightText: 2026 Fabian Bernhard
#SPDX-License-Identifier: GPL-3.0-or-later

import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key

DB_FILE = Path(__file__).resolve().parent / "db.json"

def _load() -> dict:
    if DB_FILE.exists():
        return json.loads(DB_FILE.read_text())
    return {"devices": {}}


def _save(db: dict):
    DB_FILE.write_text(json.dumps(db, indent=2))


#first 16 bytes of hash, fingerprint to identify device (primary key)
def _ak_fingerprint(ak_pem: str) -> str:
    pub = load_pem_public_key(ak_pem.encode())
    raw = pub.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    )
    return hashlib.sha256(raw).hexdigest()[:16]

def db_add_device(device_url: str, ak_pem: str, name: str = "") -> str:
    db = _load()
    device_id = _ak_fingerprint(ak_pem)
    if device_id not in db["devices"]:
        db["devices"][device_id] = {
            "name":                 name or f"Device {device_id[:8]}",
            "device_url":           device_url,
            "ak_pub_pem":           ak_pem,
            "ak_fingerprint":       device_id,
            "ek_cert_hex":          None,
            "ek_chain_valid":       None,
            "ak_certify_ok":        None,
            "expected_pcr_0":       None,
            "reboot_nonces":        [],
            "last_verified_reboot": None,
            "trusted":              None,
            "enrolled_at":          datetime.now(timezone.utc).isoformat(),
            "last_attested":        None,
            "last_attested_version": None,
        }
        _save(db)
    return device_id


def db_get_device(device_id: str) -> dict | None:
    return _load()["devices"].get(device_id)

def db_get_all_devices() -> dict:
    return _load().get("devices", {})

def db_delete_device(device_id: str):
    db = _load()
    db["devices"].pop(device_id, None)
    _save(db)

def db_update_device(device_id: str, **kwargs):
    db = _load()
    if device_id in db["devices"]:
        db["devices"][device_id].update(kwargs)
        _save(db)

#provisioning

#ek cert
def db_set_ek_cert(device_id: str, ek_cert_hex: str):
    db_update_device(device_id, ek_cert_hex=ek_cert_hex)

def db_get_ek_cert(device_id: str) -> bytes | None:
    dev = db_get_device(device_id)
    if dev and dev.get("ek_cert_hex"):
        return bytes.fromhex(dev["ek_cert_hex"])
    return None

def db_set_ek_chain_valid(device_id: str, valid: bool):
    db_update_device(device_id, ek_chain_valid=valid)

def db_set_ak_certify_ok(device_id: str, ok: bool):
    db_update_device(device_id, ak_certify_ok=ok)

#pcr0
def db_set_expected_pcr_0(device_id: str, pcr_hex: str):
    db_update_device(device_id, expected_pcr_0=pcr_hex)


def db_get_expected_pcr_0(device_id: str) -> str | None:
    dev = db_get_device(device_id)
    return dev.get("expected_pcr_0") if dev else None

#ak
def db_get_ak(device_id: str) -> str | None:
    dev = db_get_device(device_id)
    return dev.get("ak_pub_pem") if dev else None

#trust status
def db_set_trusted(device_id: str, trusted: bool):
    db_update_device(
        device_id,
        trusted=trusted,
        last_attested=datetime.now(timezone.utc).isoformat()
    )

def db_set_last_attested_version(device_id: str, version: str):
    db_update_device(device_id, last_attested_version=version)

#nonce reboot
def db_set_last_verified_reboot(device_id: str, timestamp: str):
    db_update_device(device_id, last_verified_reboot=timestamp)

#reboot nonces list
def db_store_reboot_nonce(device_id: str, nonce_hex: str, created_at: datetime):
    db = _load()
    if device_id in db["devices"]:
        db["devices"][device_id]["reboot_nonces"].append({
            "nonce":     nonce_hex,
            "timestamp": created_at.isoformat()
        })
        _save(db)

def db_get_latest_reboot_nonce(device_id: str) -> dict | None:
    dev = db_get_device(device_id)
    if not dev:
        return None
    nonces = dev.get("reboot_nonces", [])
    return nonces[-1] if nonces else None