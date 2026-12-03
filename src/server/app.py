#!/usr/bin/env python3
#SPDX-FileCopyrightText: 2026 Fabian Bernhard
#SPDX-License-Identifier: GPL-3.0-or-later

from flask import Flask, request, jsonify, render_template
from pathlib import Path

from verifier import Verifier
from database import *

BASE_DIR = Path(__file__).resolve().parent
MFG_CA_PATH  = BASE_DIR / "secrets/OptigaEccMfrCA059.crt"
ROOT_CA_PATH = BASE_DIR / "secrets/OptigaEccRootCA2.crt"
DEFAULT_DEVICE_URL = "http://192.168.0.0"
HOST  = "127.0.0.1"
PORT  = 5000
DEBUG = False

def create_app(mfg_ca: Path, root_ca: Path, default_device_url: str = ""):
    app = Flask(__name__, template_folder="templates")
    verifier = Verifier()

    #returns (device_url, device_id), device_id is None if the device is not enrolled
    def resolve_device(payload):
        device_id  = payload.get("device_id") or request.args.get("device_id")
        device_url = payload.get("device_url") or request.args.get("device_url")
        if device_id:
            dev = db_get_device(device_id)
            if dev:
                return dev["device_url"], device_id
        return device_url or default_device_url, None

    #web ui
    @app.route("/")
    def index():
        return render_template("index.html", config_device_url=default_device_url)

    #device management
    @app.route("/api/devices", methods=["GET"])
    def api_devices_list():
        devs = db_get_all_devices()
        safe = {}
        for device_id, dev in devs.items():
            d = dict(dev)
            d.pop("ak_pub_pem", None)
            d["ek_cert_stored"] = bool(d.pop("ek_cert_hex", None))
            d["reboot_nonce_count"] = len(d.pop("reboot_nonces", []))
            safe[device_id] = d
        return jsonify(safe)

    @app.route("/api/devices/<device_id>", methods=["DELETE"])
    def api_device_delete(device_id):
        db_delete_device(device_id)
        return jsonify({"deleted": device_id})

    #provisioning
    @app.route("/api/provision/fetch_ak", methods=["POST"])
    def api_provision_fetch_ak():
        payload    = request.get_json(force=True)
        device_url = payload.get("device_url", "").strip()
        name       = payload.get("name", "").strip()

        if not device_url:
            return jsonify({"error": "device_url required"}), 400

        r = verifier.ak(device_url)
        if r.get("status") != 200 or not r.get("text"):
            return jsonify({"error": "failed to fetch AK", "detail": r}), 500

        try:
            device_id = db_add_device(device_url, r["text"].strip(), name)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

        return jsonify({"device_id": device_id, "ak_fetched": True})

    @app.route("/api/provision/fetch_ek_cert", methods=["POST"])
    def api_provision_fetch_ek_cert():
        payload   = request.get_json(force=True)
        device_id = payload.get("device_id")
        if not device_id:
            return jsonify({"error": "device_id required"}), 400
        dev = db_get_device(device_id)
        if not dev:
            return jsonify({"error": "device not found"}), 404

        r = verifier.ek_cert(dev["device_url"])
        content = r.get("content", b"")
        if r.get("status") != 200 or not content:
            return jsonify({"error": "failed to fetch EK cert", "detail": r}), 500

        db_set_ek_cert(device_id, content.hex())
        return jsonify({"device_id": device_id, "ek_cert_stored": True})

    @app.route("/api/provision/fetch_pcr0", methods=["POST"])
    def api_provision_fetch_pcr0():
        payload   = request.get_json(force=True)
        device_id = payload.get("device_id")
        if not device_id:
            return jsonify({"error": "device_id required"}), 400
        dev = db_get_device(device_id)
        if not dev:
            return jsonify({"error": "device not found"}), 404

        r = verifier.pcr(dev["device_url"], 0)
        pcr_val = (r.get("json") or {}).get("value")
        if r.get("status") != 200 or not pcr_val:
            return jsonify({"error": "failed to fetch PCR[0]", "detail": r}), 500

        db_set_expected_pcr_0(device_id, pcr_val)
        return jsonify({"device_id": device_id, "expected_pcr_0": pcr_val, "pcr0_stored": True})

    #verify quote
    @app.route("/api/verify", methods=["POST"])
    def api_verify():
        payload = request.get_json(force=True)
        device_url, device_id = resolve_device(payload)
        if not device_id:
            return jsonify({"error": "device_id required"}), 400

        return jsonify(verifier.attestation(device_url, device_id))

    #verify endorsement key
    #execute /get_ek and verify it against pre-saved mfr and root ca
    @app.route("/api/verify_ek", methods=["POST"])
    def api_verify_ek():
        payload = request.get_json(silent=True) or {}
        device_url, device_id = resolve_device(payload)

        if not device_id:
            return jsonify({"error": "device_id required"}), 400

        result = verifier.verify_ek(device_id, mfg_ca, root_ca)
        return jsonify(result)


    @app.route("/api/device/<path:action>", methods=["GET", "POST"])
    def api_device(action):
        payload = request.get_json(silent=True) or {}
        device_url, device_id = resolve_device(payload)

        if not device_url:
            return jsonify({"error": "device_url required"}), 400

        if action == "status":
            return jsonify(verifier.status(device_url))
        if action == "ek":
            return jsonify(verifier.ek(device_url))
        if action == "ek_cert":
            r = verifier.ek_cert(device_url)
            r["content_hex"] = r.pop("content", b"").hex()
            return jsonify(r)
        if action == "ak":
            return jsonify(verifier.ak(device_url))
        if action == "ak_name":
            return jsonify(verifier.ak_name(device_url))
        if action == "ak_certify":
            if not device_id:
                return jsonify({"error": "device_id required"}), 400
            return jsonify(verifier.verify_ak_certify(
                device_url, device_id, payload.get("nonce")))
        if action == "srk":
            return jsonify(verifier.srk(device_url))
        if action == "pcr":
            try:
                idx = int(request.args.get("index", payload.get("index", 0)))
            except ValueError:
                return jsonify({"error": "index must be an integer"}), 400
            return jsonify(verifier.pcr(device_url, idx))
        if action == "reboot_nonce":
            if not device_id:
                return jsonify({"error": "device_id required"}), 400
            return jsonify(verifier.reboot_nonce(
                device_url, device_id, payload.get("nonce")))
        if action == "reboot":
            return jsonify(verifier.reboot(device_url))
        if action == "trigger_ota":
            return jsonify(verifier.trigger_ota(device_url))

        return jsonify({"error": "unknown action"}), 400

    return app


def main():
    app = create_app(MFG_CA_PATH, ROOT_CA_PATH, DEFAULT_DEVICE_URL)

    app.run(host=HOST, port=PORT, debug=DEBUG)


if __name__ == "__main__":
    main()