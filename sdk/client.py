from __future__ import annotations

import uuid
from typing import Any, Dict, Optional

from sdk.assertion.builder import build_assertion, build_auth_h_doc
from sdk.crypto.hash_engine import rebuild_signed_hash
from sdk.hardware.protocol import DeviceProtocolError, raise_for_error_response
from sdk.hardware.usb_bridge import DeviceNotConnected, USBSerialBridge, USBTimeoutError
from sdk.types import DEFAULT_ATTESTATION, DeviceAuthResponse, isoformat_z, utc_now


class HumanLinkClient:
    def __init__(
        self,
        transport: str = "usb",
        port: str | None = None,
        baud: int = 115200,
        bridge: Optional[USBSerialBridge] = None,
        attestation: Optional[Dict[str, Any]] = None,
    ):
        if transport != "usb":
            raise ValueError("Only USB transport is supported in v1")
        self.transport = transport
        self.bridge = bridge or USBSerialBridge(port=port, baud=baud)
        self.attestation = dict(DEFAULT_ATTESTATION if attestation is None else attestation)

    def connect(self) -> None:
        self.bridge.connect()

    def get_device_status(self) -> Dict[str, Any]:
        self.bridge.send_json({"cmd": "status"})
        message = self.bridge.read_json()
        raise_for_error_response(message)
        return message

    def wait_for_ready(self, timeout_seconds: int = 5) -> Dict[str, Any]:
        message = self.bridge.read_json(timeout_seconds=timeout_seconds)
        if message.get("event") != "ready":
            raise DeviceProtocolError("device did not emit ready event")
        return message

    def get_device_identity(self, timeout_seconds: int = 5) -> Dict[str, Any]:
        try:
            ready = self.wait_for_ready(timeout_seconds=timeout_seconds)
            if "device_did" in ready:
                return ready
        except (USBTimeoutError, DeviceProtocolError):
            pass
        status = self.get_device_status()
        if "device_did" in status:
            return status
        return {"device_did": self.get_device_did()}

    def get_device_did(self) -> str:
        self.bridge.send_json({"cmd": "getDID"})
        message = self.bridge.read_json()
        raise_for_error_response(message)
        if "device_did" in message:
            return str(message["device_did"])
        if "pubkey" in message:
            import base64
            from sdk.identity.did_resolver import did_from_pubkey

            return did_from_pubkey(base64.b64decode(message["pubkey"]))
        raise DeviceProtocolError("device DID not present in response")

    def request_auth(self, challenge: Dict[str, Any], timeout_seconds: int = 30) -> Dict[str, Any]:
        assertion_id = f"urn:uuid:{uuid.uuid4()}"
        created = isoformat_z(utc_now())
        auth_h_doc = build_auth_h_doc(
            challenge=challenge,
            device_did=challenge["requiredIssuerDID"],
            attestation=self.attestation,
            assertion_id=assertion_id,
            created=created,
        )
        request = {
            "cmd": "auth",
            "h_doc": auth_h_doc.hex(),
            "nonce": challenge["nonce"],
            "display": {
                "title": challenge["display"]["title"],
                "risk": challenge["display"]["risk"],
            },
        }
        self.bridge.send_json(request)
        message = self.bridge.read_json(timeout_seconds=timeout_seconds)
        raise_for_error_response(message)

        response = DeviceAuthResponse(
            protocol=str(message.get("protocol", "0.3")),
            matched_id=int(message["matched_id"]),
            score=int(message["score"]),
            sensor_serial=str(message["sensor_serial"]),
            nonce=str(message["nonce"]),
            signed_hash=str(message["signed_hash"]),
            signature=str(message["sig"]),
            pubkey=str(message["pubkey"]),
        )

        if response.nonce != challenge["nonce"]:
            exc = DeviceProtocolError("device nonce echo mismatch")
            exc.auth_response = dict(message)
            raise exc

        assertion = build_assertion(
            challenge=challenge,
            response=response,
            attestation=self.attestation,
            assertion_id=assertion_id,
            created=created,
        )
        if assertion["proof"]["signedHash"] != response.signed_hash:
            exc = DeviceProtocolError("device signed_hash mismatch")
            exc.auth_response = dict(message)
            rebuilt_signed_hash = rebuild_signed_hash(
                matched_id=response.matched_id,
                score=response.score,
                sensor_serial=bytes.fromhex(response.sensor_serial),
                nonce=bytes.fromhex(response.nonce),
                h_doc=auth_h_doc,
            )
            exc.debug_signed_hash = {
                "device_signed_hash": response.signed_hash,
                "pc_signed_hash": rebuilt_signed_hash.hex(),
                "nonce": response.nonce,
                "sensor_serial": response.sensor_serial,
                "matched_id": response.matched_id,
                "score": response.score,
                "h_doc": auth_h_doc.hex(),
                "public_key": response.pubkey,
            }
            raise exc
        return assertion


__all__ = [
    "HumanLinkClient",
    "DeviceNotConnected",
    "USBTimeoutError",
    "DeviceProtocolError",
]
