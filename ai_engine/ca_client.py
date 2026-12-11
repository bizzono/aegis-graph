"""CA-Gated mTLS Client & Authenticated AES-256-GCM Layer Unwrapper for Aegis-Graph.

Enforces the Zero-Local-Secrets security boundary:
- Offline attempts (no CA URL or missing client certs) fail immediately with AegisCryptoDenialError.
- Runtime-scoped certs (`role=runtime`) are rejected by the CA server with HTTP 403 SCOPE_VIOLATION.
- Revoked certs are rejected live via CRL/OCSP with HTTP 403 CERT_REVOKED.
- Only valid `role=auditor` certificates over mTLS can unwrap Layers 0/1/2/3 for AI recovery.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import socket
import time
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from urllib3.exceptions import NotOpenSSLWarning

    warnings.filterwarnings("ignore", category=NotOpenSSLWarning)
except Exception:
    pass

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AegisCryptoDenialError(RuntimeError):
    """Raised whenever offline or unauthorized topology unwrapping is attempted."""

    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass
class UnwrappedBundleSession:
    audit_session_id: str
    auditor_cn: str
    auditor_serial: str
    issued_at: str
    bundle_id: str
    source_language: str
    original_wasm_sha256: str
    bundle_sha256: str
    manifest: Dict[str, Any]
    functions: Dict[str, Dict[str, Any]]
    edges: Dict[str, Dict[str, Any]]
    signatures: Dict[str, Dict[str, Any]]


def _rust_compat_os_arch() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        os_name = "macos"
    else:
        os_name = sys_name

    mach = platform.machine().lower()
    arch_map = {
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "amd64": "x86_64",
        "x86_64": "x86_64",
    }
    arch_name = arch_map.get(mach, mach)
    return f"{os_name}-{arch_name}"


def compute_host_attestation(bundle: Dict[str, Any], bundle_sha256: str) -> Dict[str, Any]:
    hostname = os.environ.get("AEGIS_HOST_OVERRIDE") or socket.gethostname()
    os_arch = _rust_compat_os_arch()
    explicit_fp = os.environ.get("AEGIS_HOST_FINGERPRINT", "").strip()
    if explicit_fp:
        host_fp = explicit_fp
    else:
        host_fp = hashlib.sha256(
            f"aegis-host-v1:{hostname}:{os_arch}".encode("utf-8")
        ).hexdigest()

    return {
        "bundle_id": bundle["bundle_id"],
        "bundle_sha256": bundle_sha256,
        "original_wasm_sha256": bundle["original_wasm_sha256"],
        "host_fingerprint": host_fp,
        "hostname": hostname,
        "os_arch": os_arch,
        "timestamp_unix": int(time.time()),
    }


def aad_for(bundle_id: str, layer: str, item_id: str) -> bytes:
    return f"aegis:v1:{bundle_id}:{layer}:{item_id}".encode("utf-8")


def decrypt_aes_gcm_json(dek_bytes: bytes, blob: Dict[str, str], aad: bytes) -> Dict[str, Any]:
    nonce = base64.b64decode(blob["nonce_b64"])
    ct = base64.b64decode(blob["ciphertext_b64"])
    aesgcm = AESGCM(dek_bytes)
    pt = aesgcm.decrypt(nonce, ct, aad)
    return json.loads(pt.decode("utf-8"))


def verify_zero_local_secrets_offline(bundle: Dict[str, Any]) -> None:
    """Confirms the bundle contains zero plaintext DEKs and refuses offline recovery."""
    fn_count = len(bundle.get("encrypted_functions", []))
    cj_count = sum(
        1
        for f in bundle.get("encrypted_functions", [])
        if f.get("execution_locality") == "enclave_only"
    )
    edge_count = len(bundle.get("encrypted_edges", []))
    sig_count = len(bundle.get("encrypted_signatures", []))
    for entry in bundle.get("encrypted_functions", []):
        if entry.get("execution_locality") == "enclave_only":
            continue
        wrapped = entry.get("wrapped_dek") or {}
        if not wrapped.get("wrapped_key_b64") or not wrapped.get("scheme"):
            raise AegisCryptoDenialError(
                "MALFORMED_BUNDLE",
                "Encrypted function entry missing asymmetric wrapped_dek envelope",
            )
    raise AegisCryptoDenialError(
        "AEGIS_DENIED_OFFLINE",
        f"Cryptographic denial: bundle '{bundle.get('bundle_id')}' contains ZERO local decryption keys "
        f"({fn_count} functions [{cj_count} Enclave-Only Crown Jewels with 0 bytes on disk], "
        f"{edge_count} call edges, {sig_count} signatures are AES-256-GCM encrypted "
        f"with ephemeral DEKs envelope-wrapped under CA fingerprint "
        f"{bundle.get('ca_cert_fingerprint_sha256', '')[:16]}...). "
        f"Offline static analysis or decompilation is mathematically impossible without an authorized "
        f"role=auditor mTLS session to the CA server.",
    )


def request_auditor_topology_unwrap(
    bundle_path: Path,
    ca_url: Optional[str],
    ca_cert_path: Optional[Path],
    client_cert_path: Optional[Path],
    client_key_path: Optional[Path],
    offline: bool = False,
) -> UnwrappedBundleSession:
    raw_bytes = bundle_path.read_bytes()
    bundle_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    bundle = json.loads(raw_bytes.decode("utf-8"))

    if offline or not ca_url or not ca_cert_path or not client_cert_path or not client_key_path:
        verify_zero_local_secrets_offline(bundle)

    for p, label in [
        (ca_cert_path, "CA certificate"),
        (client_cert_path, "auditor client certificate"),
        (client_key_path, "auditor client private key"),
    ]:
        if not p.exists():
            raise AegisCryptoDenialError(
                "MISSING_CREDENTIAL",
                f"Required {label} not found at '{p}'; cannot establish mTLS CA audit session.",
            )

    bundle_id = bundle["bundle_id"]
    items: List[Dict[str, Any]] = []

    m = bundle["encrypted_manifest"]
    m_label = f"manifest:{m['manifest_id']}"
    items.append(
        {
            "label": m_label,
            "wrapped_dek": m["wrapped_dek"],
            "aad_b64": base64.b64encode(aad_for(bundle_id, "manifest", m["manifest_id"])).decode(
                "ascii"
            ),
        }
    )

    for f in bundle["encrypted_functions"]:
        if f.get("execution_locality") == "enclave_only" or not f.get("wrapped_dek"):
            # Crown-Jewel Enclave-Only stubs live in the CA enclave vault and are merged by the CA for role=auditor.
            continue
        fid = f["opaque_fn_id"]
        items.append(
            {
                "label": f"fn:{fid}",
                "wrapped_dek": f["wrapped_dek"],
                "aad_b64": base64.b64encode(aad_for(bundle_id, "fn", fid)).decode("ascii"),
            }
        )

    for e in bundle["encrypted_edges"]:
        eid = e["edge_id"]
        items.append(
            {
                "label": f"edge:{eid}",
                "wrapped_dek": e["wrapped_dek"],
                "aad_b64": base64.b64encode(aad_for(bundle_id, "edge", eid)).decode("ascii"),
            }
        )

    for s in bundle["encrypted_signatures"]:
        sid = s["sig_id"]
        items.append(
            {
                "label": f"sig:{sid}",
                "wrapped_dek": s["wrapped_dek"],
                "aad_b64": base64.b64encode(aad_for(bundle_id, "sig", sid)).decode("ascii"),
            }
        )

    payload = {
        "attestation": compute_host_attestation(bundle, bundle_sha256),
        "bundle_id": bundle_id,
        "items": items,
    }

    endpoint = f"{ca_url.rstrip('/')}/v1/audit/unwrap-topology"
    try:
        resp = requests.post(
            endpoint,
            json=payload,
            cert=(str(client_cert_path), str(client_key_path)),
            verify=str(ca_cert_path),
            timeout=20,
        )
    except requests.exceptions.SSLError as exc:
        raise AegisCryptoDenialError(
            "MTLS_HANDSHAKE_DENIED",
            f"mTLS handshake rejected by CA server ({endpoint}): {exc}",
        ) from exc
    except requests.exceptions.RequestException as exc:
        raise AegisCryptoDenialError(
            "CA_UNREACHABLE",
            f"Cannot reach CA server at {endpoint}; zero local keys available offline: {exc}",
        ) from exc

    if resp.status_code != 200:
        try:
            err_json = resp.json()
            code = err_json.get("error_code", f"HTTP_{resp.status_code}")
            msg = err_json.get("message", resp.text)
        except Exception:
            code = f"HTTP_{resp.status_code}"
            msg = resp.text
        raise AegisCryptoDenialError(code, f"CA Policy Engine denied topology unwrap: {msg}")

    data = resp.json()
    unwrapped_deks: Dict[str, str] = data["unwrapped_deks"]
    enclave_crown_jewels: List[Dict[str, Any]] = data.get("enclave_crown_jewels", [])
    enclave_map = {item["opaque_fn_id"]: item for item in enclave_crown_jewels}

    # Decrypt Layers 0, 1, 2, 3 in memory (merging CA Enclave Crown Jewels) and discard DEKs immediately.
    try:
        manifest_dek = base64.b64decode(unwrapped_deks[m_label])
        manifest = decrypt_aes_gcm_json(
            manifest_dek, m["ciphertext"], aad_for(bundle_id, "manifest", m["manifest_id"])
        )

        functions: Dict[str, Dict[str, Any]] = {}
        for f in bundle["encrypted_functions"]:
            fid = f["opaque_fn_id"]
            if f.get("execution_locality") == "enclave_only" or not f.get("ciphertext"):
                cj = enclave_map.get(fid)
                if not cj:
                    raise AegisCryptoDenialError(
                        "MISSING_ENCLAVE_VAULT",
                        f"CA auditor response missing Enclave-Only Crown Jewel '{fid}'",
                    )
                dek = base64.b64decode(cj["dek_b64"])
                dec = decrypt_aes_gcm_json(dek, cj["ciphertext"], aad_for(bundle_id, "fn", fid))
                dec["execution_locality"] = "enclave_only"
                functions[fid] = dec
            else:
                dek = base64.b64decode(unwrapped_deks[f"fn:{fid}"])
                dec = decrypt_aes_gcm_json(dek, f["ciphertext"], aad_for(bundle_id, "fn", fid))
                dec["execution_locality"] = "client_leased"
                functions[fid] = dec

        edges: Dict[str, Dict[str, Any]] = {}
        for e in bundle["encrypted_edges"]:
            eid = e["edge_id"]
            dek = base64.b64decode(unwrapped_deks[f"edge:{eid}"])
            edges[eid] = decrypt_aes_gcm_json(
                dek, e["ciphertext"], aad_for(bundle_id, "edge", eid)
            )

        signatures: Dict[str, Dict[str, Any]] = {}
        for s in bundle["encrypted_signatures"]:
            sid = s["sig_id"]
            dek = base64.b64decode(unwrapped_deks[f"sig:{sid}"])
            signatures[sid] = decrypt_aes_gcm_json(
                dek, s["ciphertext"], aad_for(bundle_id, "sig", sid)
            )
    finally:
        # Clear DEK references immediately after authenticated decryption completes.
        unwrapped_deks.clear()
        for cj in enclave_crown_jewels:
            cj["dek_b64"] = ""

    return UnwrappedBundleSession(
        audit_session_id=data["audit_session_id"],
        auditor_cn=data["auditor_cn"],
        auditor_serial=data["auditor_serial"],
        issued_at=data["issued_at"],
        bundle_id=bundle_id,
        source_language=bundle.get("source_language", "wasm"),
        original_wasm_sha256=bundle["original_wasm_sha256"],
        bundle_sha256=bundle_sha256,
        manifest=manifest,
        functions=functions,
        edges=edges,
        signatures=signatures,
    )
