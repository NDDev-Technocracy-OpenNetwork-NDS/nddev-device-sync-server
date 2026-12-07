"""Real isolated WebAuthn passkey registration and authentication acceptance."""
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import struct
import subprocess
import urllib.error
import urllib.request


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _cbor_head(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value < 0x100:
        return bytes([prefix | 24, value])
    if value < 0x10000:
        return bytes([prefix | 25]) + struct.pack(">H", value)
    if value < 0x100000000:
        return bytes([prefix | 26]) + struct.pack(">I", value)
    return bytes([prefix | 27]) + struct.pack(">Q", value)


def _cbor(value) -> bytes:
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, dict):
        items = list(value.items())
        return _cbor_head(5, len(items)) + b"".join(_cbor(k) + _cbor(v) for k, v in items)
    raise TypeError(f"unsupported CBOR type: {type(value)!r}")


def _generate_p256_key(key_path: Path):
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
        check=True,
        capture_output=True,
        timeout=10,
    )
    key_path.chmod(0o600)
    spki = subprocess.run(
        ["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout
    # SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed point 0x04 || X || Y.
    point = spki[-65:]
    assert len(point) == 65 and point[0] == 0x04, "unexpected P-256 public key encoding"
    return point[1:33], point[33:65]


def _sign_es256(key_path: Path, payload: bytes) -> bytes:
    return subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=payload,
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout


def _browser_session(http, origin: str, flow_id: str, expected_registration: bool):
    req = urllib.request.Request(f"{origin}/v2/auth/passkeys/browser?flow_id={flow_id}", method="GET")
    with http.open(req, timeout=5) as response:
        assert response.status == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert "script-src 'nonce-" in response.headers["Content-Security-Policy"]
        set_cookie = response.headers["Set-Cookie"]
        match_cookie = re.search(r"nds_passkey=([A-Za-z0-9_-]{43})", set_cookie)
        assert match_cookie is not None, f"missing passkey cookie in {set_cookie!r}"
        body = response.read(65537).decode("utf-8")
    match_settings = re.search(r"const settings=(\{[^;]+\});", body)
    assert match_settings is not None, "missing embedded passkey browser settings"
    settings = json.loads(match_settings.group(1))
    assert settings["id"] == flow_id and settings["registration"] is expected_registration
    return match_cookie.group(1), settings["csrf"]


def _browser_json(http, origin: str, path: str, cookie: str, csrf: str, body=None, origin_header=None):
    headers = {"Cookie": f"nds_passkey={cookie}", "X-NDS-CSRF": csrf}
    if origin_header is not None:
        headers["Origin"] = origin_header
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(origin + path, data=data, headers=headers, method="POST" if body is not None else "GET")
    try:
        response = http.open(req, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read(65537)
        assert response.headers["Cache-Control"] == "no-store"
        assert len(response.headers["X-Request-Id"]) == 32
        return response.status, json.loads(raw) if raw else None


def _credential_fields(stored_json: str):
    parsed = json.loads(stored_json)
    inner = parsed["cred"] if isinstance(parsed, dict) and "cred" in parsed else parsed
    return inner["counter"], inner["backup_eligible"], inner["backup_state"]


def check_passkeys(request, http, origin: str, owner: str, fresh_session: str, restart, directory: Path, sql):
    """Verify positive WebAuthn ES256 registration/authentication, BYTEA bindings, counter/backup updates, and rejections."""
    key_path = Path(directory) / "passkey-es256.pem"
    x_coord, y_coord = _generate_p256_key(key_path)
    cred_id = secrets.token_bytes(32)
    cred_id_b64 = _b64url(cred_id)
    cred_id_hex = cred_id.hex()
    cred_fingerprint = hashlib.sha256(cred_id).hexdigest()
    rp_id_hash = hashlib.sha256(b"localhost").digest()
    cose_key = _cbor({1: 2, 3: -7, -1: 1, -2: x_coord, -3: y_coord})

    try:
        # 1. Positive registration ceremony (UP|UV|BE|AT = 0x4d, sign_count = 1, backup_state = False).
        status, reg_flow = request("/v2/auth/passkeys/start", {"registration": True}, token=fresh_session)
        assert status == 200, (status, reg_flow)
        assert request("/v2/auth/passkeys/exchange", {"flow_id": reg_flow["flow_id"], "exchange_token": reg_flow["exchange_token"]})[0] == 202
        reg_cookie, reg_csrf = _browser_session(http, origin, reg_flow["flow_id"], True)
        status, reg_options = _browser_json(http, origin, f"/v2/auth/passkeys/options?flow_id={reg_flow['flow_id']}", reg_cookie, reg_csrf)
        assert status == 200 and reg_options["publicKey"]["rp"]["id"] == "localhost", (status, reg_options)
        reg_client_data = json.dumps({
            "type": "webauthn.create",
            "challenge": reg_options["publicKey"]["challenge"],
            "origin": origin,
            "crossOrigin": False,
        }).encode("utf-8")
        reg_auth_data = (
            rp_id_hash
            + bytes([0x4D])
            + struct.pack(">I", 1)
            + (b"\x00" * 16)
            + struct.pack(">H", len(cred_id))
            + cred_id
            + cose_key
        )
        attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": reg_auth_data})
        reg_payload = {
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "response": {
                "attestationObject": _b64url(attestation),
                "clientDataJSON": _b64url(reg_client_data),
            },
            "extensions": {},
        }
        status, verified = _browser_json(
            http,
            origin,
            f"/v2/auth/passkeys/verify?flow_id={reg_flow['flow_id']}",
            reg_cookie,
            reg_csrf,
            body=reg_payload,
            origin_header=origin,
        )
        assert status == 200 and verified == {"status": "verified"}, (status, verified)
        # Replaying registration verify must be rejected.
        assert _browser_json(
            http,
            origin,
            f"/v2/auth/passkeys/verify?flow_id={reg_flow['flow_id']}",
            reg_cookie,
            reg_csrf,
            body=reg_payload,
            origin_header=origin,
        )[0] == 401
        status, exchanged = request(
            "/v2/auth/passkeys/exchange",
            {"flow_id": reg_flow["flow_id"], "exchange_token": reg_flow["exchange_token"]},
        )
        assert status == 200 and exchanged == {"status": "registered", "retry_after_seconds": 0}, (status, exchanged)

        # Verify exact BYTEA binding and initial Passkey JSON in PostgreSQL.
        assert sql("SELECT count(*) FROM nds_passkeys").stdout.strip() == "1"
        stored_hex = sql("SELECT encode(credential_id, 'hex') FROM nds_passkeys").stdout.strip()
        assert stored_hex == cred_id_hex, (stored_hex, cred_id_hex)
        initial_json = sql(f"SELECT credential::text FROM nds_passkeys WHERE credential_id=decode('{cred_id_hex}','hex')").stdout.strip()
        assert _credential_fields(initial_json) == (1, True, False), initial_json
        status, methods = request("/v2/auth/methods")
        assert status == 200 and methods["passkey"] == "available", (status, methods)
        status, listed = request("/v2/auth/passkeys", token=fresh_session)
        assert status == 200 and [item["id"] for item in listed["passkeys"]] == [cred_fingerprint], (status, listed)

        # 2. Positive authentication ceremony (UP|UV|BE|BS = 0x1d, sign_count = 2, backup_state = True).
        def build_assertion(challenge: str, sign_count: int, flags: int = 0x1D, tamper_sig: bool = False):
            client_data = json.dumps({
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": origin,
                "crossOrigin": False,
            }).encode("utf-8")
            auth_data = rp_id_hash + bytes([flags]) + struct.pack(">I", sign_count)
            sig = bytearray(_sign_es256(key_path, auth_data + hashlib.sha256(client_data).digest()))
            if tamper_sig:
                sig[-1] ^= 0xFF
            return {
                "id": cred_id_b64,
                "rawId": cred_id_b64,
                "type": "public-key",
                "response": {
                    "authenticatorData": _b64url(auth_data),
                    "clientDataJSON": _b64url(client_data),
                    "signature": _b64url(bytes(sig)),
                    "userHandle": None,
                },
                "extensions": {},
            }

        status, auth_flow = request("/v2/auth/passkeys/start", {"registration": False, "email": owner})
        assert status == 200, (status, auth_flow)
        auth_cookie, auth_csrf = _browser_session(http, origin, auth_flow["flow_id"], False)
        status, auth_options = _browser_json(http, origin, f"/v2/auth/passkeys/options?flow_id={auth_flow['flow_id']}", auth_cookie, auth_csrf)
        assert status == 200, (status, auth_options)
        allowed_ids = [item["id"] for item in auth_options["publicKey"]["allowCredentials"]]
        assert cred_id_b64 in allowed_ids, allowed_ids
        auth_payload = build_assertion(auth_options["publicKey"]["challenge"], sign_count=2, flags=0x1D)
        status, verified = _browser_json(
            http,
            origin,
            f"/v2/auth/passkeys/verify?flow_id={auth_flow['flow_id']}",
            auth_cookie,
            auth_csrf,
            body=auth_payload,
            origin_header=origin,
        )
        assert status == 200 and verified == {"status": "verified"}, (status, verified)
        # Replaying authentication verify must be rejected.
        assert _browser_json(
            http,
            origin,
            f"/v2/auth/passkeys/verify?flow_id={auth_flow['flow_id']}",
            auth_cookie,
            auth_csrf,
            body=auth_payload,
            origin_header=origin,
        )[0] == 401
        status, issued = request(
            "/v2/auth/passkeys/exchange",
            {"flow_id": auth_flow["flow_id"], "exchange_token": auth_flow["exchange_token"]},
        )
        assert status == 200 and issued["session"]["auth_method"] == "passkey" and issued["session_token"], (status, issued)
        passkey_token = issued["session_token"]

        # Verify updated Passkey JSON (counter 1->2, backup_state False->True) and BYTEA session linkage in PostgreSQL.
        updated_json = sql(f"SELECT credential::text FROM nds_passkeys WHERE credential_id=decode('{cred_id_hex}','hex')").stdout.strip()
        assert updated_json != initial_json
        assert _credential_fields(updated_json) == (2, True, True), updated_json
        session_row = sql("SELECT auth_method, encode(passkey_credential_id, 'hex') FROM nds_sessions WHERE auth_method='passkey'").stdout.strip()
        assert session_row == f"passkey|{cred_id_hex}", session_row
        assert request("/v2/session", token=passkey_token)[0] == 200

        # Persist across server restart.
        restart()
        assert request("/v2/session", token=passkey_token)[0] == 200
        restarted_json = sql(f"SELECT credential::text FROM nds_passkeys WHERE credential_id=decode('{cred_id_hex}','hex')").stdout.strip()
        assert _credential_fields(restarted_json) == (2, True, True), restarted_json

        # 3. Negative checks: tampered signature, stale counter (clone detection), and wrong Origin header.
        for case, sign_count, tamper_sig, bad_origin in [
            ("tampered_signature", 3, True, False),
            ("stale_counter", 2, False, False),
            ("wrong_origin", 3, False, True),
        ]:
            status, neg_flow = request("/v2/auth/passkeys/start", {"registration": False, "email": owner})
            assert status == 200, (case, status, neg_flow)
            neg_cookie, neg_csrf = _browser_session(http, origin, neg_flow["flow_id"], False)
            status, neg_options = _browser_json(http, origin, f"/v2/auth/passkeys/options?flow_id={neg_flow['flow_id']}", neg_cookie, neg_csrf)
            assert status == 200, (case, status, neg_options)
            neg_payload = build_assertion(neg_options["publicKey"]["challenge"], sign_count=sign_count, flags=0x1D, tamper_sig=tamper_sig)
            verify_origin = "https://evil.example.invalid" if bad_origin else origin
            status, _ = _browser_json(
                http,
                origin,
                f"/v2/auth/passkeys/verify?flow_id={neg_flow['flow_id']}",
                neg_cookie,
                neg_csrf,
                body=neg_payload,
                origin_header=verify_origin,
            )
            assert status == 401, (case, "expected 401 on verify", status)
            if not bad_origin:
                assert _browser_json(
                    http,
                    origin,
                    f"/v2/auth/passkeys/verify?flow_id={neg_flow['flow_id']}",
                    neg_cookie,
                    neg_csrf,
                    body=neg_payload,
                    origin_header=origin,
                )[0] == 401, (case, "expected 401 on verify replay")
                assert request(
                    "/v2/auth/passkeys/exchange",
                    {"flow_id": neg_flow["flow_id"], "exchange_token": neg_flow["exchange_token"]},
                )[0] == 401, (case, "expected terminal 401 on exchange")
            after_neg_json = sql(f"SELECT credential::text FROM nds_passkeys WHERE credential_id=decode('{cred_id_hex}','hex')").stdout.strip()
            assert _credential_fields(after_neg_json) == (2, True, True), (case, after_neg_json)

        # 4. Revocation and cascade session invalidation.
        status, revoked = request(f"/v2/auth/passkeys/{cred_fingerprint}", method="DELETE", token=fresh_session)
        assert status == 200 and revoked == {"current_session_revoked": False, "passkey_available": False}, (status, revoked)
        assert sql("SELECT count(*) FROM nds_passkeys").stdout.strip() == "0"
        assert request("/v2/session", token=passkey_token)[0] == 401
        assert request("/v2/auth/methods")[1]["passkey"] == "unavailable"
        sql("DELETE FROM nds_auth_limits;")
        print("Passkey WebAuthn acceptance passed: real ES256 registration and authentication on PostgreSQL 19, binary BYTEA credential bindings, counter (1->2) and backup-state (false->true) persistence across restart, tampered-signature/stale-counter/replay/origin rejection, and cascade revocation.")
        return [passkey_token]
    finally:
        key_path.unlink(missing_ok=True)
