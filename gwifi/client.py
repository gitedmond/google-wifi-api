"""REST + gRPC client for Google Wifi / Nest Wifi via Foyer API v2."""

from __future__ import annotations

import datetime
import re
import time
from typing import Any
from urllib.parse import quote

import grpc
import requests

from .auth import (
    DEFAULT_OAUTH_SERVICE,
    FALLBACK_OAUTH_SERVICE,
    TOKEN_REFRESH_MARGIN,
    GoogleWifiApiError,
    GoogleWifiAuthError,
    GoogleWifiForbiddenError,
    GoogleWifiRateLimitError,
    mint_access_token,
)
from .proto_wire import encode_field_string

FOYER_HOST = "googlehomefoyer-pa.googleapis.com"
BASE_URL = f"https://{FOYER_HOST}/v2"
REBOOT_GRPC_METHOD = (
    "/google.wirelessaccess.accesspoints.v2.UtilityService/RebootGroupWhenUpdateReady"
)
_SENSITIVE_KEY_RE = re.compile(r"(psk|password|passwd|secret|token|email|kek)", re.IGNORECASE)


def encode_protobuf_string(field_number: int, value: str) -> bytes:
    """Encode a single UTF-8 string field in protobuf wire format."""
    return encode_field_string(field_number, value, emit_empty=True)


def redact_sensitive(obj: Any) -> Any:
    """Recursively redact sensitive fields (PSK, passwords, tokens, emails)."""
    if isinstance(obj, dict):
        return {
            key: ("<REDACTED>" if _SENSITIVE_KEY_RE.search(str(key)) else redact_sensitive(val))
            for key, val in obj.items()
        }
    if isinstance(obj, list):
        return [redact_sensitive(item) for item in obj]
    return obj


class GoogleWifiClient:
    """Client wrapper for https://googlehomefoyer-pa.googleapis.com/v2."""

    def __init__(
        self,
        email: str,
        master_token: str,
        android_id: str,
        *,
        oauth_service: str = DEFAULT_OAUTH_SERVICE,
        session: requests.Session | None = None,
        dry_run: bool = False,
        timeout: int = 30,
        base_url: str = BASE_URL,
    ) -> None:
        self._email = email
        self._master_token = master_token
        self._android_id = android_id
        self._oauth_service = oauth_service
        self._session = session or requests.Session()
        self.dry_run = dry_run
        self._timeout = timeout
        self._base_url = base_url.rstrip("/")
        self._api_token: str | None = None
        self._api_token_expiry: float = 0.0
        self._scoped_tokens: dict[str, tuple[str, float]] = {}

    def ensure_token(self, force_refresh: bool = False, service: str | None = None) -> str:
        """Return a cached access token or mint a fresh one (optionally for an alternate scope)."""
        target_service = service or self._oauth_service
        if target_service == self._oauth_service:
            if (
                not force_refresh
                and self._api_token
                and self._api_token_expiry - TOKEN_REFRESH_MARGIN > time.time()
            ):
                return self._api_token
            token, expiry = mint_access_token(
                self._email,
                self._master_token,
                self._android_id,
                service=self._oauth_service,
            )
            self._api_token = token
            self._api_token_expiry = expiry
            return token

        cached = self._scoped_tokens.get(target_service)
        if cached and not force_refresh and cached[1] - TOKEN_REFRESH_MARGIN > time.time():
            return cached[0]
        token, expiry = mint_access_token(
            self._email,
            self._master_token,
            self._android_id,
            service=target_service,
        )
        self._scoped_tokens[target_service] = (token, expiry)
        return token

    @staticmethod
    def _check_status(status: int) -> None:
        if status == 401:
            raise GoogleWifiAuthError(f"Foyer authorization failed (HTTP {status})", status=status)
        if status == 403:
            raise GoogleWifiForbiddenError(f"Foyer request forbidden (HTTP {status})", status=status)
        if status == 429:
            raise GoogleWifiRateLimitError(
                f"Foyer rate limited the request (HTTP {status})", status=status
            )
        if status >= 400:
            raise GoogleWifiApiError(f"Foyer API returned HTTP {status}", status=status)

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        is_write: bool = False,
        _retry: bool = True,
    ) -> dict[str, Any]:
        verb = method.upper()
        url = f"{self._base_url}/{path.lstrip('/')}"
        query: dict[str, Any] = {"prettyPrint": "false"}
        if params:
            query.update(params)

        if self.dry_run and is_write:
            return {
                "dry_run": True,
                "method": verb,
                "url": url.replace("%3Cgroup_id%3E", "<group_id>"),
                "params": query,
                "body": json_body,
            }

        token = self.ensure_token(force_refresh=False)
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json; charset=utf-8",
        }
        kwargs: dict[str, Any] = {
            "headers": headers,
            "params": query,
            "timeout": self._timeout,
        }
        if json_body is not None:
            kwargs["json"] = json_body

        resp = self._session.request(verb, url, **kwargs)
        if resp.status_code == 401 and _retry:
            self.ensure_token(force_refresh=True)
            return self._request(
                verb,
                path,
                json_body=json_body,
                params=params,
                is_write=is_write,
                _retry=False,
            )

        self._check_status(resp.status_code)
        if not resp.text:
            return {}
        try:
            data = resp.json()
        except ValueError as exc:
            raise GoogleWifiApiError(f"Invalid JSON from Foyer API: {exc}") from exc
        if not isinstance(data, dict):
            return {"data": data}
        return data

    # --- Read methods ---

    def get_groups(self) -> dict[str, Any]:
        return self._request("GET", "groups")

    def get_status(self, group_id: str) -> dict[str, Any]:
        return self._request("GET", f"groups/{quote(group_id, safe='')}/status")

    def get_stations(self, group_id: str) -> dict[str, Any]:
        return self._request("GET", f"groups/{quote(group_id, safe='')}/stations")

    def get_realtime_metrics(self, group_id: str) -> dict[str, Any]:
        return self._request("GET", f"groups/{quote(group_id, safe='')}/realtimeMetrics")

    def get_mesh_config(self, group_id: str) -> dict[str, Any]:
        return self._request("GET", f"groups/{quote(group_id, safe='')}/meshConfiguration")

    def get_backhaul(self, group_id: str) -> dict[str, Any]:
        return self._request("GET", f"groups/{quote(group_id, safe='')}/backhaulOfChildNodes")

    def check_operation(self, operation_id: str) -> dict[str, Any]:
        return self._request("GET", f"operations/{quote(operation_id, safe='')}")

    def wait_operation(
        self,
        operation_id: str,
        *,
        poll_interval: float = 5.0,
        max_polls: int = 24,
    ) -> dict[str, Any]:
        last: dict[str, Any] = {}
        for attempt in range(max_polls):
            last = self.check_operation(operation_id)
            state = last.get("operationState")
            if state == "DONE":
                return last
            if state in {"FAILED", "ERROR", "CANCELLED"}:
                raise GoogleWifiApiError(f"Operation {operation_id} ended with state {state}")
            if attempt < max_polls - 1 and poll_interval > 0:
                time.sleep(poll_interval)
        raise TimeoutError(f"Timed out waiting for operation {operation_id}")

    def get_station_macs(
        self,
        group_id: str,
        station_ids: list[str],
        *,
        poll_interval: float = 5.0,
        max_polls: int = 24,
    ) -> list[dict[str, Any]]:
        if not station_ids:
            return []
        start = self._request(
            "POST",
            f"groups/{quote(group_id, safe='')}/stations/operations/sensitiveInfo",
            json_body={"stationIds": station_ids},
        )
        op_id = (start.get("operation") or {}).get("operationId")
        if not op_id:
            raise GoogleWifiApiError("sensitiveInfo did not return an operationId")
        self.wait_operation(op_id, poll_interval=poll_interval, max_polls=max_polls)
        result = self._request("GET", f"operations/{quote(op_id, safe='')}/sensitiveInfo")
        return result.get("stationSensitiveInfos", [])

    # --- Speed & mesh tests ---

    def run_wan_speedtest(
        self,
        group_id: str,
        *,
        poll_interval: float = 5.0,
        max_polls: int = 24,
    ) -> dict[str, Any]:
        start = self._request(
            "POST",
            f"groups/{quote(group_id, safe='')}/wanSpeedTest",
            json_body={},
        )
        op_id = (start.get("operation") or {}).get("operationId")
        if not op_id:
            raise GoogleWifiApiError("wanSpeedTest did not return an operationId")
        self.wait_operation(op_id, poll_interval=poll_interval, max_polls=max_polls)
        results = self._request(
            "GET",
            f"groups/{quote(group_id, safe='')}/speedTestResults",
            params={"maxResultCount": 1},
        )
        items = results.get("speedTestResults", [])
        return items[0] if items else results

    def run_mesh_speedtest(
        self,
        ap_id: str,
        group_id: str,
        *,
        poll_interval: float = 5.0,
        max_polls: int = 24,
    ) -> dict[str, Any]:
        start = self._request(
            "POST",
            f"accesspoints/{quote(ap_id, safe='')}/meshSpeedTest",
            json_body={},
        )
        op_id = (start.get("operation") or {}).get("operationId")
        if op_id:
            self.wait_operation(op_id, poll_interval=poll_interval, max_polls=max_polls)
        return self._request("GET", f"groups/{quote(group_id, safe='')}/meshSpeedTestResults")

    # --- Control / write methods ---

    def grpc_unary(
        self,
        method: str,
        payload: bytes,
        *,
        is_write: bool = True,
        summary: dict[str, Any] | None = None,
        oauth_scope: str | None = None,
        metadata: list[tuple[str, str | bytes]] | None = None,
        _retry: bool = True,
        _tried_fallback_service: bool = False,
    ) -> bytes | dict[str, Any]:
        """Execute a raw unary gRPC call against googlehomefoyer-pa.googleapis.com:443."""
        if self.dry_run:
            out: dict[str, Any] = {
                "dry_run": True,
                "transport": "grpc",
                "host": f"{FOYER_HOST}:443",
                "method": method,
                "payload_hex": payload.hex(),
                "request": summary or {},
            }
            if oauth_scope:
                out["oauth_scope"] = oauth_scope
            return out

        token = self.ensure_token(force_refresh=False, service=oauth_scope)
        creds = grpc.access_token_call_credentials(token)
        ssl_creds = grpc.ssl_channel_credentials()
        composite = grpc.composite_channel_credentials(ssl_creds, creds)
        channel = grpc.secure_channel(f"{FOYER_HOST}:443", composite)
        try:
            call = channel.unary_unary(
                method,
                request_serializer=lambda x: x,
                response_deserializer=lambda x: x,
            )
            if metadata:
                return call(payload, timeout=self._timeout, metadata=metadata)
            return call(payload, timeout=self._timeout)
        except grpc.RpcError as exc:
            code = exc.code()
            if code == grpc.StatusCode.UNAUTHENTICATED:
                if _retry:
                    self.ensure_token(force_refresh=True, service=oauth_scope)
                    return self.grpc_unary(
                        method,
                        payload,
                        is_write=is_write,
                        summary=summary,
                        oauth_scope=oauth_scope,
                        metadata=metadata,
                        _retry=False,
                        _tried_fallback_service=_tried_fallback_service,
                    )
                if (
                    oauth_scope is None
                    and not _tried_fallback_service
                    and self._oauth_service == DEFAULT_OAUTH_SERVICE
                ):
                    self._oauth_service = FALLBACK_OAUTH_SERVICE
                    self.ensure_token(force_refresh=True)
                    return self.grpc_unary(
                        method,
                        payload,
                        is_write=is_write,
                        summary=summary,
                        oauth_scope=oauth_scope,
                        metadata=metadata,
                        _retry=False,
                        _tried_fallback_service=True,
                    )
                raise GoogleWifiAuthError(
                    f"gRPC authentication failed ({code}): {exc.details()}"
                ) from exc
            if code == grpc.StatusCode.PERMISSION_DENIED:
                raise GoogleWifiForbiddenError(
                    f"gRPC permission denied ({code}): {exc.details()}"
                ) from exc
            if code == grpc.StatusCode.RESOURCE_EXHAUSTED:
                raise GoogleWifiRateLimitError(
                    f"gRPC rate limited ({code}): {exc.details()}"
                ) from exc
            raise GoogleWifiApiError(f"gRPC error ({code}): {exc.details()}") from exc
        finally:
            channel.close()

    def _grpc_reboot_group(self, group_id: str) -> dict[str, Any]:
        payload = encode_protobuf_string(1, group_id)
        raw_resp = self.grpc_unary(
            REBOOT_GRPC_METHOD,
            payload,
            is_write=True,
            summary={"group_id": group_id},
        )
        if isinstance(raw_resp, dict):
            return raw_resp
        return {
            "transport": "grpc",
            "method": REBOOT_GRPC_METHOD,
            "accepted": True,
            "response_hex": raw_resp.hex() if raw_resp else "",
        }

    def reboot_group(self, group_id: str, *, use_grpc_fallback: bool = True) -> dict[str, Any]:
        if self.dry_run:
            return self._request(
                "POST",
                f"groups/{quote(group_id, safe='')}/reboot",
                json_body={},
                is_write=True,
            )
        try:
            return self._request(
                "POST",
                f"groups/{quote(group_id, safe='')}/reboot",
                json_body={},
                is_write=True,
            )
        except GoogleWifiAuthError:
            raise
        except Exception:
            if not use_grpc_fallback:
                raise
            return self._grpc_reboot_group(group_id)

    def reboot_ap(self, ap_id: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"accesspoints/{quote(ap_id, safe='')}/reboot",
            json_body={},
            is_write=True,
        )

    def set_station_blocking(
        self, group_id: str, station_id: str, blocked: bool
    ) -> dict[str, Any]:
        return self._request(
            "PUT",
            f"groups/{quote(group_id, safe='')}/stationBlocking",
            json_body={"blocked": str(bool(blocked)).lower(), "stationId": station_id},
            is_write=True,
        )

    def prioritize_station(
        self, group_id: str, station_id: str, duration_hours: int = 1
    ) -> dict[str, Any]:
        clamped = max(1, min(6, int(duration_hours)))
        end_time = (
            datetime.datetime.now().astimezone() + datetime.timedelta(hours=clamped)
        ).replace(microsecond=0).isoformat()
        return self._request(
            "PUT",
            f"groups/{quote(group_id, safe='')}/prioritizedStation",
            json_body={"stationId": station_id, "prioritizationEndTime": end_time},
            is_write=True,
        )

    def clear_prioritization(self, group_id: str) -> dict[str, Any]:
        return self._request(
            "DELETE",
            f"groups/{quote(group_id, safe='')}/prioritizedStation",
            json_body={},
            is_write=True,
        )

    def set_ap_lighting(
        self, ap_id: str, intensity: int, automatic: bool = False
    ) -> dict[str, Any]:
        clamped = max(0, min(100, int(intensity)))
        return self._request(
            "PUT",
            f"accesspoints/{quote(ap_id, safe='')}/lighting",
            json_body={"automatic": bool(automatic), "intensity": clamped},
            is_write=True,
        )
