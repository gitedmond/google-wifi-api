"""Minimal pure-Python Proto3 wire encoder/decoder for Foyer gRPC messages."""

from __future__ import annotations

from typing import Any


def encode_varint(value: int) -> bytes:
    """Encode a non-negative integer as a protobuf base-128 varint."""
    if value < 0:
        raise ValueError(f"Negative varint not supported: {value}")
    out = bytearray()
    while value > 0x7F:
        out.append(0x80 | (value & 0x7F))
        value >>= 7
    out.append(value)
    return bytes(out)


def encode_field_varint(field_num: int, value: int, *, emit_default: bool = False) -> bytes:
    """Encode a varint field (int32/int64/enum). Proto3 omits 0 unless emit_default=True."""
    if field_num <= 0:
        raise ValueError("field_num must be positive")
    if value == 0 and not emit_default:
        return b""
    tag = (field_num << 3) | 0
    return encode_varint(tag) + encode_varint(value)


def encode_field_bool(field_num: int, value: bool, *, emit_default: bool = False) -> bytes:
    """Encode a boolean field (wire type 0)."""
    return encode_field_varint(field_num, 1 if value else 0, emit_default=emit_default)


def encode_field_bytes(field_num: int, value: bytes, *, emit_empty: bool = False) -> bytes:
    """Encode a length-delimited bytes or embedded message field (wire type 2)."""
    if field_num <= 0:
        raise ValueError("field_num must be positive")
    if not value and not emit_empty:
        return b""
    tag = (field_num << 3) | 2
    return encode_varint(tag) + encode_varint(len(value)) + value


def encode_field_string(field_num: int, value: str, *, emit_empty: bool = False) -> bytes:
    """Encode a UTF-8 string field (wire type 2)."""
    if not value and not emit_empty:
        return b""
    return encode_field_bytes(field_num, value.encode("utf-8"), emit_empty=emit_empty)


def encode_repeated_string(field_num: int, values: list[str]) -> bytes:
    """Encode a repeated string field preserving element order."""
    out = bytearray()
    for item in values:
        out.extend(encode_field_bytes(field_num, item.encode("utf-8"), emit_empty=True))
    return bytes(out)


def encode_bool_value(value: bool) -> bytes:
    """Encode google.protobuf.BoolValue (#1 bool value)."""
    return encode_field_bool(1, bool(value))


def encode_field_mask(paths: list[str]) -> bytes:
    """Encode google.protobuf.FieldMask (#1 repeated string paths)."""
    return encode_repeated_string(1, paths)


def encode_timestamp(seconds: int, nanos: int = 0) -> bytes:
    """Encode google.protobuf.Timestamp (#1 int64 seconds, #2 int32 nanos)."""
    if seconds < 0 or nanos < 0:
        raise ValueError("Timestamp seconds and nanos must be non-negative")
    return encode_field_varint(1, int(seconds)) + encode_field_varint(2, int(nanos))


def _decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("Truncated varint in protobuf payload")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 70:
            raise ValueError("Varint too large in protobuf payload")


def decode_fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    """Decode raw protobuf wire bytes into (field_number, wire_type, value) tuples."""
    fields: list[tuple[int, int, int | bytes]] = []
    offset = 0
    length = len(data)
    while offset < length:
        tag, offset = _decode_varint(data, offset)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("Invalid field number 0 in protobuf payload")
        if wire_type == 0:
            val, offset = _decode_varint(data, offset)
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:
            end = offset + 8
            if end > length:
                raise ValueError("Truncated 64-bit field in protobuf payload")
            fields.append((field_num, wire_type, data[offset:end]))
            offset = end
        elif wire_type == 2:
            size, offset = _decode_varint(data, offset)
            end = offset + size
            if end > length:
                raise ValueError("Truncated length-delimited field in protobuf payload")
            fields.append((field_num, wire_type, data[offset:end]))
            offset = end
        elif wire_type == 5:
            end = offset + 4
            if end > length:
                raise ValueError("Truncated 32-bit field in protobuf payload")
            fields.append((field_num, wire_type, data[offset:end]))
            offset = end
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire_type}")
    return fields


def decode_operation(op_bytes: bytes) -> dict[str, Any]:
    """Decode Foyer Operation message (bvvh: #1 string operation_id, #2 enum state)."""
    op_id = ""
    state_code = 0
    for fnum, wtype, val in decode_fields(op_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            op_id = val.decode("utf-8", errors="replace")
        elif fnum == 2 and wtype == 0 and isinstance(val, int):
            state_code = val
    return {"operation_id": op_id, "operation_state_code": state_code}


def parse_operation_wrapper(resp_bytes: bytes, op_field: int = 1) -> dict[str, Any]:
    """Parse a response wrapping an Operation submessage at field `op_field`."""
    op_info: dict[str, Any] = {"operation_id": "", "operation_state_code": 0}
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == op_field and wtype == 2 and isinstance(val, bytes):
            op_info = decode_operation(val)
            break
    return {**op_info, "raw_hex": resp_bytes.hex()}


def parse_lan_addresses_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse UpdateLanAddresses response (bvui oneof: #1 error bvug, #4 operation bvvh)."""
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            err_code = 0
            for ef, ew, ev in decode_fields(val):
                if ef == 2 and ew == 0 and isinstance(ev, int):
                    err_code = ev
            return {
                "ok": False,
                "error_code": err_code,
                "raw_hex": resp_bytes.hex(),
            }
        if fnum == 4 and wtype == 2 and isinstance(val, bytes):
            op_info = decode_operation(val)
            return {
                "ok": True,
                **op_info,
                "raw_hex": resp_bytes.hex(),
            }
    return {"ok": True, "operation_id": "", "operation_state_code": 0, "raw_hex": resp_bytes.hex()}


def decode_timestamp(ts_bytes: bytes) -> dict[str, int]:
    """Decode google.protobuf.Timestamp (#1 int64 seconds, #2 int32 nanos)."""
    seconds = 0
    nanos = 0
    for fnum, wtype, val in decode_fields(ts_bytes):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            seconds = val
        elif fnum == 2 and wtype == 0 and isinstance(val, int):
            nanos = val
    return {"seconds": seconds, "nanos": nanos}


def parse_psks_response(resp_bytes: bytes, *, redact: bool = True) -> dict[str, Any]:
    """Parse GetPsks response (bvto: #1 primary_psk, #2 guest_psk, #3 status_code)."""
    primary = ""
    guest = ""
    status_code = 0
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            primary = val.decode("utf-8", errors="replace")
        elif fnum == 2 and wtype == 2 and isinstance(val, bytes):
            guest = val.decode("utf-8", errors="replace")
        elif fnum == 3 and wtype == 0 and isinstance(val, int):
            status_code = val
    return {
        "primary_psk": "<REDACTED>" if (redact and primary) else primary,
        "guest_psk": "<REDACTED>" if (redact and guest) else guest,
        "has_primary_psk": bool(primary),
        "has_guest_psk": bool(guest),
        "status_code": status_code,
        "redacted": bool(redact),
    }


def parse_station_set_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse CreateStationSet response (bvwa: #1 bvvt {#1 id, #2 name, #3 repeated bvvu{#1 station_id}})."""
    set_id = ""
    name = ""
    members: list[str] = []
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            for sf, sw, sv in decode_fields(val):
                if sf == 1 and sw == 2 and isinstance(sv, bytes):
                    set_id = sv.decode("utf-8", errors="replace")
                elif sf == 2 and sw == 2 and isinstance(sv, bytes):
                    name = sv.decode("utf-8", errors="replace")
                elif sf == 3 and sw == 2 and isinstance(sv, bytes):
                    for mf, mw, mv in decode_fields(sv):
                        if mf == 1 and mw == 2 and isinstance(mv, bytes):
                            members.append(mv.decode("utf-8", errors="replace"))
    return {
        "id": set_id,
        "name": name,
        "station_ids": members,
        "raw_hex": resp_bytes.hex(),
    }


def parse_wifiblaster_results_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse GetWifiblasterSpeedTestResults response (bvsp: #1 repeated bvsv)."""
    results: list[dict[str, Any]] = []
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            ts: dict[str, int] = {"seconds": 0, "nanos": 0}
            ap_id = ""
            station_id = ""
            throughput_bps = 0
            for rf, rw, rv in decode_fields(val):
                if rf == 1 and rw == 2 and isinstance(rv, bytes):
                    ts = decode_timestamp(rv)
                elif rf == 2 and rw == 2 and isinstance(rv, bytes):
                    ap_id = rv.decode("utf-8", errors="replace")
                elif rf == 3 and rw == 2 and isinstance(rv, bytes):
                    station_id = rv.decode("utf-8", errors="replace")
                elif rf == 4 and rw == 0 and isinstance(rv, int):
                    throughput_bps = rv
            results.append(
                {
                    "timestamp": ts,
                    "ap_id": ap_id,
                    "station_id": station_id,
                    "throughput_bps": throughput_bps,
                    "throughput_mbps": round(throughput_bps / 1_000_000, 2) if throughput_bps else 0.0,
                }
            )
    return {"results": results, "count": len(results)}


def parse_ap_software_status_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse GetApSoftwareStatus response (bvxa: #1 bool update_available)."""
    update_ready = False
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            update_ready = bool(val)
    return {"update_ready": update_ready, "raw_hex": resp_bytes.hex()}


def _decode_duration(dur_bytes: bytes) -> dict[str, int]:
    seconds = 0
    nanos = 0
    for fnum, wtype, val in decode_fields(dur_bytes):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            seconds = val
        elif fnum == 2 and wtype == 0 and isinstance(val, int):
            nanos = val
    return {"seconds": seconds, "nanos": nanos}


def parse_group_ota_status_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse FrontendGroupsService/GetGroupOTAStatus response (bakc)."""
    status_names = {
        0: "UNKNOWN",
        1: "NOT_REQUIRED",
        2: "UPDATE_READY",
        3: "UPDATING",
    }
    status_code = 0
    title = ""
    eta: dict[str, int] | None = None
    subtitle = ""
    poll_interval: dict[str, int] | None = None
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            status_code = val
        elif fnum == 2 and wtype == 2 and isinstance(val, bytes):
            title = val.decode("utf-8", errors="replace")
        elif fnum == 3 and wtype == 2 and isinstance(val, bytes):
            eta = _decode_duration(val)
        elif fnum == 4 and wtype == 2 and isinstance(val, bytes):
            subtitle = val.decode("utf-8", errors="replace")
        elif fnum == 5 and wtype == 2 and isinstance(val, bytes):
            poll_interval = _decode_duration(val)
    return {
        "status_code": status_code,
        "status": status_names.get(status_code, f"STATUS_{status_code}"),
        "title": title,
        "subtitle": subtitle,
        "eta": eta,
        "poll_interval": poll_interval,
    }


def _decode_usage_bucket(bucket_bytes: bytes, *, include_series: bool = False) -> dict[str, Any]:
    tx_bytes = 0
    rx_bytes = 0
    series: list[dict[str, Any]] = []
    for fnum, wtype, val in decode_fields(bucket_bytes):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            tx_bytes = val
        elif fnum == 2 and wtype == 0 and isinstance(val, int):
            rx_bytes = val
        elif include_series and fnum == 3 and wtype == 2 and isinstance(val, bytes):
            ts: dict[str, int] = {"seconds": 0, "nanos": 0}
            pt_tx = 0
            pt_rx = 0
            for pf, pw, pv in decode_fields(val):
                if pf == 1 and pw == 2 and isinstance(pv, bytes):
                    ts = decode_timestamp(pv)
                elif pf == 2 and pw == 0 and isinstance(pv, int):
                    pt_tx = pv
                elif pf == 3 and pw == 0 and isinstance(pv, int):
                    pt_rx = pv
            series.append({"timestamp_s": ts["seconds"], "tx_bytes": pt_tx, "rx_bytes": pt_rx})
    out: dict[str, Any] = {
        "tx_bytes": tx_bytes,
        "rx_bytes": rx_bytes,
        "tx_gb": round(tx_bytes / 1_000_000_000, 3),
        "rx_gb": round(rx_bytes / 1_000_000_000, 3),
        "total_gb": round((tx_bytes + rx_bytes) / 1_000_000_000, 3),
    }
    if include_series:
        out["points"] = series
    return out


def _decode_speed_series(entries: list[bytes]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in entries:
        ts_s = 0
        speed_bps = 0
        for fnum, wtype, val in decode_fields(raw):
            if fnum == 1 and wtype == 2 and isinstance(val, bytes):
                ts_s = decode_timestamp(val)["seconds"]
            elif fnum == 3 and wtype == 0 and isinstance(val, int):
                speed_bps = val
        out.append(
            {
                "timestamp_s": ts_s,
                "speed_bps": speed_bps,
                "speed_mbps": round(speed_bps / 1_000_000, 2) if speed_bps else 0.0,
            }
        )
    return out


def parse_historical_usage_response(
    resp_bytes: bytes,
    *,
    include_series: bool = False,
) -> dict[str, Any]:
    """Parse FrontendMetricsService/GetHistoricalUsageMetrics response (bakg)."""
    buckets: dict[str, dict[str, Any]] = {}
    speed_raw: dict[str, list[bytes]] = {"day": [], "week": [], "month": []}
    field_map = {1: "day", 2: "week", 3: "month"}
    speed_map = {4: "day", 5: "week", 6: "month"}
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum in field_map and wtype == 2 and isinstance(val, bytes):
            buckets[field_map[fnum]] = _decode_usage_bucket(val, include_series=include_series)
        elif fnum in speed_map and wtype == 2 and isinstance(val, bytes):
            speed_raw[speed_map[fnum]].append(val)
    result: dict[str, Any] = {"usage": buckets}
    if include_series:
        result["speed_samples"] = {k: _decode_speed_series(v) for k, v in speed_raw.items()}
    return result


def parse_station_historical_usage_response(
    resp_bytes: bytes,
    *,
    include_series: bool = False,
) -> dict[str, Any]:
    """Parse FrontendMetricsService/GetStationHistoricalUsageMetrics response (baki)."""
    field_map = {1: "day", 2: "week", 3: "month"}
    stations: dict[str, dict[str, Any]] = {}
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            station_id = ""
            entry_buckets: dict[str, dict[str, Any]] = {}
            for mf, mw, mv in decode_fields(val):
                if mf == 1 and mw == 2 and isinstance(mv, bytes):
                    station_id = mv.decode("utf-8", errors="replace")
                elif mf == 2 and mw == 2 and isinstance(mv, bytes):
                    for bf, bw, bv in decode_fields(mv):
                        if bf in field_map and bw == 2 and isinstance(bv, bytes):
                            entry_buckets[field_map[bf]] = _decode_usage_bucket(
                                bv, include_series=include_series
                            )
            if station_id:
                stations[station_id] = entry_buckets
    return {"stations": stations, "count": len(stations)}


def parse_list_current_pauses_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse FrontendSchedulingService/ListCurrentPauses response (baks)."""
    reason_names = {0: "UNSPECIFIED", 1: "MANUAL", 2: "SCHEDULE", 3: "MANUAL_AND_SCHEDULE"}
    pauses: dict[str, dict[str, Any]] = {}
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            station_id = ""
            reason_code = 0
            for mf, mw, mv in decode_fields(val):
                if mf == 1 and mw == 2 and isinstance(mv, bytes):
                    station_id = mv.decode("utf-8", errors="replace")
                elif mf == 2 and mw == 2 and isinstance(mv, bytes):
                    for rf, rw, rv in decode_fields(mv):
                        if rf == 1 and rw == 0 and isinstance(rv, int):
                            reason_code = rv
            if station_id:
                pauses[station_id] = {
                    "reason_code": reason_code,
                    "reason": reason_names.get(reason_code, f"REASON_{reason_code}"),
                }
    return {"pauses": pauses, "count": len(pauses)}


def parse_mesh_speedtest_results_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse InsightsService/GetMeshSpeedTestResults response (bvsj)."""
    results: list[dict[str, Any]] = []
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            ts_s = 0
            client_ap_id = ""
            receive_bps = 0
            for rf, rw, rv in decode_fields(val):
                if rf == 1 and rw == 2 and isinstance(rv, bytes):
                    ts_s = decode_timestamp(rv)["seconds"]
                elif rf == 2 and rw == 2 and isinstance(rv, bytes):
                    client_ap_id = rv.decode("utf-8", errors="replace")
                elif rf == 4 and rw == 0 and isinstance(rv, int):
                    receive_bps = rv
            results.append(
                {
                    "timestamp_s": ts_s,
                    "client_ap_id": client_ap_id,
                    "receive_bps": receive_bps,
                    "receive_mbps": round(receive_bps / 1_000_000, 2) if receive_bps else 0.0,
                }
            )
    return {"results": results, "count": len(results)}


def parse_ppn_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse NetworkSettingsService/GetPpn response (bvtm)."""
    enabled = False
    rules: list[dict[str, Any]] = []
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            enabled = bool(val)
        elif fnum == 3 and wtype == 2 and isinstance(val, bytes):
            station_id = ""
            excluded = False
            for rf, rw, rv in decode_fields(val):
                if rf == 1 and rw == 2 and isinstance(rv, bytes):
                    station_id = rv.decode("utf-8", errors="replace")
                elif rf == 2 and rw == 0 and isinstance(rv, int):
                    excluded = bool(rv)
            rules.append({"station_id": station_id, "excluded": excluded})
    return {"enabled": enabled, "station_rules": rules}


def parse_mesh_send_commands_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse MeshInteractionService/SendCommands response (bryz)."""
    responses: list[dict[str, Any]] = []
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            for cf, cw, cv in decode_fields(val):
                if cf == 1 and cw == 2 and isinstance(cv, bytes):
                    entry: dict[str, Any] = {}
                    for ef, ew, ev in decode_fields(cv):
                        if ef == 2 and ew == 2 and isinstance(ev, bytes):
                            err_code = 0
                            err_msg = ""
                            for ff, fw, fv in decode_fields(ev):
                                if ff == 1 and fw == 0 and isinstance(fv, int):
                                    err_code = fv
                                elif ff == 2 and fw == 2 and isinstance(fv, bytes):
                                    err_msg = fv.decode("utf-8", errors="replace")
                            entry["error"] = {"code": err_code, "message": err_msg}
                        elif ef == 3 and ew == 2 and isinstance(ev, bytes):
                            type_url = ""
                            b64_payload = ""
                            raw_bytes_hex = ""
                            for ff, fw, fv in decode_fields(ev):
                                if ff == 1 and fw == 2 and isinstance(fv, bytes):
                                    type_url = fv.decode("utf-8", errors="replace")
                                elif ff == 2 and fw == 2 and isinstance(fv, bytes):
                                    b64_payload = fv.decode("utf-8", errors="replace")
                                elif ff == 5 and fw == 2 and isinstance(fv, bytes):
                                    raw_bytes_hex = fv.hex()
                            entry["result"] = {
                                "command_type": type_url,
                                "payload_base64": b64_payload,
                                "any_hex": raw_bytes_hex,
                            }
                    responses.append(entry)
    return {"responses": responses, "count": len(responses)}


def encode_get_user_preferences_request(structure_id: str, selector: int) -> bytes:
    """Encode UsersService/GetUserPreferences request (bcbx).

    Verified from achn.java & bcbx.java:
      #1 string structure_id
      #2 repeated enum bcla (selector)
      #3 message bawf (#1 string structure_id)
    """
    return (
        encode_field_string(1, structure_id)
        + encode_field_varint(2, int(selector))
        + encode_field_bytes(3, encode_field_string(1, structure_id))
    )


def encode_preference_value(
    *,
    enabled: bool | None = None,
    int_value: int | None = None,
    str_value: str | None = None,
) -> bytes:
    """Encode UsersService preference value (bclm).

    Verified from bclm.java, b.java:bW, and achk.java:459:
      #1 enum ToggleState (1 = ON / ENABLED, 2 = OFF / DISABLED)
      #2 int32 value
      #3 string value
    """
    if enabled is not None:
        return encode_field_varint(1, 1 if enabled else 2)
    if int_value is not None:
        return encode_field_varint(2, int(int_value), emit_default=True)
    if str_value is not None:
        return encode_field_string(3, str(str_value), emit_empty=True)
    raise ValueError("One of enabled, int_value, or str_value must be provided.")


def encode_set_user_preferences_request(
    structure_id: str,
    selector: int,
    updates: list[dict[str, Any]],
) -> bytes:
    """Encode UsersService/SetUserPreferences request (bcch).

    Verified from achk.java:240-272, bcch.java, bcll.java, bcli.java:
      #1 string structure_id
      #2 repeated message bcll (#1 message bcli, #2 message bclm)
      #4 enum bcla (selector)
      #5 message bawf (#1 string structure_id)
    """
    out = bytearray()
    out.extend(encode_field_string(1, structure_id))
    for upd in updates:
        raw_bcli = upd.get("raw_bcli")
        if isinstance(raw_bcli, (bytes, bytearray)) and raw_bcli:
            bcli_bytes = bytes(raw_bcli)
        elif upd.get("bcli_hex"):
            bcli_bytes = bytes.fromhex(str(upd["bcli_hex"]))
        else:
            category_id = int(upd["category_id"])
            bcli_bytes = encode_field_varint(2, category_id)
        bclm_bytes = encode_preference_value(
            enabled=upd.get("enabled"),
            int_value=upd.get("int_value"),
            str_value=upd.get("str_value"),
        )
        bcll_bytes = encode_field_bytes(1, bcli_bytes) + encode_field_bytes(2, bclm_bytes)
        out.extend(encode_field_bytes(2, bcll_bytes))
    out.extend(encode_field_varint(4, int(selector)))
    out.extend(encode_field_bytes(5, encode_field_string(1, structure_id)))
    return bytes(out)


def _decode_bcli(raw: bytes) -> dict[str, Any]:
    category_id = 0
    for fnum, wtype, val in decode_fields(raw):
        if fnum == 2 and wtype == 0 and isinstance(val, int):
            category_id = val
    return {"category_id": category_id, "bcli_hex": raw.hex()}


def _decode_bclm(raw: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"value_type": "none", "enabled": None, "int_value": None, "str_value": None}
    for fnum, wtype, val in decode_fields(raw):
        if fnum == 1 and wtype == 0 and isinstance(val, int):
            out["value_type"] = "toggle"
            out["toggle_enum"] = val
            out["enabled"] = True if val == 1 else (False if val == 2 else None)
        elif fnum == 2 and wtype == 0 and isinstance(val, int):
            out["value_type"] = "int"
            out["int_value"] = val
        elif fnum == 3 and wtype == 2 and isinstance(val, bytes):
            out["value_type"] = "str"
            out["str_value"] = val.decode("utf-8", errors="replace")
    return out


def _decode_bclk_node(raw: bytes, flat_items: list[dict[str, Any]]) -> dict[str, Any]:
    node: dict[str, Any] = {
        "category_id": 0,
        "bcli_hex": "",
        "title": "",
        "description": "",
        "control_type": 0,
        "value_type": "none",
        "enabled": None,
        "int_value": None,
        "str_value": None,
        "children": [],
    }
    for fnum, wtype, val in decode_fields(raw):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            info = _decode_bcli(val)
            node["category_id"] = info["category_id"]
            node["bcli_hex"] = info["bcli_hex"]
        elif fnum == 2 and wtype == 2 and isinstance(val, bytes):
            vinfo = _decode_bclm(val)
            node["value_type"] = vinfo["value_type"]
            node["enabled"] = vinfo["enabled"]
            node["int_value"] = vinfo["int_value"]
            node["str_value"] = vinfo["str_value"]
            if "toggle_enum" in vinfo:
                node["toggle_enum"] = vinfo["toggle_enum"]
        elif fnum == 3 and wtype == 2 and isinstance(val, bytes):
            node["title"] = val.decode("utf-8", errors="replace")
        elif fnum == 4 and wtype == 2 and isinstance(val, bytes):
            try:
                txt = val.decode("utf-8")
                if txt and all(ch.isprintable() or ch in "\n\r\t" for ch in txt):
                    node["description"] = txt
            except UnicodeDecodeError:
                pass
        elif fnum == 6 and wtype == 2 and isinstance(val, bytes):
            node["children"].append(_decode_bclk_node(val, flat_items))
        elif fnum == 7 and wtype == 0 and isinstance(val, int):
            node["control_type"] = val

    if node["value_type"] != "none" and node["category_id"]:
        flat_items.append(
            {
                "category_id": node["category_id"],
                "title": node["title"],
                "description": node["description"],
                "control_type": node["control_type"],
                "value_type": node["value_type"],
                "enabled": node["enabled"],
                "int_value": node["int_value"],
                "str_value": node["str_value"],
                "bcli_hex": node["bcli_hex"],
            }
        )
    return node


def parse_user_preferences_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse UsersService/GetUserPreferences response (bcby)."""
    roots: list[dict[str, Any]] = []
    flat_items: list[dict[str, Any]] = []
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            roots.append(_decode_bclk_node(val, flat_items))
    return {"roots": roots, "items": flat_items, "count": len(flat_items)}


def parse_set_user_preferences_response(resp_bytes: bytes) -> dict[str, Any]:
    """Parse UsersService/SetUserPreferences response (bcci)."""
    roots: list[dict[str, Any]] = []
    flat_items: list[dict[str, Any]] = []
    error_message = ""
    status_code = 0
    for fnum, wtype, val in decode_fields(resp_bytes):
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            roots.append(_decode_bclk_node(val, flat_items))
        elif fnum == 2 and wtype == 2 and isinstance(val, bytes):
            for sf, sw, sv in decode_fields(val):
                if sf == 4 and sw == 2 and isinstance(sv, bytes):
                    error_message = sv.decode("utf-8", errors="replace")
                elif sf == 5 and sw == 0 and isinstance(sv, int):
                    status_code = sv
    return {
        "ok": not error_message,
        "roots": roots,
        "items": flat_items,
        "status_code": status_code,
        "error_message": error_message,
    }
