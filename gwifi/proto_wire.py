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
