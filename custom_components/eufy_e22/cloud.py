"""Cloud control of eufy Life lights, as the Eufy Life app does it.

The light keeps an outbound TLS link to the eufy cloud. The app sends commands to
that link over MQTT. This module does the same:

1. Log in with the eufy account (email and password).
2. Exchange an ECDH key with the light service and encrypt the API calls.
3. List the lights of the account and read the effect catalogue.
4. Connect to the MQTT broker with the client certificate of the account.
5. Publish commands and read the state reports of the light.

The frame format and the payload tags come from the eufy Life app and from two
public projects that tested it on real lights:
`m4ary/eufylife-api-hacs` and `mega-yfue/eufy-sdk`.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import platform
import secrets
import ssl
import tempfile
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .const import (
    CLIENT_ID,
    CLIENT_SECRET,
    LIGHT_API_BASE_URL,
    LOGIN_BASE_URLS,
    MODEL_E22,
    USER_AGENT_VERSION,
)

_LOGGER = logging.getLogger(__name__)

# Key that the app ships to encrypt the ECDH key exchange.
LIGHT_PRESET_KEY = "444b380e56f3ffad8aeb4c76494c15f9"

# Command ids of the light family. The low byte is the frame subtype.
CMD_GET_STATE = 0x0200
CMD_SET_POWER = 0x0201
CMD_REPORT_STATE = 0x0204
CMD_SET_COLOR = 0x0206
CMD_SET_EFFECT = 0x020D
CMD_STATE_REPLY = 0x0A00

# The app sends command id 17; the device answers with command id 16.
MQTT_CMD_OUT = 17
MQTT_CMD_IN = 16

# Tag of the state request: ask for all fields (the app default).
STATE_REQUEST_ALL = 0x1FFF

# Field runs, as the app writes them.
TAG_IS_ON = 0xA3
TAG_LEVEL = 0xA4

# Reported state tags. Read tags and write tags are different maps.
STATE_POWER = 0xA1
STATE_BRIGHTNESS = 0xA2
STATE_SEGMENTS = 0xA3
STATE_EFFECT = 0xA4
STATE_GRADIENT = 0xA5
STATE_CLOUD_EFFECT = 0xA6

# The plain colour id the app uses when the colour is not in the cloud catalogue.
LOCAL_COLOR_ID = 20006
MAX_SEGMENTS = 254

# The light rejects frames with a wrong checksum. A wrong checksum on an inbound
# frame means the message is not for us.
MAGIC = b"\xff\x09"
HEADER_LEN = 9

STATE_TIMEOUT = 5.0
EFFECT_BRIGHTNESS_DELAY = 0.2

# The app gallery is read in batches. Keep the number of calls small.
GALLERY_BATCH = 100
MAX_GALLERY_IDS = 500


class EufyLifeAuthError(Exception):
    """The eufy account rejected the credentials."""


class EufyLifeCloudError(Exception):
    """The cloud returned data that this integration cannot use."""


class EufyLifeConnectionError(EufyLifeCloudError):
    """The MQTT link is not up."""


class EufyLifeNoLightsError(EufyLifeCloudError):
    """The account has no light that this integration can use."""


# --------------------------------------------------------------------- helpers


def _nonce() -> str:
    """Make a random nonce, as the app does."""
    return hashlib.md5(secrets.token_hex(16).encode()).hexdigest()


def _signature(message: str, key: str) -> str:
    """Sign a message with HMAC-SHA256."""
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def _aes_encrypt(value: str, key: bytes) -> str:
    """Encrypt text with AES-CBC. The IV goes in front of the ciphertext."""
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(value.encode()) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return base64.b64encode(
        iv + encryptor.update(padded) + encryptor.finalize()
    ).decode()


def _aes_decrypt(value: str, key: bytes) -> str:
    """Decrypt text that AES-CBC made with the IV in front."""
    raw = base64.b64decode(value, validate=True)
    if len(raw) < 32 or len(raw) % 16:
        raise EufyLifeCloudError("Invalid encrypted length")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(raw[:16])).decryptor()
    padded = decryptor.update(raw[16:]) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode()


def _xor(value: bytes | bytearray) -> int:
    """Return the XOR of all bytes."""
    result = 0
    for byte in value:
        result ^= byte
    return result


def tlv(tag: int, value: bytes) -> bytes:
    """Build one tag, length, value block."""
    if len(value) > 255:
        raise EufyLifeCloudError(f"Field {tag:#02x} is too long")
    return bytes((tag, len(value))) + value


def parse_tlvs(payload: bytes) -> dict[int, bytes]:
    """Split a payload into its tag, value pairs. A cut block is ignored."""
    result: dict[int, bytes] = {}
    offset = 0
    while offset + 2 <= len(payload):
        tag, length = payload[offset], payload[offset + 1]
        offset += 2
        if offset + length > len(payload):
            break
        result[tag] = payload[offset : offset + length]
        offset += length
    return result


def build_frame(cmd: int, account_id: str, fields: list[tuple[int, bytes]]) -> bytes:
    """Build one frame: magic, size, header, subtype, fields, checksum.

    The first two fields are always the time and the account id.
    """
    payload = tlv(0xA1, int(time.time()).to_bytes(4, "little"))
    payload += tlv(0xA2, account_id.encode())
    for tag, value in fields:
        payload += tlv(tag, value)

    frame = bytearray(MAGIC + b"\x00\x00" + bytes((0x03, 0x00, 0x02, 0x02, cmd & 0xFF)))
    frame += payload
    frame[2:4] = (len(frame) + 1).to_bytes(2, "little")
    frame.append(_xor(frame))
    return bytes(frame)


def parse_frame(frame: bytes) -> tuple[int, int | None, dict[int, bytes]]:
    """Read a frame into command id, status (replies only) and fields.

    Returns the status byte of a reply, or None for an unsolicited report.
    Raises ValueError if the frame is not valid.
    """
    if len(frame) < HEADER_LEN + 1 or frame[:2] != MAGIC:
        raise ValueError("Invalid frame header")
    if int.from_bytes(frame[2:4], "little") != len(frame):
        raise ValueError("Invalid frame length")
    if frame[6] != 0x02:
        raise ValueError("Invalid frame protocol")
    if _xor(frame[:-1]) != frame[-1]:
        raise ValueError("Invalid frame checksum")

    cmd = int.from_bytes(frame[7:9], "big")
    is_reply = cmd >> 8 == 0x0A
    if is_reply:
        if len(frame) < HEADER_LEN + 2:
            raise ValueError("Empty frame")
        status = frame[HEADER_LEN]
        body = frame[HEADER_LEN + 1 : -1]
    else:
        status = None
        body = frame[HEADER_LEN:-1]
    return cmd, status, parse_tlvs(body)


# ------------------------------------------------------- colour and effect data

# Colour calibration of the light engine, taken from the app by eufy-sdk.
_RGBCW_CH = {
    "R": (15.932, 0.7035, 0.294),
    "G": (39.83, 0.1629, 0.7208),
    "B": (2.2404, 0.1472, 0.0309),
    "W": (66.28, 0.4681, 0.4182),
    "C": (73.58, 0.3166, 0.3397),
}
_RGBCW_X = {
    key: ((x * y) / yy, y, ((1 - x - yy) * y) / yy)
    for key, (y, x, yy) in _RGBCW_CH.items()
}
_GAMMA = 2.2
_SATURATION = 1.65


def _mul3(matrix: list[list[float]], vector: list[float]) -> list[float]:
    return [
        sum(matrix[row][col] * vector[col] for col in range(3)) for row in range(3)
    ]


def _inv3(m: list[list[float]]) -> list[list[float]]:
    a, b, c = m[0]
    d, e, f = m[1]
    g, h, i = m[2]
    big_a = e * i - f * h
    big_b = -(d * i - f * g)
    big_c = d * h - e * g
    det = a * big_a + b * big_b + c * big_c
    return [
        [big_a / det, -(b * i - c * h) / det, (b * f - c * e) / det],
        [big_b / det, (a * i - c * g) / det, -(a * f - c * d) / det],
        [big_c / det, -(a * h - b * g) / det, (a * e - b * d) / det],
    ]


_M_RGB = [
    [_RGBCW_X["R"][0], _RGBCW_X["G"][0], _RGBCW_X["B"][0]],
    [_RGBCW_X["R"][1], _RGBCW_X["G"][1], _RGBCW_X["B"][1]],
    [_RGBCW_X["R"][2], _RGBCW_X["G"][2], _RGBCW_X["B"][2]],
]
_M_RGB_INV = _inv3(_M_RGB)


def _decode_channel(byte: int) -> float:
    return (byte / 255) ** _GAMMA


def _encode_channel(value: float) -> int:
    return round(255 * max(0.0, min(1.0, value)) ** (1 / _GAMMA))


def rgbcw_block(red: int, green: int, blue: int) -> bytes:
    """Convert red, green and blue into the 5 channels of the light engine.

    The engine mixes red, green, blue, warm white and cool white. This is the
    same conversion the app uses. It is exact for pure colours and close for
    mixed colours.
    """
    target = _mul3(_M_RGB, [_decode_channel(red), _decode_channel(green), _decode_channel(blue)])
    warm_share = max(0.0, min(1.0, ((red - blue) / 255) * 2 + 0.42))

    best = ([_decode_channel(red), _decode_channel(green), _decode_channel(blue)], 0.0, 0.0)
    steps = 0
    while steps * 0.005 <= 1.7:
        amount = steps * 0.005
        warm = amount * warm_share
        cool = amount * (1 - warm_share)
        if warm > 1.15 or cool > 1.15:
            break
        rest = [
            target[0] - (warm * _RGBCW_X["W"][0] + cool * _RGBCW_X["C"][0]),
            target[1] - (warm * _RGBCW_X["W"][1] + cool * _RGBCW_X["C"][1]),
            target[2] - (warm * _RGBCW_X["W"][2] + cool * _RGBCW_X["C"][2]),
        ]
        rgb = _mul3(_M_RGB_INV, rest)
        if min(rgb) < -1e-6:
            break
        best = (rgb, warm, cool)
        steps += 1

    rgb, warm, cool = best
    peak = max(max(rgb), 1e-9)
    boosted = [peak * (max(0.0, value) / peak) ** _SATURATION for value in rgb]
    return bytes(
        (
            _encode_channel(boosted[0]),
            _encode_channel(boosted[1]),
            _encode_channel(boosted[2]),
            _encode_channel(warm),
            _encode_channel(cool),
        )
    )


def color_fields(rgb: tuple[int, int, int], segments: int) -> list[tuple[int, bytes]]:
    """Build the fields of a plain colour command for all segments."""
    red, green, blue = rgb
    for value in (red, green, blue):
        if not isinstance(value, int) or not 0 <= value <= 255:
            raise EufyLifeCloudError("Colour values must be between 0 and 255")
    if not 1 <= segments <= MAX_SEGMENTS:
        raise EufyLifeCloudError(f"Segment count must be between 1 and {MAX_SEGMENTS}")

    block = rgbcw_block(red, green, blue)
    positions = bytes((segments, *range(segments)))
    return [
        (0xA3, LOCAL_COLOR_ID.to_bytes(2, "little")),
        (0xA4, (0).to_bytes(2, "little")),
        (0xA5, bytes((5,))),
        (0xA6, b"\x01" + block),
        (0xA7, positions),
        (0xA8, bytes((100,))),
        (0xA9, bytes(5)),
        (0xAA, bytes(1)),
        (0xAB, (0).to_bytes(2, "little")),
        (0xAC, (0xFFFFFFFF).to_bytes(4, "little")),
        (0xAD, bytes(1)),
        (0xAE, bytes(1)),
        (0xAF, bytes(1)),
        (0xB0, bytes(1)),
    ]


def _int_field(value: Any, default: int = 0) -> int:
    """Read a whole number from a scene field, or return the default."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return default


def _byte(value: Any) -> int:
    """Read one byte of a catalogue field. A list is refused: its packing is unknown."""
    if value is None:
        return 0
    if isinstance(value, (list, tuple)):
        raise EufyLifeCloudError("A range value is in a single-byte field")
    try:
        return int(value) & 0xFF
    except (TypeError, ValueError) as err:
        raise EufyLifeCloudError(f"Cannot read {value!r} as a byte") from err


def _range2(value: Any) -> list[int]:
    """Read a two byte range. The catalogue writes it in the other order."""
    if value is None:
        return [0, 0]
    if isinstance(value, (list, tuple)):
        return [_byte(value[1]), _byte(value[0])]
    return [_byte(value), 0]


def _layer_header(layer: dict[str, Any]) -> list[int]:
    return [
        _byte(layer.get("layer_priority")),
        _byte(layer.get("layer_speed")),
        *_range2(layer.get("layer_range")),
        _byte(layer.get("interval_type")),
        _byte(layer.get("interval_value")),
        _byte(layer.get("light_effect_post_cycle_status")),
        _byte(layer.get("layer_execution_parameter")),
    ]


def _layer_trailer(layer: dict[str, Any]) -> list[int] | None:
    kind = _byte(layer.get("current_layer_type"))
    parameter = layer.get("execution_parameter")
    if parameter is None:
        parameter = layer.get("is_lights_move_with_people")
    moves = _byte(parameter)
    if kind == 0:
        return [
            _byte(layer.get("color_pick_mode")),
            _byte(layer.get("gradient_value")),
            _byte(layer.get("flow_direction")),
            _byte(layer.get("direction_change_mode")),
            _byte(layer.get("length_range")),
            _byte(layer.get("color_fill_mode")),
            _byte(layer.get("insert_block_mode")),
            *_range2(layer.get("insert_block_range")),
            _byte(layer.get("insert_black_block_mode")),
            *_range2(layer.get("insert_black_block_range")),
            _byte(layer.get("brightness_variation_type")),
            *_range2(layer.get("brightness_range")),
            _byte(layer.get("light_effect_cycle_method")),
            moves,
        ]
    if kind == 1:
        return [
            _byte(layer.get("brightness_value")),
            _byte(layer.get("display_mode")),
            _byte(layer.get("color_quantity_range")),
            _byte(layer.get("transition_mode")),
            _byte(layer.get("unit_transition_duration")),
            _byte(layer.get("color_switch_mode")),
            _byte(layer.get("switch_count")),
            _byte(layer.get("color_pick_sequence")),
            0,
            _byte(layer.get("execution_parameter")),
        ]
    if kind == 2:
        return [
            _byte(layer.get("brightness_variation_type")),
            *_range2(layer.get("brightness_range")),
            _byte(layer.get("blink_cycle_count")),
            _byte(layer.get("blink_position_mode")),
            *_range2(layer.get("blink_interval")),
            _byte(layer.get("blink_quantity")),
            _byte(layer.get("blink_asynchrony")),
            _byte(layer.get("blink_color_switch_mode")),
            _byte(layer.get("light_effect_cycle_method")),
            moves,
        ]
    return None


def _parse_color_list(value: Any) -> list[tuple[int, int, int]]:
    """Read the colour list of a layer.

    The catalogue writes the colours as text, for example 'ff0000|00ff00'. A
    saved scene can write them as a list of numbers, as one packed number, or
    as an object with the three channels.
    """
    if isinstance(value, (list, tuple)):
        colors: list[tuple[int, int, int]] = []
        for item in value:
            if isinstance(item, str) and len(item) == 6:
                try:
                    colors.append(
                        (int(item[0:2], 16), int(item[2:4], 16), int(item[4:6], 16))
                    )
                except ValueError:
                    return []
            elif isinstance(item, int) and not isinstance(item, bool):
                if not 0 <= item <= 0xFFFFFF:
                    return []
                colors.append(((item >> 16) & 0xFF, (item >> 8) & 0xFF, item & 0xFF))
            elif isinstance(item, dict):
                channels = _color_from_object(item)
                if channels is None:
                    return []
                colors.append(channels)
            elif (
                isinstance(item, (list, tuple))
                and len(item) >= 3
                and all(isinstance(part, int) and 0 <= part <= 255 for part in item[:3])
            ):
                colors.append((item[0], item[1], item[2]))
            else:
                return []
        return colors

    if not isinstance(value, str):
        return []
    colors = []
    for item in value.split("|"):
        item = item.strip()
        if len(item) != 6:
            return []
        try:
            colors.append((int(item[0:2], 16), int(item[2:4], 16), int(item[4:6], 16)))
        except ValueError:
            return []
    return colors


def _color_from_object(item: dict[str, Any]) -> tuple[int, int, int] | None:
    """Read one colour that a scene writes as an object."""
    for keys in (("red", "green", "blue"), ("r", "g", "b")):
        parts = [item.get(key) for key in keys]
        if all(isinstance(part, int) and 0 <= part <= 255 for part in parts):
            return (parts[0], parts[1], parts[2])
    packed = item.get("rgb")
    if isinstance(packed, int) and not isinstance(packed, bool) and 0 <= packed <= 0xFFFFFF:
        return ((packed >> 16) & 0xFF, (packed >> 8) & 0xFF, packed & 0xFF)
    return None


def _layer_colors(layer: dict[str, Any]) -> list[tuple[int, int, int]]:
    """Read the colours of a layer from the key that the scene uses."""
    for key in ("colors", "color_list", "colorList", "colors_list", "rgb"):
        if key not in layer:
            continue
        colors = _parse_color_list(layer[key])
        if colors:
            return colors
    return []


def _detail_colors(value: Any) -> list[tuple[int, tuple[int, int, int]]]:
    """Read the per-light colours of a scene.

    A scene that the app builds on the phone writes one row per light, for
    example `{"pos": 0, "rgb_hex": "ff0c10"}`. The light number can be text.
    """
    if not isinstance(value, (list, tuple)):
        return []
    detail: list[tuple[int, tuple[int, int, int]]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            return []
        colors = _parse_color_list(
            [item.get("rgb_hex", item.get("rgb", item.get("color")))]
        )
        if not colors:
            return []
        detail.append((_int_field(item.get("pos"), index) & 0xFF, colors[0]))
    return detail


def _dynamic_palette(
    detail: list[tuple[int, tuple[int, int, int]]],
) -> tuple[list[tuple[int, int, int]], list[list[int]]]:
    """Group the lights of a scene by colour, in the order the colours appear.

    The frame holds each colour once, then the lights that use it.
    """
    palette: list[tuple[int, int, int]] = []
    slots: dict[tuple[int, int, int], list[int]] = {}
    for position, color in detail:
        if color not in slots:
            slots[color] = []
            palette.append(color)
        if position not in slots[color]:
            slots[color].append(position)
    return palette, [slots[color] for color in palette]


def _layer_blob(layer: dict[str, Any]) -> bytes:
    colors = _layer_colors(layer)
    trailer = _layer_trailer(layer)
    if not colors or trailer is None:
        raise EufyLifeCloudError("The effect layer cannot be written")
    blob = bytearray(_layer_header(layer))
    blob += bytes((0x00, _byte(layer.get("current_layer_type")) & 0xFF, len(colors)))
    for color in colors:
        blob += rgbcw_block(*color)
    blob += bytes(trailer)
    return bytes(blob)


@dataclass
class EufyEffect:
    """One effect of the eufy catalogue."""

    light_id: int
    name: str
    layers: list[dict[str, Any]] = field(default_factory=list)
    speed: int = 1
    execution_mode: int = 0
    brightness: int | None = None
    buildable: bool = False
    # A scene that the app sends as a dynamic colour frame, not as layers.
    dynamic: int | None = None
    direction: int = 0
    palette: list[tuple[int, int, int]] = field(default_factory=list)
    palette_slots: list[list[int]] = field(default_factory=list)


def effect_fields(effect: EufyEffect) -> list[tuple[int, bytes]]:
    """Build the fields of an effect command."""
    if not effect.buildable or not effect.layers:
        raise EufyLifeCloudError(f"The effect {effect.name} cannot be written")
    fields = [
        (0xA3, (effect.light_id & 0xFFFFFFFF).to_bytes(4, "little")),
        (0xA4, bytes((effect.speed & 0xFF,))),
        (0xA5, bytes((len(effect.layers) & 0xFF,))),
        (0xA6, bytes((effect.execution_mode & 0xFF,))),
        (0xA8, bytes(1)),
    ]
    for index, layer in enumerate(effect.layers):
        fields.append((0xA9 + index, _layer_blob(layer)))
    return fields


def dynamic_fields(effect: EufyEffect) -> list[tuple[int, bytes]]:
    """Build the fields of a dynamic colour scene, as the app sends it.

    A scene that the app builds on the phone has no layers. It carries an
    effect id, one palette of colours, and the lights that use each colour.
    The light takes this in the colour command, not the layer command.
    """
    if (
        not effect.buildable
        or effect.dynamic is None
        or not effect.palette
        or not effect.palette_slots
    ):
        raise EufyLifeCloudError(f"The effect {effect.name} cannot be written")
    if not 0 < effect.dynamic <= 0xFFFF:
        raise EufyLifeCloudError("The scene effect id is out of range")

    palette = bytearray((len(effect.palette) & 0xFF,))
    for color in effect.palette:
        palette += rgbcw_block(*color)
    slots = bytearray()
    for positions in effect.palette_slots:
        slots.append(len(positions) & 0xFF)
        slots += bytes(position & 0xFF for position in positions)

    return [
        (0xA3, effect.dynamic.to_bytes(2, "little")),
        (0xA4, (effect.direction & 0xFFFF).to_bytes(2, "little")),
        (0xA5, bytes((effect.speed & 0xFF,))),
        (0xA6, bytes(palette)),
        (0xA7, bytes(slots)),
        (0xA8, bytes((100,))),
        (0xA9, bytes(5)),
        (0xAA, bytes(1)),
        (0xAC, (effect.light_id & 0xFFFFFFFF).to_bytes(4, "little")),
        (0xAE, bytes(1)),
        (0xB0, bytes(1)),
    ]


def _read_dynamic(effect: EufyEffect, preset: dict[str, Any]) -> None:
    """Read a scene that the app writes as a dynamic colour frame.

    The scene gives its effect id in `dynamic` and the colour of each light in
    `light_detail_info`. The app draws this one on the phone, so the cloud has
    no layers for it, and the layer command cannot carry it.
    """
    dynamic = _int_field(preset.get("dynamic"), 0)
    if not 0 < dynamic <= 0xFFFF:
        return
    detail = _detail_colors(preset.get("light_detail_info"))
    if not detail:
        _LOGGER.debug("The scene %s has no per-light colours", effect.name)
        return
    palette, slots = _dynamic_palette(detail)
    if not palette:
        return
    effect.dynamic = dynamic
    effect.direction = _int_field(preset.get("dynamic_direct"), 0)
    effect.speed = _int_field(preset.get("speed"), effect.speed) or effect.speed
    effect.palette = palette
    effect.palette_slots = slots
    effect.buildable = True


def _effect_from_preset(preset: dict[str, Any]) -> EufyEffect | None:
    """Read one effect from the catalogue. Return None if it is not complete."""
    try:
        light_id = int(preset["light_id"])
    except (KeyError, TypeError, ValueError):
        return None
    name = preset.get("name")
    if not isinstance(name, str) or not name:
        return None

    params: dict[str, Any] = {}
    raw = preset.get("params")
    if isinstance(raw, str) and raw:
        try:
            loaded = json.loads(raw)
        except ValueError:
            loaded = None
        if isinstance(loaded, dict):
            params = loaded
    elif isinstance(raw, dict):
        params = raw

    layers = None
    for key in ("layer", "layers", "layer_list", "light_effect", "effects"):
        if isinstance(params.get(key), list):
            layers = params[key]
            break
    if layers is None and isinstance(raw, list):
        # A saved scene can write its layer list in place of the parameters.
        layers = raw
    effect = EufyEffect(
        light_id=light_id,
        name=name,
        layers=layers if isinstance(layers, list) else [],
        speed=_byte(params.get("light_effect_speed")) or 1,
        execution_mode=_byte(params.get("layer_execution_mode")),
    )
    brightness = preset.get("brightness")
    if isinstance(brightness, int) and 0 <= brightness <= 100:
        effect.brightness = brightness

    if effect.layers:
        try:
            for layer in effect.layers:
                if not isinstance(layer, dict):
                    raise EufyLifeCloudError("Bad layer")
                _layer_header(layer)
                if _layer_trailer(layer) is None:
                    raise EufyLifeCloudError(
                        f"Unknown layer type {layer.get('current_layer_type')!r}"
                    )
                if not _layer_colors(layer):
                    raise EufyLifeCloudError(
                        f"Bad colours {layer.get('colors')!r}"
                    )
        except EufyLifeCloudError as err:
            _LOGGER.debug("The scene %s cannot be written: %s", name, err)
            return None
        effect.buildable = True
    else:
        _read_dynamic(effect, preset)
    return effect


def _walk_presets(node: Any, out: list[dict[str, Any]]) -> None:
    """Find every scene definition in an answer, at any depth.

    The cloud puts scenes under different branches for presets and for saved
    scenes, and the branch names are not stable. A row with a number id and a
    text name is a scene, wherever it sits.
    """
    if isinstance(node, list):
        for item in node:
            _walk_presets(item, out)
    elif isinstance(node, dict):
        light_id = node.get("light_id")
        if isinstance(light_id, str) and light_id.isdigit():
            light_id = int(light_id)
        if (
            isinstance(light_id, int)
            and not isinstance(light_id, bool)
            and isinstance(node.get("name"), str)
        ):
            out.append(node)
        for value in node.values():
            _walk_presets(value, out)


def _effect_from_entry(entry: dict[str, Any]) -> EufyEffect | None:
    """Read one entry of the app scene gallery. Return None if it is not complete."""
    first = None
    items = entry.get("light_effect")
    if isinstance(items, list) and items and isinstance(items[0], dict):
        first = items[0]
    elif isinstance(items, dict):
        first = items
    preset = {
        "light_id": entry.get("light_id"),
        "name": entry.get("name"),
        "params": entry.get("params"),
        "brightness": entry.get("brightness"),
    }
    if first is not None:
        # The definition sits on the first item, or on the row itself.
        for key in (
            "params",
            "brightness",
            "rgb_hex",
            "dynamic",
            "dynamic_direct",
            "speed",
            "light_detail_info",
        ):
            value = first.get(key)
            if value not in (None, ""):
                preset[key] = value
    return _effect_from_preset(preset)


def parse_gallery_effects(data: Any) -> dict[str, EufyEffect]:
    """Read an app scene gallery answer into a map of name to effect.

    The app gallery is a list of effect rows. Each row holds its definition on
    its first `light_effect` item, or on the row itself.
    """
    effects: dict[str, EufyEffect] = {}
    rows: list[dict[str, Any]] = []
    _walk_presets(data, rows)
    for entry in rows:
        effect = _effect_from_entry(entry)
        if effect is not None:
            effects[effect.name] = effect
    return effects


def collect_effect_ids(node: Any) -> set[int]:
    """Find every effect id in an answer, at any depth."""
    found: set[int] = set()
    if isinstance(node, list):
        for item in node:
            found |= collect_effect_ids(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key in ("light_id", "scene_id") and isinstance(value, int) and not isinstance(value, bool):
                found.add(value)
            else:
                found |= collect_effect_ids(value)
    return found


def merge_effects(
    base: dict[str, EufyEffect], extra: dict[str, EufyEffect]
) -> dict[str, EufyEffect]:
    """Add the effects that the base map does not have yet.

    A name that the base map has but cannot write is replaced, so a scene keeps
    the definition that can go to the light.
    """
    for name, effect in extra.items():
        current = base.get(name)
        if current is None or (not current.buildable and effect.buildable):
            base[name] = effect
    return base


def parse_effects(data: Any) -> dict[str, EufyEffect]:
    """Read the effect catalogue into a map of name to effect."""
    effects: dict[str, EufyEffect] = {}
    presets: list[dict[str, Any]] = []
    _walk_presets(data, presets)
    for preset in presets:
        effect = _effect_from_preset(preset)
        if effect is not None:
            merge_effects(effects, {effect.name: effect})
    return effects


# ------------------------------------------------------------------------ data


@dataclass
class EufyLightDevice:
    """One light of the account."""

    serial: str
    name: str
    model: str
    account_id: str
    is_on: bool | None = None
    brightness: int | None = None
    segments: int | None = None
    effect_id: int | None = None
    cloud_effect_id: int | None = None
    effect: str | None = None
    rgb: tuple[int, int, int] | None = None
    online: bool | None = None
    effects: dict[str, EufyEffect] = field(default_factory=dict)

    @property
    def supports_color(self) -> bool:
        """Return True if the model can take a colour command."""
        return self.model.upper().startswith(MODEL_E22)


# ---------------------------------------------------------------------- crypto


class LightCrypto:
    """Key exchange and body encryption of the light service."""

    def __init__(self) -> None:
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        numbers = self._private_key.public_key().public_numbers()
        self._public_key = f"04{numbers.x:064X}{numbers.y:064X}"
        material = f"{LIGHT_PRESET_KEY}ident_salt{int(time.time() * 1000)}{_nonce()}"
        self.key_ident = hashlib.md5(material.encode()).hexdigest()
        self._key: bytes | None = None
        self._security_key: str | None = None

    @property
    def ready(self) -> bool:
        """Return True if a key is in place."""
        return self._key is not None and self._security_key is not None

    async def async_exchange(
        self, session: aiohttp.ClientSession, base_url: str
    ) -> None:
        """Exchange public keys with the light service."""
        preset = bytes.fromhex(LIGHT_PRESET_KEY)
        encrypted_key = _aes_encrypt(self._public_key, preset)
        timestamp = str(int(time.time()))
        nonce = _nonce()
        headers = {
            "App-name": "eufy_life",
            "Content-Type": "application/json",
            "X-Encryption-Info": "algo_ecdh",
            "X-Request-Ts": timestamp,
            "X-Request-Once": nonce,
            "X-Key-Ident": self.key_ident,
            "X-Signature": _signature(
                f"{timestamp}+{nonce}+{encrypted_key}", LIGHT_PRESET_KEY
            ),
        }
        async with session.post(
            f"{base_url}/openapi/oauth/key/exchange",
            headers=headers,
            json={"client_public_key": encrypted_key},
            timeout=aiohttp.ClientTimeout(total=30),
        ) as response:
            response.raise_for_status()
            result = await response.json(content_type=None)

        if not isinstance(result, dict) or result.get("code") != 0:
            raise EufyLifeCloudError("The key exchange was rejected")
        data = result.get("data")
        if not isinstance(data, dict):
            raise EufyLifeCloudError("The key exchange sent no data")
        server_key = data.get("server_public_key")
        server_sign = data.get("signature")
        if not isinstance(server_key, str) or not isinstance(server_sign, str):
            raise EufyLifeCloudError("The key exchange is not complete")
        expected = _signature(f"{timestamp}+{nonce}+{server_key}", LIGHT_PRESET_KEY)
        if not hmac.compare_digest(server_sign.lower(), expected):
            raise EufyLifeCloudError("The server key has a bad signature")

        public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes.fromhex(_aes_decrypt(server_key, preset))
        )
        shared = self._private_key.exchange(ec.ECDH(), public_key)[:16]
        self._key = shared
        self._security_key = shared.hex()

    def encrypt(self, value: str) -> tuple[str, str, str, dict[str, str]]:
        """Encrypt a request body and make its headers."""
        if self._key is None or self._security_key is None:
            raise EufyLifeCloudError("No key. Exchange keys first.")
        timestamp = str(int(time.time()))
        nonce = _nonce()
        encrypted = _aes_encrypt(value, self._key)
        return (
            encrypted,
            timestamp,
            nonce,
            {
                "X-Replay-Info": "replay",
                "X-Request-Ts": timestamp,
                "X-Request-Once": nonce,
                "X-Encryption-Info": "algo_ecdh",
                "X-Key-Ident": self.key_ident,
                "X-Signature": _signature(
                    f"{timestamp}+{nonce}+{encrypted}", self._security_key
                ),
            },
        )

    def decrypt(self, value: str, timestamp: str, nonce: str) -> str:
        """Check and decrypt a response body."""
        if self._key is None or self._security_key is None:
            raise EufyLifeCloudError("No key. Exchange keys first.")
        response = json.loads(value)
        if not isinstance(response, dict) or response.get("code") != 0:
            raise EufyLifeCloudError("The light service returned an error")
        encrypted = response.get("data")
        signature = response.get("signature")
        if not isinstance(encrypted, str):
            raise EufyLifeCloudError("The response has no data")
        if not isinstance(signature, str) or not signature:
            raise EufyLifeCloudError("The response has no signature")
        expected = _signature(f"{timestamp}+{nonce}+{encrypted}", self._security_key)
        if not hmac.compare_digest(signature.lower(), expected):
            raise EufyLifeCloudError("The response has a bad signature")
        return _aes_decrypt(encrypted, self._key)


# ----------------------------------------------------------------------- login


async def async_login(
    session: aiohttp.ClientSession,
    email: str,
    password: str,
    country: str,
) -> dict[str, Any]:
    """Log in to the eufy Life account and return its tokens.

    Try each known login host. Record the HTTP status of each try, so a failure
    names its cause instead of hiding it.
    """
    headers = {
        "Accept": "*/*",
        "User-Agent": f"EufyLife-Android-{USER_AGENT_VERSION}",
        "Category": "Health",
        "Language": "en",
        "Timezone": "UTC",
        "Country": country.upper(),
        "Content-Type": "application/json",
    }
    body = {
        "client_id": CLIENT_ID,
        "client_Secret": CLIENT_SECRET,
        "email": email,
        "password": password,
        "ab": country.lower(),
        "un_subscribe_flag": True,
    }

    failures: list[str] = []
    for base in LOGIN_BASE_URLS:
        url = f"{base}/user/v2/email/login/"
        try:
            async with session.post(
                url,
                headers=headers,
                json=body,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as response:
                status = response.status
                text = await response.text()
        except (aiohttp.ClientError, TimeoutError) as err:
            failures.append(f"{base}: {err.__class__.__name__}")
            _LOGGER.warning("eufy login at %s failed: %s", base, err)
            continue

        if status in (400, 401, 403):
            raise EufyLifeAuthError(f"HTTP {status} from {base}")
        if status != 200:
            failures.append(f"{base}: HTTP {status}")
            _LOGGER.warning("eufy login at %s gave HTTP %s", base, status)
            continue

        try:
            data = json.loads(text)
        except ValueError:
            failures.append(f"{base}: answer is not JSON")
            _LOGGER.warning("eufy login at %s gave no JSON: %.200s", base, text)
            continue
        if not isinstance(data, dict):
            failures.append(f"{base}: answer has no object")
            continue
        if data.get("res_code") != 1:
            _LOGGER.warning(
                "eufy login at %s was refused: %s", base, data.get("res_code")
            )
            raise EufyLifeAuthError(str(data.get("res_code", "invalid response")))

        access_token = data.get("access_token")
        user_id = data.get("user_id")
        if not isinstance(access_token, str) or not isinstance(user_id, str):
            raise EufyLifeCloudError("The login answer has no token")

        expires_in = data.get("expires_in", 2592000)
        try:
            expires_at = time.time() + int(expires_in)
        except (TypeError, ValueError):
            expires_at = time.time() + 2592000
        # Log the field names only, never the values. This shows which tokens the
        # account got, without putting a secret in the log.
        _LOGGER.debug("eufy login worked at %s; fields: %s", base, sorted(data))
        return {
            "access_token": access_token,
            "user_id": user_id,
            "user_center_id": data.get("user_center_id") or "",
            "user_center_token": data.get("user_center_token") or "",
            "expires_at": expires_at,
        }

    raise EufyLifeCloudError("login failed: " + "; ".join(failures))


# ---------------------------------------------------------------------- client


class EufyCloudClient:
    """Control the lights of one eufy account through the cloud."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        email: str,
        password: str,
        country: str,
        language: str,
        timezone: str,
        auth: dict[str, Any] | None = None,
        openudid: str | None = None,
    ) -> None:
        """Set up the client. Call async_start to connect."""
        self._session = session
        self._email = email
        self._password = password
        self._country = country.upper()
        self._language = language
        self._timezone = timezone
        self._auth = auth or {}
        self.openudid = openudid or secrets.token_hex(8)
        self._base_url = LIGHT_API_BASE_URL
        self._crypto = LightCrypto()
        self._loop = asyncio.get_running_loop()
        self._mqtt: mqtt.Client | None = None
        self._mqtt_files: tempfile.TemporaryDirectory[str] | None = None
        self._listeners: dict[str, set[Callable[[], None]]] = defaultdict(set)
        self._state_events: dict[str, asyncio.Event] = {}
        self._messages = 0
        self._msg_seq = 0
        self._seen_topics: set[str] = set()
        # Scene ids that the light reported and the cloud lists do not hold.
        self.scene_ids: set[int] = set()
        self._learned: set[int] = set()
        self.on_scene_learned: Callable[[], None] | None = None
        self.broker = ""
        self.last_error: str | None = None
        self.devices: dict[str, EufyLightDevice] = {}

    # ------------------------------------------------------------------ setup

    @property
    def connected(self) -> bool:
        """Return True if the MQTT link is up."""
        return bool(self._mqtt and self._mqtt.is_connected())

    @property
    def auth(self) -> dict[str, Any]:
        """Return the tokens that the config entry must store."""
        return dict(self._auth)

    async def async_start(self) -> None:
        """Log in, find the lights, and connect to the broker."""
        await self._async_ensure_auth()
        await self._async_estimate_domain()
        await self._crypto.async_exchange(self._session, self._base_url)
        await self._async_load_devices()
        if not self.devices:
            raise EufyLifeNoLightsError("No eufy E22 light on this account")
        gallery = await self._async_load_gallery_effects()
        if self.scene_ids:
            try:
                known = await self._async_fetch_scenes(sorted(self.scene_ids))
            except (aiohttp.ClientError, TimeoutError, EufyLifeCloudError, ValueError) as err:
                _LOGGER.debug("No detail for the known scenes: %s", err)
            else:
                merge_effects(gallery, known)
        for device in self.devices.values():
            effects: dict[str, EufyEffect] = {}
            try:
                effects = parse_effects(
                    await self._async_post(
                        "/app/light/lightmode/list",
                        {"sns": [device.serial], "light_type": None, "scene_id": None},
                    )
                )
            except (aiohttp.ClientError, TimeoutError, EufyLifeCloudError, ValueError):
                _LOGGER.debug("No effect catalogue for %s", device.serial)
            device.effects = merge_effects(effects, gallery)
            writable = sum(1 for effect in device.effects.values() if effect.buildable)
            idle = sorted(
                name for name, effect in device.effects.items() if not effect.buildable
            )
            _LOGGER.debug(
                "Effects for %s: %d known, %d writable; not writable: %s",
                device.serial,
                len(device.effects),
                writable,
                idle[:40],
            )
        await self._async_start_mqtt()

    async def _async_load_gallery_effects(self) -> dict[str, EufyEffect]:
        """Read the scene gallery of the app, which holds the user's own scenes.

        The catalogue of presets does not list the scenes that a user makes in
        the app. The gallery does: it gives their ids, and the detail call gives
        their layers. A scene that the app draws on the phone has no layers, so
        it stays out of the effect list.
        """
        try:
            discover = await self._async_post("/app/light/discover/list", {})
        except (aiohttp.ClientError, TimeoutError, EufyLifeCloudError, ValueError) as err:
            _LOGGER.debug("No scene gallery: %s", err)
            return {}

        ids = sorted(collect_effect_ids(discover))[:MAX_GALLERY_IDS]
        _LOGGER.debug(
            "Scene gallery: %s top keys, %d ids",
            sorted(discover)[:20] if isinstance(discover, dict) else type(discover).__name__,
            len(ids),
        )
        if not ids:
            return {}
        try:
            effects = await self._async_fetch_scenes(ids)
        except (aiohttp.ClientError, TimeoutError, EufyLifeCloudError, ValueError) as err:
            _LOGGER.debug("No detail for the %d gallery scenes: %s", len(ids), err)
            return {}

        idle = sorted(name for name, effect in effects.items() if not effect.buildable)
        _LOGGER.debug(
            "Scene gallery: %d rows, %d writable; not writable: %s",
            len(effects),
            len(effects) - len(idle),
            idle[:40],
        )
        return effects

    async def _async_fetch_scenes(self, ids: list[int]) -> dict[str, EufyEffect]:
        """Ask the cloud for the full definition of each scene id."""
        effects: dict[str, EufyEffect] = {}
        for start in range(0, len(ids), GALLERY_BATCH):
            chunk = ids[start : start + GALLERY_BATCH]
            detail = await self._async_post(
                "/app/light/lighteffect/batchget", {"light_id": chunk}
            )
            effects.update(parse_gallery_effects(detail))
        return effects

    def _learn_effect_later(self, light_id: int) -> None:
        """Ask later for a scene that the light reported but the lists lack."""
        if light_id <= 0 or light_id in self._learned:
            return
        # A dynamic scene reports its own effect id, which is not a scene id.
        if any(
            effect.light_id == light_id or effect.dynamic == light_id
            for effect in self._all_effects()
        ):
            return
        self._learned.add(light_id)
        task = self._loop.create_task(self._async_learn_effect(light_id))
        task.add_done_callback(_log_task_error)

    def _all_effects(self) -> list[EufyEffect]:
        """Return every effect of every light."""
        return [
            effect
            for device in self.devices.values()
            for effect in device.effects.values()
        ]

    async def _async_learn_effect(self, light_id: int) -> None:
        """Read a scene that the light reported. Keep it for the next start."""
        try:
            detail = await self._async_post(
                "/app/light/lighteffect/batchget", {"light_id": [light_id]}
            )
            effects = parse_gallery_effects(detail)
        except (aiohttp.ClientError, TimeoutError, EufyLifeCloudError, ValueError) as err:
            _LOGGER.debug("No definition for the scene %s: %s", light_id, err)
            return
        if not effects:
            _LOGGER.debug(
                "The light runs scene %s, and the cloud has no definition for it",
                light_id,
            )
            _LOGGER.debug("Scene %s answer: %s", light_id, _short_json(detail))
            return

        self.scene_ids.add(light_id)
        for device in self.devices.values():
            merge_effects(device.effects, effects)
            for effect in effects.values():
                if (
                    effect.light_id == light_id
                    and effect.buildable
                    and device.cloud_effect_id == light_id
                ):
                    device.effect = effect.name
                    device.rgb = None
        _LOGGER.debug("The light runs scene %s: %s", light_id, sorted(effects))
        for effect in effects.values():
            _LOGGER.debug(
                "Scene %s (%s): %d layers, dynamic %s, writable %s",
                effect.light_id,
                effect.name,
                len(effect.layers),
                effect.dynamic,
                effect.buildable,
            )
        if not any(effect.buildable for effect in effects.values()):
            _LOGGER.debug("Scene %s answer: %s", light_id, _short_json(detail))
        self._notify()
        if self.on_scene_learned is not None:
            self.on_scene_learned()

    async def _async_ensure_auth(self) -> None:
        """Log in now, or use the stored token until it is close to expiry."""
        expires_at = self._auth.get("expires_at")
        if (
            isinstance(expires_at, (int, float))
            and expires_at - time.time() > 300
            and self._auth.get("user_center_token")
        ):
            return
        self._auth = await async_login(
            self._session, self._email, self._password, self._country
        )

    async def _async_estimate_domain(self) -> None:
        """Ask the service which region server serves this account."""
        async with self._session.post(
            f"{LIGHT_API_BASE_URL}/passport/estimate_domain",
            headers={"App-Name": "eufy_life"},
            json={"ab": self._country, "mode": 1},
            timeout=aiohttp.ClientTimeout(total=30),
        ) as response:
            response.raise_for_status()
            result = await response.json(content_type=None)
        data = result.get("data") if isinstance(result, dict) else None
        domain = data.get("domain") if isinstance(data, dict) else None
        if not isinstance(domain, str) or not domain.endswith(".eufylife.com"):
            return
        if "/" in domain or ":" in domain:
            return
        self._base_url = f"https://{domain}"

    async def _async_load_devices(self) -> None:
        """Read the light list of the account."""
        data = await self._async_post("/app/devicerelation/get_device_list", {})
        relations = data.get("devices") if isinstance(data, dict) else None
        for relation in relations or []:
            if not isinstance(relation, dict):
                continue
            raw = relation.get("device", relation)
            if not isinstance(raw, dict):
                continue
            model = str(raw.get("device_model") or "")
            if not model.upper().startswith("T8L"):
                continue
            serial = raw.get("device_sn")
            if not isinstance(serial, str) or not serial:
                continue

            account_id = self._auth.get("user_id", "")
            member = raw.get("member")
            if isinstance(member, dict) and member.get("member_type") != 2:
                owner = member.get("admin_user_id")
                if isinstance(owner, str) and owner:
                    account_id = owner

            self.devices[serial] = EufyLightDevice(
                serial=serial,
                name=str(raw.get("device_name") or "eufy light"),
                model=model,
                account_id=account_id,
            )

    async def _async_post(self, path: str, body: dict[str, Any]) -> Any:
        """Post one encrypted request to the light service."""
        raw_body = json.dumps(body, separators=(",", ":"))
        encrypted, request_time, request_nonce, crypto_headers = self._crypto.encrypt(
            raw_body
        )
        headers = {
            "X-Request_Ts": str(int(time.time())),
            "X-Request_Once": self.openudid,
            "Unique-Sign": self.openudid,
            "Gtoken": hashlib.md5(
                str(self._auth.get("user_center_id", "")).encode()
            ).hexdigest(),
            # The light service wants the account token of the app, not the
            # access token. Fall back only when the app token is missing.
            "X-Auth-Token": str(
                self._auth.get("user_center_token")
                or self._auth.get("access_token")
                or ""
            ),
            "X-Custom": '{"light_effect":"new"}',
            "App-Name": "eufy_life",
            "Model-Type": "PHONE",
            "Openudid": self.openudid,
            "Content-Type": "application/json",
            "Timezone": self._timezone,
            "Os-Type": "android",
            "Os-Version": platform.release(),
            "Phone-Model": platform.machine(),
            "App-Version": USER_AGENT_VERSION,
            "Country": self._country,
            "Language": self._language,
            "ab_code": self._country,
            "Encrypt-Algorithm": "algorithm_ecdh",
            **crypto_headers,
        }
        async with self._session.post(
            f"{self._base_url}{path}",
            headers=headers,
            data=encrypted,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as response:
            status = response.status
            text = await response.text()
            algorithm = response.headers.get("encrypt-algorithm")

        if status != 200:
            raise EufyLifeCloudError(f"{path} returned HTTP {status}: {text[:120]}")
        if algorithm == "algorithm_ecdh":
            text = self._crypto.decrypt(text, request_time, request_nonce)
        result = json.loads(text)
        if not isinstance(result, dict) or result.get("code") != 0:
            code = result.get("code") if isinstance(result, dict) else "invalid"
            msg = result.get("msg") if isinstance(result, dict) else ""
            raise EufyLifeCloudError(f"{path} failed with code {code}: {msg}")
        return result.get("data")

    # -------------------------------------------------------------------- MQTT

    async def _async_start_mqtt(self) -> None:
        """Get the account certificate and open the MQTT link."""
        info = await self._async_post("/app/devicemanage/get_user_mqtt_info", {})
        if not isinstance(info, dict):
            raise EufyLifeCloudError("The broker data is missing")
        await asyncio.to_thread(self._start_mqtt, info)

    def _start_mqtt(self, info: dict[str, Any]) -> None:
        """Connect to the broker in its own thread, and wait until the link is up.

        The link must be up before this returns. Otherwise the light entities are
        made before the first command can go out, and they stay unavailable.
        """
        endpoint, port = _broker_address(info)
        certificate = _required_string(info, "certificate_pem")
        private_key = _required_string(info, "private_key")

        files = tempfile.TemporaryDirectory(prefix="eufy-e22-")
        cert_path = Path(files.name, "client.pem")
        key_path = Path(files.name, "client.key")
        cert_path.write_text(certificate)
        key_path.write_text(private_key)
        os.chmod(key_path, 0o600)

        # The certificate that eufy sends uses a legacy chain. The broker itself
        # uses a public CA, so the system trust store is enough.
        context = ssl.create_default_context()
        context.load_cert_chain(cert_path, key_path)

        # The broker refuses the link ("Not authorized") unless the client id
        # follows the app's format and the username is the certificate's thing
        # name, as eufy-clean does for the same aiot-mqtt broker.
        user_id = str(self._auth.get("user_id", ""))
        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"android-{info.get('app_name') or 'eufy_life'}-eufy_android_{self.openudid}_{info.get('user_id') or user_id}-{int(time.time() * 1000)}",
            clean_session=True,
            protocol=mqtt.MQTTv311,
        )
        client.tls_set_context(context)
        # Commands must carry the same identity: the app's client id (without
        # the timestamp) and the broker's user id as the account. With the old
        # values the broker acks the publish but the lights never answer.
        self._mqtt_user = str(info.get("user_id") or user_id)
        self._envelope_id = (
            f"android-{info.get('app_name') or 'eufy_life'}-eufy_android_"
            f"{self.openudid}_{self._mqtt_user}"
        )
        if info.get("thing_name"):
            client.username_pw_set(str(info["thing_name"]))
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_subscribe = self._on_subscribe
        client.on_message = self._on_message
        client.reconnect_delay_set(min_delay=1, max_delay=60)

        try:
            client.connect(endpoint, port, 60)
        except Exception as err:  # noqa: BLE001 - report the cause to the log
            files.cleanup()
            self.last_error = f"broker {endpoint}:{port}: {err}"
            raise EufyLifeCloudError(
                f"The eufy broker {endpoint}:{port} refused the link: {err}"
            ) from err

        self._mqtt_files = files
        self._mqtt = client
        self.broker = f"{endpoint}:{port}"
        client.loop_start()
        _LOGGER.info("eufy cloud link is up at %s", self.broker)

    def _on_connect(
        self,
        client: mqtt.Client,
        _userdata: Any,
        _flags: mqtt.ConnectFlags,
        reason_code: mqtt.ReasonCode,
        _properties: mqtt.Properties | None,
    ) -> None:
        """Subscribe to the topics of each light."""
        if reason_code != 0:
            self.last_error = f"the broker refused the link: {reason_code}"
            _LOGGER.error("The eufy broker refused the link: %s", reason_code)
            return
        for device in self.devices.values():
            base = f"eufy_life/{device.model}/{device.serial}"
            for topic in (
                f"cmd/{base}/app/res",
                f"cmd/{base}/res",
                f"synq/{base}/state_info",
                f"cmd/{base}/app/ota/res",
            ):
                client.subscribe(topic, qos=1)
            device.online = None
            self._loop.call_soon_threadsafe(self._request_state_quiet, device.serial)
        self._loop.call_soon_threadsafe(self._notify)

    def _on_subscribe(
        self,
        _client: mqtt.Client,
        _userdata: Any,
        _mid: int,
        granted: tuple[int, ...],
        _properties: mqtt.Properties | None,
    ) -> None:
        """Name a topic that the broker refused.

        The broker accepts the subscribe but grants a failure code per topic. A
        refused topic gives no messages at all, with no other sign.
        """
        codes = [getattr(code, "value", code) for code in granted]
        if any(isinstance(code, int) and code >= 0x80 for code in codes):
            self.last_error = f"the broker refused a topic grant: {codes}"
            _LOGGER.warning("The eufy broker refused a topic grant: %s", codes)

    def _on_disconnect(
        self,
        _client: mqtt.Client,
        _userdata: Any,
        _flags: mqtt.DisconnectFlags,
        reason_code: mqtt.ReasonCode,
        _properties: mqtt.Properties | None,
    ) -> None:
        """Report the link as down."""
        if reason_code != 0:
            self.last_error = f"the broker link dropped: {reason_code}"
            _LOGGER.warning("The eufy broker link dropped: %s", reason_code)
        self._loop.call_soon_threadsafe(self._notify)

    def _on_message(
        self, _client: mqtt.Client, _userdata: Any, message: mqtt.MQTTMessage
    ) -> None:
        """Pass the message to the event loop."""
        self._loop.call_soon_threadsafe(self._handle_message, message.topic, message.payload)

    def _handle_message(self, topic: str, payload: bytes) -> None:
        """Read one broker message."""
        try:
            parts = topic.split("/")
            if len(parts) < 5:
                return
            serial = parts[3]
            device = self.devices.get(serial)
            if device is None:
                return

            if topic not in self._seen_topics:
                self._seen_topics.add(topic)
                _LOGGER.info("The eufy cloud sent the first message on %s", topic)

            outer = json.loads(payload.decode())
            inner = outer.get("payload") if isinstance(outer, dict) else None
            if isinstance(inner, str):
                inner = json.loads(inner)
            if not isinstance(inner, dict):
                return

            if topic.endswith("/state_info"):
                status = inner.get("status")
                if isinstance(status, bool):
                    device.online = status
                    self._notify(serial)
                return

            frame = _unwrap_frame(inner.get("data"))
            if frame is None:
                return
            cmd, _status, fields = parse_frame(frame)
            self._apply_state(serial, cmd, fields)
        except (ValueError, TypeError, KeyError, UnicodeDecodeError):
            _LOGGER.debug("Ignored a message on %s", topic)
        except Exception:  # noqa: BLE001 - the broker is outside our control
            _LOGGER.exception("Bad message on %s", topic)

    def _apply_state(self, serial: str, cmd: int, fields: dict[int, bytes]) -> None:
        """Store the state that the light reported."""
        device = self.devices[serial]
        if cmd not in (CMD_REPORT_STATE, CMD_STATE_REPLY):
            return
        # The light answered, so it is online, whatever an earlier status said.
        device.online = True

        def number(tag: int) -> int | None:
            raw = fields.get(tag)
            if raw is None or not 1 <= len(raw) <= 4:
                return None
            return int.from_bytes(raw, "little")

        power = number(STATE_POWER)
        if power is not None:
            device.is_on = power == 1
            self._messages += 1
        brightness = number(STATE_BRIGHTNESS)
        if brightness is not None and 0 <= brightness <= 100:
            device.brightness = brightness
            self._messages += 1
        segments = number(STATE_SEGMENTS)
        if segments is not None and 1 <= segments <= MAX_SEGMENTS:
            device.segments = segments
        effect_id = number(STATE_EFFECT)
        if effect_id is not None:
            if effect_id != device.effect_id:
                device.rgb = None
                device.effect = None
            device.effect_id = effect_id
            self._learn_effect_later(effect_id)
        cloud_effect = number(STATE_CLOUD_EFFECT)
        if cloud_effect is not None:
            device.cloud_effect_id = cloud_effect
            if cloud_effect:
                for effect in device.effects.values():
                    if effect.light_id == cloud_effect:
                        device.effect = effect.name
                        device.rgb = None
                        break
                else:
                    self._learn_effect_later(cloud_effect)

        event = self._state_events.get(serial)
        if event is not None and device.is_on is not None:
            event.set()
        self._notify(serial)

    # ------------------------------------------------------------------ sending

    def _publish(self, device: EufyLightDevice, cmd: int, fields: list[tuple[int, bytes]]) -> None:
        """Publish one command to the light."""
        if not self.connected or self._mqtt is None:
            raise EufyLifeConnectionError("The cloud link is down")
        if device.online is False:
            # A status said the light was offline. Try it anyway: the status is a
            # cloud hint, and a command costs nothing when the light is away.
            _LOGGER.debug("Sending to %s while the cloud says it is offline", device.serial)

        frame = build_frame(cmd, self._mqtt_user, fields)
        self._msg_seq = (self._msg_seq + 1) % 1000
        envelope = {
            "head": {
                "version": "1.0.0.1",
                "client_id": self._envelope_id,
                "sess_id": self._envelope_id,
                "msg_seq": self._msg_seq,
                "seed": "",
                "timestamp": int(time.time()),
                "cmd_status": 1,
                "cmd": MQTT_CMD_OUT,
                "sign_code": 0,
            },
            "payload": json.dumps(
                {
                    "account_id": self._mqtt_user,
                    "device_sn": device.serial,
                    "data": base64.b64encode(frame).decode(),
                    "trans": "",
                },
                separators=(",", ":"),
            ),
        }
        result = self._mqtt.publish(
            f"cmd/eufy_life/{device.model}/{device.serial}/req",
            json.dumps(envelope, separators=(",", ":")),
            qos=1,
        )
        if result.rc != mqtt.MQTT_ERR_SUCCESS:
            raise EufyLifeConnectionError(f"The broker refused the command: {result.rc}")

    def request_state(self, serial: str) -> None:
        """Ask the light for all of its state."""
        device = self.devices.get(serial)
        if device is None:
            return
        self._publish(
            device,
            CMD_GET_STATE,
            [(0xA3, STATE_REQUEST_ALL.to_bytes(4, "little"))],
        )

    def _request_state_quiet(self, serial: str) -> None:
        """Ask for the state, and keep a failure in the log, not in the state."""
        try:
            self.request_state(serial)
        except EufyLifeCloudError as err:
            self.last_error = str(err)
            _LOGGER.warning("Cannot ask %s for its state: %s", serial, err)

    def set_power(self, serial: str, is_on: bool, level: int | None = None) -> None:
        """Switch the light on or off, and set the brightness if given."""
        device = self.devices[serial]
        fields: list[tuple[int, bytes]] = [(TAG_IS_ON, bytes((int(is_on),)))]
        if level is not None:
            if not 0 <= level <= 100:
                raise EufyLifeCloudError("Brightness must be between 0 and 100")
            fields.append((TAG_LEVEL, bytes((level,))))
        self._publish(device, CMD_SET_POWER, fields)
        device.is_on = is_on
        if level is not None:
            device.brightness = level
        self._notify(serial)

    async def async_set_color(self, serial: str, rgb: tuple[int, int, int]) -> None:
        """Set one colour on all segments of the light."""
        device = self.devices[serial]
        if not device.supports_color:
            raise EufyLifeCloudError(f"{device.model} has no colour command")
        segments = device.segments
        if segments is None:
            segments = await self._async_wait_for_segments(serial)
        self._publish(device, CMD_SET_COLOR, color_fields(rgb, segments))
        device.rgb = rgb
        device.effect = None
        self._notify(serial)

    async def async_set_effect(self, serial: str, name: str) -> None:
        """Apply one effect of the catalogue."""
        device = self.devices[serial]
        effect = device.effects.get(name)
        if effect is None:
            raise EufyLifeCloudError(f"Unknown effect: {name}")
        if effect.dynamic is not None:
            self._publish(device, CMD_SET_COLOR, dynamic_fields(effect))
        else:
            self._publish(device, CMD_SET_EFFECT, effect_fields(effect))
        if effect.brightness is not None:
            await asyncio.sleep(EFFECT_BRIGHTNESS_DELAY)
            self._publish(device, CMD_SET_POWER, [(TAG_LEVEL, bytes((effect.brightness,)))])
            device.brightness = effect.brightness
        device.effect = effect.name
        device.rgb = None
        device.cloud_effect_id = effect.light_id
        self._notify(serial)

    async def _async_wait_for_segments(self, serial: str) -> int:
        """Wait for the light to report how many segments it has."""
        device = self.devices[serial]
        event = self._state_events.setdefault(serial, asyncio.Event())
        event.clear()
        self.request_state(serial)
        try:
            await asyncio.wait_for(event.wait(), timeout=STATE_TIMEOUT)
        except TimeoutError:
            pass
        if device.segments is None:
            raise EufyLifeCloudError("The light did not report its segment count")
        return device.segments

    # ---------------------------------------------------------------- listeners

    def add_listener(self, serial: str, listener: Callable[[], None]) -> None:
        """Call a function when the state of a light changes."""
        self._listeners[serial].add(listener)

    def remove_listener(self, serial: str, listener: Callable[[], None]) -> None:
        """Stop calling a function."""
        self._listeners[serial].discard(listener)

    def _notify(self, serial: str | None = None) -> None:
        """Tell the listeners that a state changed."""
        listeners = (
            self._listeners.get(serial, ())
            if serial is not None
            else (item for group in self._listeners.values() for item in group)
        )
        for listener in tuple(listeners):
            self._loop.call_soon_threadsafe(listener)

    async def async_close(self) -> None:
        """Close the broker link and remove the certificate files."""
        client = self._mqtt
        self._mqtt = None
        if client is not None:
            client.disconnect()
            await asyncio.to_thread(client.loop_stop)
        if self._mqtt_files is not None:
            # Removing the folder reads the disk, so keep it off the main loop.
            await asyncio.to_thread(self._mqtt_files.cleanup)
            self._mqtt_files = None


# ------------------------------------------------------------------- unwrapping


def _unwrap_frame(data: Any) -> bytes | None:
    """Find a frame inside a broker payload.

    The broker nests the frame: base64 of JSON whose `data` is the frame in hex.
    Older firmware sends the frame as base64 only. Try all of them.
    """
    if isinstance(data, bytes):
        if data.startswith(MAGIC):
            return data
        try:
            return _unwrap_frame(data.decode())
        except UnicodeDecodeError:
            return None
    if not isinstance(data, str) or not data:
        return None

    if len(data) >= 20 and all(ch in "0123456789abcdefABCDEF" for ch in data[:20]):
        try:
            raw = bytes.fromhex(data)
        except ValueError:
            raw = b""
        if raw.startswith(MAGIC):
            return raw

    if data.startswith("{"):
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and "data" in parsed:
            return _unwrap_frame(parsed["data"])

    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    if raw.startswith(MAGIC):
        return raw
    if raw.lstrip().startswith(b"{"):
        try:
            return _unwrap_frame(raw.decode())
        except UnicodeDecodeError:
            return None
    return None


def _short_json(data: Any, limit: int = 4000) -> str:
    """Write an answer as one short line for the debug log."""
    try:
        text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        text = repr(data)
    return text if len(text) <= limit else f"{text[:limit]}..."


def _log_task_error(task: asyncio.Task[None]) -> None:
    """Write the error of a background task to the debug log."""
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        _LOGGER.debug("A scene lookup failed: %s", error)


def _broker_address(info: dict[str, Any]) -> tuple[str, int]:
    """Read the broker host and port from the certificate data.

    The host can arrive with a scheme, a path or a port on it. Keep only the
    host name and the port.
    """
    host = _required_string(info, "endpoint_addr").strip()
    for prefix in ("mqtts://", "ssl://", "mqtt://", "wss://"):
        if host.startswith(prefix):
            host = host[len(prefix) :]
    host = host.split("/", 1)[0]
    port = 8883
    if ":" in host:
        host, _, text = host.partition(":")
        if text.isdigit():
            port = int(text)
    extra = info.get("endpoint_port")
    if isinstance(extra, int) and 0 < extra < 65536:
        port = extra
    elif isinstance(extra, str) and extra.isdigit():
        port = int(extra)
    if not host:
        raise EufyLifeCloudError("The broker data has no host")
    return host, port


def _required_string(data: dict[str, Any], key: str) -> str:
    """Read a text field that must be there."""
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise EufyLifeCloudError(f"The broker data has no {key}")
    return value
