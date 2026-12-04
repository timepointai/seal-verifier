# Copied unchanged from Timepoint's seal tooling (scripts/seal/jcs.py): RFC 8785 JSON canonicalization.
import hashlib
import json
import math
from decimal import Decimal


class CanonicalizationError(ValueError):
    pass


def _number(value):
    try:
        number = float(value)
    except OverflowError as error:
        raise CanonicalizationError("JSON number is outside the IEEE-754 range") from error
    if not math.isfinite(number):
        raise CanonicalizationError("JSON numbers must be finite IEEE-754 values")
    if number == 0:
        return "0"
    if number < 0:
        return "-" + _number(-number)
    digits_tuple = Decimal(repr(number)).normalize().as_tuple()
    digits = "".join(str(digit) for digit in digits_tuple.digits)
    exponent = digits_tuple.exponent
    length = len(digits)
    decimal_position = length + exponent
    if length <= decimal_position <= 21:
        return digits + "0" * (decimal_position - length)
    if 0 < decimal_position <= 21:
        return digits[:decimal_position] + "." + digits[decimal_position:]
    if -6 < decimal_position <= 0:
        return "0." + "0" * -decimal_position + digits
    scientific_exponent = decimal_position - 1
    mantissa = digits if length == 1 else digits[0] + "." + digits[1:]
    sign = "+" if scientific_exponent >= 0 else "-"
    return f"{mantissa}e{sign}{abs(scientific_exponent)}"


def _string(value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise CanonicalizationError("strings must contain valid Unicode scalar values") from error
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def canonicalize(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float, Decimal)):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise CanonicalizationError("object keys must be strings")
        ordered = sorted(value.items(), key=lambda pair: pair[0].encode("utf-16-be"))
        return "{" + ",".join(_string(key) + ":" + canonicalize(item) for key, item in ordered) + "}"
    raise CanonicalizationError(f"unsupported JSON value: {type(value).__name__}")


def _reject_constant(value):
    raise CanonicalizationError(f"invalid JSON number: {value}")


def _object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalizationError(f"duplicate object key: {key}")
        result[key] = value
    return result


def load_json(text):
    return json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_object_without_duplicates)


def canonical_bytes(value):
    return canonicalize(value).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()
