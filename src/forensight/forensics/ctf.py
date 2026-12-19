"""CTF encoding/decoding workbench, validation, and interactive challenges."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import urllib.parse
from collections import Counter

from forensight.domain.exceptions import ValidationError
from forensight.domain.models import CtfAttemptResult, CtfChallenge, CtfTransformResult

MAX_CTF_INPUT_CHARS = 100_000


def _validate_text_input(text: str, *, allow_empty: bool = False) -> str:
    if not isinstance(text, str):
        raise ValidationError("Input must be text.", user_message="Input must be a text string.")
    if not allow_empty and not text:
        raise ValidationError("Input text cannot be empty.", user_message="Enter input text first.")
    if len(text) > MAX_CTF_INPUT_CHARS:
        raise ValidationError(
            "Input exceeds maximum CTF workbench length.",
            user_message=f"Input exceeds {MAX_CTF_INPUT_CHARS:,} character limit.",
        )
    return text


def encode_base64(text: str, *, url_safe: bool = False) -> CtfTransformResult:
    _validate_text_input(text)
    raw = text.encode("utf-8")
    encoded = (base64.urlsafe_b64encode(raw) if url_safe else base64.b64encode(raw)).decode("ascii")
    return CtfTransformResult(
        operation="Base64 Encode (URL-safe)" if url_safe else "Base64 Encode",
        output_text=encoded,
        detail=f"Encoded {len(raw)} UTF-8 byte(s) into {len(encoded)} Base64 characters.",
    )


def decode_base64(text: str, *, url_safe: bool = False) -> CtfTransformResult:
    cleaned = "".join(_validate_text_input(text).split())
    try:
        if url_safe:
            if not cleaned or len(cleaned) % 4 != 0:
                raise ValueError("Invalid URL-safe Base64 length.")
            allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
            if any(ch not in allowed for ch in cleaned):
                raise ValueError("Invalid URL-safe Base64 character.")
            decoded_bytes = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        else:
            decoded_bytes = base64.b64decode(cleaned.encode("ascii"), validate=True)
        decoded_text = decoded_bytes.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValidationError(
            f"Invalid Base64 or non-UTF8 payload: {exc}",
            user_message="Input is not valid Base64 (or decoded bytes are not valid UTF-8).",
        ) from exc
    return CtfTransformResult(
        operation="Base64 Decode",
        output_text=decoded_text,
        detail=f"Decoded {len(decoded_bytes)} UTF-8 byte(s).",
    )


def encode_hex(text: str, *, spaced: bool = True) -> CtfTransformResult:
    _validate_text_input(text)
    raw = text.encode("utf-8")
    hex_str = " ".join(f"{b:02x}" for b in raw) if spaced else raw.hex()
    return CtfTransformResult(
        operation="Hex Encode",
        output_text=hex_str,
        detail=f"Converted {len(raw)} UTF-8 byte(s) to hexadecimal.",
    )


def decode_hex(text: str) -> CtfTransformResult:
    cleaned = _validate_text_input(text).strip().replace("0x", "").replace("0X", "")
    compact = "".join(cleaned.split())
    if not compact or len(compact) % 2 != 0:
        raise ValidationError(
            "Hex input must have an even number of characters.",
            user_message="Hexadecimal input must contain an even number of hex digits.",
        )
    try:
        raw = bytes.fromhex(compact)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationError(
            f"Invalid hex input: {exc}",
            user_message="Input contains invalid hexadecimal characters or non-UTF8 bytes.",
        ) from exc
    return CtfTransformResult(
        operation="Hex Decode",
        output_text=decoded,
        detail=f"Decoded {len(raw)} byte(s) from hex.",
    )


def encode_binary(text: str) -> CtfTransformResult:
    _validate_text_input(text)
    raw = text.encode("utf-8")
    bits = " ".join(f"{b:08b}" for b in raw)
    return CtfTransformResult(
        operation="Binary Encode (8-bit)",
        output_text=bits,
        detail=f"Encoded {len(raw)} byte(s) into {len(raw) * 8} bits.",
    )


def decode_binary(text: str) -> CtfTransformResult:
    compact = "".join(_validate_text_input(text).split())
    if not compact or any(ch not in {"0", "1"} for ch in compact) or len(compact) % 8 != 0:
        raise ValidationError(
            "Binary input must consist of 8-bit groups of 0 and 1.",
            user_message="Binary input must contain only 0/1 bits in multiples of 8.",
        )
    raw = bytes(int(compact[i : i + 8], 2) for i in range(0, len(compact), 8))
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(
            f"Binary decoded to non-UTF8 bytes: {exc}",
            user_message="Decoded binary bytes do not form valid UTF-8 text.",
        ) from exc
    return CtfTransformResult(
        operation="Binary Decode",
        output_text=decoded,
        detail=f"Decoded {len(raw)} byte(s) from binary.",
    )


def encode_url(text: str) -> CtfTransformResult:
    _validate_text_input(text)
    encoded = urllib.parse.quote(text, safe="")
    return CtfTransformResult(
        operation="URL Encode",
        output_text=encoded,
        detail="Percent-encoded reserved and non-ASCII characters.",
    )


def decode_url(text: str) -> CtfTransformResult:
    _validate_text_input(text)
    decoded = urllib.parse.unquote(text)
    return CtfTransformResult(
        operation="URL Decode",
        output_text=decoded,
        detail="Percent-decoded URL sequences.",
    )


def caesar_shift(text: str, shift: int) -> CtfTransformResult:
    _validate_text_input(text)
    norm_shift = shift % 26
    out_chars: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out_chars.append(chr(((ord(ch) - ord("a") + norm_shift) % 26) + ord("a")))
        elif "A" <= ch <= "Z":
            out_chars.append(chr(((ord(ch) - ord("A") + norm_shift) % 26) + ord("A")))
        else:
            out_chars.append(ch)
    return CtfTransformResult(
        operation=f"Caesar Shift (+{norm_shift})",
        output_text="".join(out_chars),
        detail=f"Rotated ASCII letters by +{norm_shift} modulo 26.",
    )


def caesar_bruteforce(text: str) -> list[tuple[int, str]]:
    """Return all 26 Caesar rotations for manual forensic inspection."""
    _validate_text_input(text)
    sample = text[:500]
    return [(shift, caesar_shift(sample, shift).output_text) for shift in range(26)]


def rot13(text: str) -> CtfTransformResult:
    res = caesar_shift(text, 13)
    return CtfTransformResult(
        operation="ROT13",
        output_text=res.output_text,
        detail="Applied symmetric 13-letter rotation.",
    )


def controlled_xor(
    *,
    input_text: str,
    input_format: str,
    key_text: str,
    key_format: str,
) -> CtfTransformResult:
    """Apply controlled single-byte or repeating-key XOR for benign CTF/encoding analysis."""
    _validate_text_input(input_text)
    _validate_text_input(key_text)

    if input_format == "hex":
        compact = "".join(input_text.strip().replace("0x", "").split())
        if not compact or len(compact) % 2 != 0:
            raise ValidationError(
                "XOR hex input must have even length.",
                user_message="Hex input must have an even number of hex characters.",
            )
        try:
            payload_bytes = bytes.fromhex(compact)
        except ValueError as exc:
            raise ValidationError(
                "Invalid XOR hex input.",
                user_message="XOR input is not valid hexadecimal.",
            ) from exc
    elif input_format == "utf-8":
        payload_bytes = input_text.encode("utf-8")
    else:
        raise ValidationError("Unsupported input format.", user_message="Select utf-8 or hex.")

    if key_format == "hex":
        k_compact = "".join(key_text.strip().replace("0x", "").split())
        if not k_compact or len(k_compact) % 2 != 0:
            raise ValidationError(
                "XOR hex key must have even length.",
                user_message="XOR hex key must have an even number of hex digits.",
            )
        try:
            key_bytes = bytes.fromhex(k_compact)
        except ValueError as exc:
            raise ValidationError(
                "Invalid XOR hex key.",
                user_message="XOR key is not valid hexadecimal.",
            ) from exc
    elif key_format == "utf-8":
        key_bytes = key_text.encode("utf-8")
    else:
        raise ValidationError("Unsupported key format.", user_message="Select utf-8 or hex key.")

    if not key_bytes or len(key_bytes) > 256:
        raise ValidationError(
            "XOR key must be 1 to 256 bytes.",
            user_message="XOR key must be between 1 and 256 bytes.",
        )

    out_bytes = bytes(b ^ key_bytes[idx % len(key_bytes)] for idx, b in enumerate(payload_bytes))
    printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in out_bytes)
    hex_out = out_bytes.hex()
    return CtfTransformResult(
        operation="Controlled XOR",
        output_text=f"ASCII preview: {printable}\nHex output:    {hex_out}",
        detail=f"XORed {len(payload_bytes)} byte(s) with {len(key_bytes)}-byte key.",
    )


def inspect_string_stats(text: str) -> dict[str, str]:
    """Compute character count, UTF-8 byte count, Shannon entropy, and reversed preview."""
    _validate_text_input(text)
    raw = text.encode("utf-8")
    counts = Counter(raw)
    total = len(raw)
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return {
        "characters": str(len(text)),
        "utf8_bytes": str(total),
        "unique_bytes": str(len(counts)),
        "shannon_entropy": f"{entropy:.3f} bits/byte",
        "reversed_preview": text[::-1][:120],
    }


def _flag_hash(flag: str) -> str:
    return hashlib.sha256(flag.strip().encode("utf-8")).hexdigest()


CTF_CHALLENGES: tuple[CtfChallenge, ...] = (
    CtfChallenge(
        challenge_id="CTF-01",
        title="Signal Telemetry Layer",
        category="Encoding",
        difficulty="Beginner",
        prompt="Decode the Base64-encoded beacon string recovered from a mock diagnostic log.",
        artifact="ZmxhZ3tiYXNlNjRfdGVsZW1ldHJ5X2NsZWFufQ==",
        hints=(
            "Trailing '==' padding strongly suggests Base64 encoding.",
            "Paste the artifact into Base64 Decode in the workbench above.",
            "The flag begins with 'flag{base64_'.",
        ),
        expected_flag_sha256=_flag_hash("flag{base64_telemetry_clean}"),
        explanation=(
            "Base64 maps 3 binary bytes into 4 ASCII characters and is an encoding, not encryption."
        ),
    ),
    CtfChallenge(
        challenge_id="CTF-02",
        title="Packet Nibbles",
        category="Hexadecimal",
        difficulty="Beginner",
        prompt=(
            "Convert this hexadecimal payload captured from a benign test packet back into ASCII."
        ),
        artifact="66 6c 61 67 7b 68 65 78 5f 64 75 6d 70 5f 64 65 63 6f 64 65 64 7d",
        hints=(
            "Notice pairs of hex bytes starting with 66 6c 61 67 ('flag').",
            "Use Hex Decode in the encoder bench.",
            "Spaces between byte pairs are automatically ignored.",
        ),
        expected_flag_sha256=_flag_hash("flag{hex_dump_decoded}"),
        explanation=(
            "Hexadecimal represents each byte using two base-16 nibbles (0x66='f', 0x6c='l', etc.)."
        ),
    ),
    CtfChallenge(
        challenge_id="CTF-03",
        title="Orbital Shift",
        category="Classical Cipher",
        difficulty="Easy",
        prompt="A legacy note was rotated with a symmetric letter substitution. Recover the flag.",
        artifact="synt{ebg13_vf_abg_rapelcgvba}",
        hints=(
            "Notice the prefix 'synt{' has 4 letters like 'flag{'.",
            "Check the offset between 's' and 'f', or test ROT13.",
            "ROT13 is its own inverse: applying +13 again recovers the original text.",
        ),
        expected_flag_sha256=_flag_hash("flag{rot13_is_not_encryption}"),
        explanation=(
            "ROT13 shifts each ASCII letter by 13 places; braces and digits stay untouched."
        ),
    ),
    CtfChallenge(
        challenge_id="CTF-04",
        title="Single-Byte Mask",
        category="XOR Analysis",
        difficulty="Intermediate",
        prompt=(
            "This hex buffer was XORed with a single repeating byte key "
            "(hint: between 0x40 and 0x45). Use Controlled XOR to recover the flag."
        ),
        artifact="242e2325393a2d301d312b2c252e271d29273b3f",
        hints=(
            "Set Input Format to 'hex' and Key Format to 'hex'.",
            (
                "Since the first plaintext byte is 'f' (0x66) and first cipher byte is 0x24, "
                "compute 0x66 ^ 0x24."
            ),
            "0x66 ^ 0x24 = 0x42 ('B'). Try hex key 42.",
        ),
        expected_flag_sha256=_flag_hash("flag{xor_single_key}"),
        explanation=(
            "Known-plaintext XOR recovery: C[0] ^ P[0] = 0x24 ^ 0x66 = 0x42 "
            "reveals the single-byte key."
        ),
    ),
    CtfChallenge(
        challenge_id="CTF-05",
        title="Layered Dispatch",
        category="Multi-Stage",
        difficulty="Intermediate",
        prompt=(
            "A suspicious query parameter was URL-encoded after being Base64-encoded. "
            "Peel both layers in order."
        ),
        artifact="ZmxhZyU3QmNob3Bfc2VxdWVuY2UlN0Q%3D",
        hints=(
            "Notice '%3D' at the end — that is URL-encoded '='.",
            "First run URL Decode, then inspect the resulting string.",
            (
                "Decode URL first -> 'ZmxhZyU3QmNob3Bfc2VxdWVuY2UlN0Q=' -> "
                "Base64 Decode -> URL Decode again."
            ),
        ),
        expected_flag_sha256=_flag_hash("flag{chop_sequence}"),
        explanation=(
            "Real-world log artifacts frequently stack URL percent-encoding around Base64 tokens."
        ),
    ),
    CtfChallenge(
        challenge_id="CTF-06",
        title="Rotated Telemetry",
        category="Classical Cipher",
        difficulty="Intermediate",
        prompt=(
            "Use the Caesar Brute-Force Inspector to determine which rotation "
            "recovers readable English."
        ),
        artifact="msbn{jhzlhy_zopma_mpuk}",
        hints=(
            "Look at the 4-letter prefix 'msbn{' and compare with 'flag{'.",
            "Paste the string into Caesar Brute-Force Inspector and scan all 26 shifts.",
            "Shift +19 (equivalently -7) restores 'flag{...}'.",
        ),
        expected_flag_sha256=_flag_hash("flag{caesar_shift_find}"),
        explanation=(
            "Caesar ciphers have a keyspace of only 25 non-trivial shifts, "
            "making exhaustive inspection instant."
        ),
    ),
)


def list_ctf_challenges() -> tuple[CtfChallenge, ...]:
    """Return built-in interactive CTF challenges."""
    return CTF_CHALLENGES


def verify_ctf_flag(challenge_id: str, submitted_flag: str) -> CtfAttemptResult:
    """Verify a submitted CTF flag in constant time using SHA-256."""
    cleaned = submitted_flag.strip()
    if not cleaned:
        raise ValidationError(
            "Flag submission cannot be empty.", user_message="Enter a flag first."
        )

    challenge = next((c for c in CTF_CHALLENGES if c.challenge_id == challenge_id), None)
    if challenge is None:
        raise ValidationError(
            f"Unknown challenge {challenge_id!r}.",
            user_message="Selected CTF challenge was not found.",
        )

    submitted_digest = _flag_hash(cleaned)
    if hmac.compare_digest(submitted_digest, challenge.expected_flag_sha256):
        return CtfAttemptResult(
            correct=True,
            message=f"Verified! Flag accepted for {challenge.challenge_id} ({challenge.title}).",
            explanation=challenge.explanation,
        )
    return CtfAttemptResult(
        correct=False,
        message="Incorrect flag. Review the hints and encoding order, then retry.",
        explanation=None,
    )
