"""Unit tests for Hash Laboratory and CTF & Encoding Lab modules."""

from __future__ import annotations

import hashlib
import io

import pytest

from forensight.domain.exceptions import ValidationError
from forensight.forensics.ctf import (
    caesar_bruteforce,
    caesar_shift,
    controlled_xor,
    decode_base64,
    decode_binary,
    decode_hex,
    decode_url,
    encode_base64,
    encode_binary,
    encode_hex,
    encode_url,
    inspect_string_stats,
    list_ctf_challenges,
    rot13,
    verify_ctf_flag,
)
from forensight.forensics.hashing import (
    constant_time_compare_digests,
    controlled_dictionary_lookup,
    export_manifest_csv,
    export_manifest_json,
    hash_bytes,
    hash_stream,
    hash_text,
    identify_hash_format,
    import_manifest,
)


@pytest.mark.unit
def test_hashing_bytes_stream_and_text_match_stdlib() -> None:
    payload = b"forensight-evidence-block" * 200
    b_res = hash_bytes(payload)
    s_res = hash_stream(io.BytesIO(payload))
    t_res = hash_text(payload.decode("utf-8"))

    expected_sha256 = hashlib.sha256(payload).hexdigest()
    expected_sha1 = hashlib.sha1(payload).hexdigest()
    expected_md5 = hashlib.md5(payload).hexdigest()

    assert b_res.sha256 == s_res.sha256 == t_res.sha256 == expected_sha256
    assert b_res.sha1 == s_res.sha1 == t_res.sha1 == expected_sha1
    assert b_res.md5 == s_res.md5 == t_res.md5 == expected_md5
    assert b_res.byte_size == len(payload)


@pytest.mark.unit
def test_constant_time_compare_and_validation() -> None:
    d = hashlib.sha256(b"abc").hexdigest()
    assert constant_time_compare_digests(d.upper(), f"  {d}  ") is True
    assert constant_time_compare_digests(d, "0" * 64) is False

    with pytest.raises(ValidationError):
        constant_time_compare_digests("", d)
    with pytest.raises(ValidationError):
        constant_time_compare_digests("not-hex!", d)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("sample", "expected_algo"),
    [
        ("d41d8cd98f00b204e9800998ecf8427e", "MD5"),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1"),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256"),
        ("a" * 56, "SHA-224 / SHA3-224"),
        ("a" * 96, "SHA-384 / SHA3-384"),
        ("a" * 128, "SHA-512"),
        ("deadbeef", "CRC32 / Adler32"),
        ("$2b$12$" + "a" * 53, "bcrypt"),
        ("$argon2id$v=19$m=65536,t=3,p=4$salt$hash", "Argon2"),
        ("scrypt$16384$8$1$salt$hash", "scrypt (FORENSIGHT)"),
        ("weird-unstructured-token", "Unknown / Non-standard"),
    ],
)
def test_identify_hash_format_candidates(sample: str, expected_algo: str) -> None:
    res = identify_hash_format(sample)
    algos = [c.algorithm for c in res.candidates]
    assert expected_algo in algos


@pytest.mark.unit
def test_identify_hash_format_rejects_empty() -> None:
    with pytest.raises(ValidationError):
        identify_hash_format("   ")


@pytest.mark.unit
def test_controlled_dictionary_lookup() -> None:
    sha256_hit = hashlib.sha256(b"forensight").hexdigest()
    sha1_hit = hashlib.sha1(b"evidence").hexdigest()
    md5_hit = hashlib.md5(b"integrity").hexdigest()

    assert controlled_dictionary_lookup(sha256_hit).plaintext == "forensight"
    assert controlled_dictionary_lookup(sha1_hit).plaintext == "evidence"
    assert controlled_dictionary_lookup(md5_hit).plaintext == "integrity"

    miss = controlled_dictionary_lookup("f" * 64)
    assert miss.matched is False
    assert miss.plaintext is None

    with pytest.raises(ValidationError):
        controlled_dictionary_lookup("abcd")


@pytest.mark.unit
def test_manifest_json_and_csv_roundtrip_and_invalid_inputs() -> None:
    d = hash_bytes(b"artifact")
    from forensight.domain.models import HashManifestEntry

    entries = [
        HashManifestEntry(
            filename="artifact.bin",
            byte_size=d.byte_size,
            md5=d.md5,
            sha1=d.sha1,
            sha256=d.sha256,
        )
    ]
    js = export_manifest_json(entries)
    csv_txt = export_manifest_csv(entries)
    assert import_manifest(js) == entries
    assert import_manifest(csv_txt) == entries

    for bad in ["", "{bad json", '{"entries": "not-list"}', "a,b\n1,2", "filename,sha256\nx,bad"]:
        with pytest.raises(ValidationError):
            import_manifest(bad)


@pytest.mark.unit
def test_ctf_encodings_and_validation() -> None:
    sample = "FORENSIGHT_2.0!"
    assert decode_base64(encode_base64(sample).output_text).output_text == sample
    assert (
        decode_base64(encode_base64(sample, url_safe=True).output_text, url_safe=True).output_text
        == sample
    )
    assert decode_hex(encode_hex(sample).output_text).output_text == sample
    assert decode_binary(encode_binary(sample).output_text).output_text == sample
    assert decode_url(encode_url("a=1&b={test}").output_text).output_text == "a=1&b={test}"

    rotated = caesar_shift("Flag{Test}", 5).output_text
    assert caesar_shift(rotated, -5).output_text == "Flag{Test}"
    assert rot13(rot13("Hello{123}").output_text).output_text == "Hello{123}"
    assert len(caesar_bruteforce("abc")) == 26

    xor_res = controlled_xor(
        input_text="242e2325393a2d301d312b2c252e271d29273b3f",
        input_format="hex",
        key_text="42",
        key_format="hex",
    )
    assert "flag{xor_single_key}" in xor_res.output_text

    xor_utf8 = controlled_xor(
        input_text="hello",
        input_format="utf-8",
        key_text="key",
        key_format="utf-8",
    )
    assert "Hex output:" in xor_utf8.output_text

    stats = inspect_string_stats("abcabc")
    assert stats["characters"] == "6"

    for fn in (
        lambda: decode_base64("!!!not-base64!!!"),
        lambda: decode_base64("abc", url_safe=True),
        lambda: decode_base64("ab$d", url_safe=True),
        lambda: decode_hex("abc"),
        lambda: decode_hex("zzzz"),
        lambda: decode_hex("ff"),
        lambda: decode_binary("0101"),
        lambda: decode_binary("01010102"),
        lambda: decode_binary("11111111"),
        lambda: encode_base64(""),
        lambda: controlled_xor(
            input_text="zz", input_format="hex", key_text="42", key_format="hex"
        ),
        lambda: controlled_xor(
            input_text="aa", input_format="utf-8", key_text="zz", key_format="hex"
        ),
        lambda: controlled_xor(
            input_text="abc", input_format="hex", key_text="42", key_format="hex"
        ),
        lambda: controlled_xor(
            input_text="aa", input_format="bad", key_text="42", key_format="hex"
        ),
        lambda: controlled_xor(
            input_text="aa", input_format="utf-8", key_text="42", key_format="bad"
        ),
        lambda: controlled_xor(
            input_text="aa", input_format="utf-8", key_text="k" * 257, key_format="utf-8"
        ),
        lambda: verify_ctf_flag("CTF-01", "   "),
    ):
        with pytest.raises(ValidationError):
            fn()


@pytest.mark.unit
def test_ctf_challenges_end_to_end() -> None:
    challenges = list_ctf_challenges()
    assert len(challenges) >= 5
    solutions = {
        "CTF-01": "flag{base64_telemetry_clean}",
        "CTF-02": "flag{hex_dump_decoded}",
        "CTF-03": "flag{rot13_is_not_encryption}",
        "CTF-04": "flag{xor_single_key}",
        "CTF-05": "flag{chop_sequence}",
        "CTF-06": "flag{caesar_shift_find}",
    }
    for ch in challenges:
        res = verify_ctf_flag(ch.challenge_id, solutions[ch.challenge_id])
        assert res.correct is True
        assert res.explanation

    wrong = verify_ctf_flag("CTF-01", "flag{wrong}")
    assert wrong.correct is False
    with pytest.raises(ValidationError):
        verify_ctf_flag("CTF-999", "flag{x}")
