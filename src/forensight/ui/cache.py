"""Deterministic Streamlit cache helpers keyed by SHA-256 and operation parameters."""

from __future__ import annotations

import hashlib

import streamlit as st

from forensight.config import (
    DEFAULT_MAX_IMAGE_PIXELS,
    DEFAULT_MAX_UPLOAD_BYTES,
    DEFAULT_STRINGS_MAX_RESULTS,
    DEFAULT_STRINGS_MAX_SECONDS,
    DEFAULT_ZIP_MAX_MEMBERS,
    DEFAULT_ZIP_MAX_RATIO,
    DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
)
from forensight.domain.models import HashDigestSet, MetadataReport, StringExtractionResult
from forensight.forensics.hashing import hash_bytes
from forensight.forensics.inspection import inspect_bytes
from forensight.forensics.strings import extract_strings


def sha256_cache_key(data: bytes) -> str:
    """Compute canonical SHA-256 key so deterministic operations avoid repeat work."""
    return hashlib.sha256(data).hexdigest()


@st.cache_data(show_spinner=False, max_entries=64)
def cached_hash_bytes(sha256_key: str, data: bytes) -> HashDigestSet:
    """Cache multi-algorithm digest computation keyed by SHA-256."""
    _ = sha256_key
    return hash_bytes(data)


@st.cache_data(show_spinner=False, max_entries=32)
def cached_inspect_bytes(
    sha256_key: str,
    filename: str,
    data: bytes,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    zip_max_members: int = DEFAULT_ZIP_MAX_MEMBERS,
    zip_max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    zip_max_ratio: float = DEFAULT_ZIP_MAX_RATIO,
) -> MetadataReport:
    """Cache deterministic metadata inspection keyed by SHA-256 and filename."""
    _ = sha256_key
    return inspect_bytes(
        filename=filename,
        data=data,
        max_upload_bytes=max_upload_bytes,
        max_image_pixels=max_image_pixels,
        zip_max_members=zip_max_members,
        zip_max_uncompressed_bytes=zip_max_uncompressed_bytes,
        zip_max_ratio=zip_max_ratio,
    )


@st.cache_data(show_spinner=False, max_entries=32)
def cached_extract_strings(
    sha256_key: str,
    data: bytes,
    min_length: int,
    max_results: int = DEFAULT_STRINGS_MAX_RESULTS,
    max_seconds: float = DEFAULT_STRINGS_MAX_SECONDS,
) -> StringExtractionResult:
    """Cache deterministic string extraction keyed by SHA-256 and min_length."""
    _ = sha256_key
    return extract_strings(
        data,
        min_length=min_length,
        max_results=max_results,
        max_seconds=max_seconds,
    )
