"""Where the connect page keeps which channels belong to which Claude.

One document per person ("home"), encrypted by the caller, in a private Vercel
Blob store. Writes are conditional on the version that was read, so two people
adding a channel at the same moment cannot erase each other's.
"""

import os

import httpx

API = "https://vercel.com/api/blob/"
API_VERSION = "13"


class StoreError(Exception):
    pass


def _credentials() -> tuple[str, str]:
    # vercel_blob_rw_<store>_<secret>, set by Vercel when a store is connected.
    parts = (token := os.environ.get("BLOB_READ_WRITE_TOKEN", "").strip()).split("_")
    if len(parts) < 5:
        raise StoreError("BLOB_READ_WRITE_TOKEN is not configured")
    return token, parts[3]


async def read(path: str, fresh: bool = True) -> tuple[bytes | None, str | None]:
    """The document and its version. Without fresh it may be a minute old."""
    token, store = _credentials()
    try:
        async with httpx.AsyncClient(timeout=10) as http:
            response = await http.get(
                f"https://{store}.private.blob.vercel-storage.com/{path}",
                params={"cache": "0"} if fresh else None,
                headers={"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"},
            )
    except httpx.HTTPError as e:
        raise StoreError(type(e).__name__) from e
    if response.status_code == 404:
        return None, None
    if response.status_code != 200:
        raise StoreError(f"read failed: HTTP {response.status_code}")
    return response.content, response.headers.get("etag", "").removeprefix("W/")


async def write(path: str, data: bytes, version: str | None) -> bool:
    """Save, unless the document changed since version. False means it did."""
    token, store = _credentials()
    headers = {
        "Authorization": f"Bearer {token}",
        "x-api-version": API_VERSION,
        "x-vercel-blob-store-id": store,
        "x-vercel-blob-access": "private",
        "x-content-type": "application/octet-stream",
        "x-add-random-suffix": "0",
        "x-allow-overwrite": "1" if version else "0",
        "x-cache-control-max-age": "60",
    }
    if version:
        headers["x-if-match"] = version
    try:
        async with httpx.AsyncClient(timeout=10) as http:
            response = await http.put(API, params={"pathname": path}, content=data, headers=headers)
    except httpx.HTTPError as e:
        raise StoreError(type(e).__name__) from e
    if response.status_code == 200:
        return True
    if response.status_code in (409, 412) or "already exists" in response.text:
        return False
    raise StoreError(f"write failed: HTTP {response.status_code}")
