#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "click==8.4.2",
#     "requests==2.34.2",
#     "pycryptodome==3.23.0",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-27T00:00:00Z"
# ///
"""deezer-cli — read and edit your Deezer account from the terminal.

Deezer exposes two APIs and this CLI uses both, picking the cheapest one that
can answer:

* The **public REST API** (`api.deezer.com`) needs no auth and powers all
  discovery — search, tracks/albums/artists, an artist's top tracks / related
  artists / radio, and the global charts. Great for finding music.

* The **private web API** (`www.deezer.com/ajax/gw-light.php`, the same one the
  web player calls) is the only way to touch *your* account — favourites
  (likes), playlists, Flow recommendations, listening history. It authenticates
  with the browser `arl` cookie: a long-lived (~1 year) session token. Every
  write also needs a per-session CSRF `api_token`, obtained by first calling
  `deezer.getUserData` — this client fetches and caches it automatically.

The `arl` cookie is read straight from a locally logged-in Chromium browser
(Chrome/Arc/Brave/Edge/Dia) by decrypting its cookie store with the app's macOS
keychain key — the same trick notion-cli / rentalready-cli use — so there is
nothing to paste. `DEEZER_ARL` overrides.
"""

from __future__ import annotations

import csv as csvlib
import hashlib
import hmac
import io
import json as jsonlib
import logging
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import click
import requests
from Crypto.Cipher import AES, Blowfish
from Crypto.Protocol.KDF import PBKDF2

logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
log = logging.getLogger("dz")

PUBLIC_API = "https://api.deezer.com"
GW_LIGHT = "https://www.deezer.com/ajax/gw-light.php"
CONFIG_PATH = Path.home() / ".config" / "deezer-cli" / "config.json"

VAULT_DOCUMENT = "deezer-cli config.json"
# Album genre/release/label are immutable, so enrichment lookups are cached
# forever on disk — a re-run of `export-likes --enrich` only fetches new albums.
ALBUM_CACHE = Path.home() / ".cache" / "deezer-cli" / "albums.json"
# Every id the CLI resolves (track/artist/album/playlist -> name) is recorded
# here as a side effect of reads. Deezer ids are immutable, so there is no TTL;
# `resolve` reads this first and hits the API only for ids never seen.
IDS_CACHE = Path.home() / ".cache" / "deezer-cli" / "ids.json"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0 Safari/537.36"
)

# Chromium cookie stores this CLI knows how to open, in preference order:
# (label, cookie sqlite path, keychain service holding the AES key)
COOKIE_SOURCES = [
    ("chrome", "~/Library/Application Support/Google/Chrome/Default/Cookies", "Chrome Safe Storage"),
    ("chrome", "~/Library/Application Support/Google/Chrome/Profile 1/Cookies", "Chrome Safe Storage"),
    ("chrome", "~/Library/Application Support/Google/Chrome/Profile 2/Cookies", "Chrome Safe Storage"),
    ("arc", "~/Library/Application Support/Arc/User Data/Default/Cookies", "Arc Safe Storage"),
    ("brave", "~/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies", "Brave Safe Storage"),
    ("edge", "~/Library/Application Support/Microsoft Edge/Default/Cookies", "Microsoft Edge Safe Storage"),
    ("dia", "~/Library/Application Support/Dia/User Data/Default/Cookies", "Dia Safe Storage"),
]


# --------------------------------------------------------------------------- #
# Cookie extraction (decrypt a Chromium `v10` cookie with the keychain key)
# --------------------------------------------------------------------------- #
def _keychain_key(service: str) -> bytes | None:
    """Derive the AES key Chromium uses on macOS: PBKDF2(keychain secret)."""
    try:
        proc = subprocess.run(
            ["security", "find-generic-password", "-w", "-s", service],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    secret = proc.stdout.strip().encode()
    return PBKDF2(secret, b"saltysalt", 16, count=1003,
                  prf=lambda p, s: hmac.new(p, s, hashlib.sha1).digest())


def _decrypt_cookie(encrypted: bytes, key: bytes) -> str | None:
    """Decrypt a Chromium `v10`/`v11` AES-CBC cookie value."""
    if not encrypted or encrypted[:3] not in (b"v10", b"v11"):
        return None
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv=b" " * 16)
        dec = cipher.decrypt(encrypted[3:])
        dec = dec[: -dec[-1]]  # strip PKCS7 padding
        try:
            return dec.decode()
        except UnicodeDecodeError:
            # Chrome >= M118 prefixes a 32-byte sha256(domain); skip it.
            return dec[32:].decode(errors="replace")
    except (ValueError, IndexError):
        return None


def iter_arls():
    """Yield (source_label, arl) from every local Chromium cookie store holding
    a `.deezer.com` `arl` cookie."""
    for label, path, service in COOKIE_SOURCES:
        store = Path(path).expanduser()
        if not store.exists():
            continue
        key = _keychain_key(service)
        if not key:
            continue
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "Cookies"
            try:
                shutil.copy2(store, tmp)  # copy: the live DB is locked by the browser
                con = sqlite3.connect(f"file:{tmp}?immutable=1", uri=True)
                rows = con.execute(
                    "SELECT encrypted_value FROM cookies "
                    "WHERE host_key LIKE '%deezer.com' AND name='arl'"
                ).fetchall()
                con.close()
            except (OSError, sqlite3.Error):
                continue
        for (enc,) in rows:
            val = _decrypt_cookie(bytes(enc), key)
            if val:
                yield label, val


# --------------------------------------------------------------------------- #
# DRM decryption (Deezer "BF_CBC_STRIPE", reverse-engineered from the web
# player's decrypt worker)
#
# The signed CDN stream is a "stripe": Blowfish-CBC (8-byte blocks, fixed IV
# 0..7 re-armed per chunk) is applied to the first 2048 bytes of every
# 6144-byte group; all other bytes are already plaintext. The 16-byte key is
# MD5-hex of the *track id string* folded with two interleaved 8-byte
# constants. Verified byte-for-byte against the player's own worker.
# --------------------------------------------------------------------------- #
_DRM_EVEN = (0x61, 0x39, 0x76, 0x30, 0x77, 0x35, 0x65, 0x67)
_DRM_ODD = (0x31, 0x6E, 0x66, 0x7A, 0x63, 0x38, 0x6C, 0x34)
_DRM_IV = bytes(range(8))
_DRM_BLOCK = 2048
_DRM_CHUNK = 6144


def drm_key(track_id: str | int) -> bytes:
    """The 16-byte Blowfish key for a track (keyed by the track id string)."""
    h = hashlib.md5(str(track_id).encode()).hexdigest()
    return bytes(
        ord(h[i]) ^ ord(h[i + 16]) ^ (_DRM_ODD if i % 2 else _DRM_EVEN)[7 - i // 2]
        for i in range(16)
    )


def drm_decrypt(data: bytes, track_id: str | int) -> bytes:
    """Decrypt a BF_CBC_STRIPE stream (the inverse of the player worker)."""
    key = drm_key(track_id)
    out = bytearray(data)
    n = len(out)
    # The worker's loop is `i + block < len` (strict): a group whose 2048-byte
    # stripe would run exactly to the end is left untouched. Verified against
    # the real worker (a 2048-byte buffer is a no-op; 6144 decrypts blk0 only).
    for i in range(0, n - _DRM_BLOCK, _DRM_CHUNK):
        cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv=_DRM_IV)
        out[i:i + _DRM_BLOCK] = cipher.decrypt(bytes(out[i:i + _DRM_BLOCK]))
    return bytes(out)


# --------------------------------------------------------------------------- #
# Audio tagging (minimal ID3v2.4 for MP3, Vorbis comments for FLAC)
# --------------------------------------------------------------------------- #
def _syncsafe(n: int) -> bytes:
    """ID3v2.4 syncsafe integer (7 bits per byte)."""
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _id3v2_tag(title: str, artist: str, album: str) -> bytes:
    """A minimal ID3v2.4 header with TIT2/TPE1/TALB (UTF-16, BOM)."""
    frames = b""
    for fid, text in (("TIT2", title), ("TPE1", artist), ("TALB", album)):
        if not text:
            continue
        payload = b"\x01" + text.encode("utf-16")  # 0x01 = UTF-16 with BOM (ID3v2 spec)
        frames += fid.encode("ascii") + _syncsafe(len(payload)) + b"\x00\x00" + payload
    return b"ID3\x04\x00\x00" + _syncsafe(len(frames)) + frames


def _flac_tag(data: bytes, title: str, artist: str, album: str) -> bytes:
    """Fill (or insert) the VORBIS_COMMENT block with TITLE/ARTIST/ALBUM.

    Deezer's FLAC files carry the Vorbis comment in a type-4 metadata block
    (the one holding the 'reference libFLAC' vendor string); some encoders use
    type 3. We fill whichever exists (type 4 preferred) in place, preserving
    the block's 'last' flag; if neither is present we insert a type-4 block
    after STREAMINFO."""
    comments = [f"{k}={v}" for k, v in (("TITLE", title), ("ARTIST", artist),
                                        ("ALBUM", album)) if v]
    payload = struct.pack("<I", 0) + struct.pack("<I", len(comments))
    for c in comments:
        cb = c.encode("utf-8")
        payload += struct.pack("<I", len(cb)) + cb

    off, n = 4, len(data)
    found4 = found3 = None
    while off < n:
        hdr = data[off]
        ln = int.from_bytes(data[off + 1:off + 4], "big")
        t = hdr & 0x7F
        if t == 4 and found4 is None:
            found4 = (off, ln)
        elif t == 3 and found3 is None:
            found3 = (off, ln)
        off += 4 + ln
        if hdr & 0x80:
            break

    target = found4 or found3
    if target is not None:
        off, ln = target
        hdr = data[off]
        size = max(ln, len(payload))
        block = bytes([hdr]) + size.to_bytes(3, "big") \
            + payload.ljust(size, b"\x00")
        return data[:off] + block + data[off + 4 + ln:]

    # No Vorbis comment block — insert a type-4 one after STREAMINFO.
    hdr0 = data[4]
    ln0 = int.from_bytes(data[5:8], "big")
    insert_at = 8 + ln0
    if hdr0 & 0x80:  # STREAMINFO was the last block; it stops being last
        return data[:4] + bytes([hdr0 & 0x7F]) + data[5:insert_at] \
            + bytes([0x84]) + len(payload).to_bytes(3, "big") + payload
    return data[:insert_at] \
        + bytes([0x04]) + len(payload).to_bytes(3, "big") + payload \
        + data[insert_at:]


def _safe_filename(name: str) -> str:
    """Strip characters that are awkward in macOS/Windows filenames."""
    name = re.sub(r'[/\\:*?"<>|\x00-\x1f]', " ", name)
    return re.sub(r"\s+", " ", name).strip(" .") or "untitled"


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
def load_config() -> dict:
    config = vault_config()
    if config:
        return config
    if CONFIG_PATH.exists():
        try:
            return jsonlib.loads(CONFIG_PATH.read_text())
        except (OSError, ValueError):
            return {}
    return {}


def broker_helper() -> str:
    """Path of the `claudine-secret` vault broker, which most installs do not have."""
    return shutil.which("claudine-secret") or str(Path.home() / ".local/bin/claudine-secret")


def auth_broker(operation: str, config: dict | None = None) -> dict:
    """Use the shared vault broker without exposing credentials in arguments."""
    helper = broker_helper()
    args = [helper, "auth", operation, "deezer"]
    if operation == "status":
        args.append("--json")
    try:
        result = subprocess.run(
            args, input=jsonlib.dumps(config) if config is not None else None,
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode not in (0, 3) or not result.stdout.strip():
            return {}
        payload = jsonlib.loads(result.stdout)
        if operation == "load" and result.returncode != 0:
            return {}
        return payload if isinstance(payload, dict) else {}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {}


def vault_config() -> dict:
    """Prefer pending credentials and 1Password through the shared broker."""
    # A login made while the broker was absent must not revert to stale vault data.
    if CONFIG_PATH.with_suffix(".pending").exists() and CONFIG_PATH.exists():
        return jsonlib.loads(CONFIG_PATH.read_text())
    return auth_broker("load")


def save_config(cfg: dict) -> None:
    """Keep a protected working copy and sync successful login credentials."""
    import os
    import tempfile

    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    marker = CONFIG_PATH.with_suffix(".pending")
    marker.touch(mode=0o600)
    # Atomic replacement prevents truncated credentials after a crash.
    descriptor, temporary = tempfile.mkstemp(prefix=".auth-", dir=CONFIG_PATH.parent)
    try:
        with os.fdopen(descriptor, "w") as handle:
            handle.write(jsonlib.dumps(cfg, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, CONFIG_PATH)
    finally:
        Path(temporary).unlink(missing_ok=True)
    metadata = auth_broker("save", cfg)
    if metadata.get("source") == "vault" and not metadata.get("pending"):
        marker.unlink(missing_ok=True)
    elif Path(broker_helper()).exists():
        logging.getLogger(__name__).warning("Login saved locally; 1Password synchronization is pending.")



# --------------------------------------------------------------------------- #
# Deezer client
# --------------------------------------------------------------------------- #
class Deezer:
    """Deezer client: public REST for discovery, gw-light (arl cookie) for the
    account. The CSRF `api_token` is fetched lazily on the first write."""

    def __init__(self, arl: str | None = None, refresh=None):
        self.s = requests.Session()
        # Called once when the arl is rejected; returns a fresh arl or None.
        self.refresh = refresh
        self.s.headers["User-Agent"] = UA
        self.arl = arl
        if arl:
            self.s.cookies.set("arl", arl, domain=".deezer.com")
        self._api_token: str | None = None
        self._user: dict | None = None
        self._user_data: dict | None = None  # full getUserData response

    # -- public REST ------------------------------------------------------- #
    def public(self, path: str, params: dict | None = None) -> dict:
        r = self.s.get(f"{PUBLIC_API}/{path.lstrip('/')}", params=params, timeout=30)
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and data.get("error"):
            err = data["error"]
            raise click.ClickException(
                f"Deezer public API error: {err.get('type')}: {err.get('message')}"
            )
        return data

    # -- private gw-light -------------------------------------------------- #
    def gw(self, method: str, payload: dict | None = None,
           need_token: bool = True) -> dict:
        """Call a gw-light method. `deezer.getUserData` bootstraps the session
        and needs no prior token; everything else reuses the cached one."""
        if not self.arl:
            raise click.ClickException(NO_SESSION_MESSAGE)
        token = ""
        if need_token:
            token = self._ensure_token()
        params = {
            "method": method,
            "input": "3",
            "api_version": "1.0",
            "api_token": token,
        }
        r = self.s.post(GW_LIGHT, params=params, json=payload or {}, timeout=30)
        r.raise_for_status()
        data = r.json()
        errors = data.get("error")
        # gw-light returns errors as a dict {CODE: message} or [] when none.
        if errors:
            # A stale/invalid CSRF token surfaces as VALID_TOKEN_REQUIRED; refetch once.
            if isinstance(errors, dict) and "VALID_TOKEN_REQUIRED" in errors and need_token:
                self._api_token = None
                token = self._ensure_token()
                params["api_token"] = token
                r = self.s.post(GW_LIGHT, params=params, json=payload or {}, timeout=30)
                r.raise_for_status()
                data = r.json()
                errors = data.get("error")
            if errors:
                raise click.ClickException(f"Deezer gw error on {method}: {errors}")
        return data.get("results", {})

    def _ensure_token(self) -> str:
        if self._api_token:
            return self._api_token
        res = self.gw("deezer.getUserData", need_token=False)
        self._user_data = res
        self._user = res.get("USER", {})
        token = res.get("checkForm")
        uid = self._user.get("USER_ID")
        if not token or not uid or uid == 0:
            fresh = self.refresh() if self.refresh else None
            self.refresh = None
            if fresh and fresh != self.arl:
                self.arl = fresh
                self.s.cookies.set("arl", fresh, domain=".deezer.com")
                return self._ensure_token()
            raise click.ClickException("The Deezer session expired. " + NO_SESSION_MESSAGE)
        self._api_token = token
        return token

    def user_data(self) -> dict:
        self._ensure_token()
        return self._user or {}

    # -- DRM download (the web player's own flow) -------------------------- #
    def song_data(self, track_id: str | int) -> dict:
        """`song.getData` — the web player's per-track fetch. Returns
        TRACK_TOKEN, MD5_ORIGIN and display metadata (SNG_TITLE / ART_NAME /
        ALB_TITLE). Needs the arl session + CSRF token."""
        return self.gw("song.getData", {"SNG_ID": int(track_id)})

    def media_urls(self, track_tokens: list[str], fmt: str) -> list[dict]:
        """`{URL_MEDIA}/v1/get_url` — exchange track tokens for signed CDN
        URLs (~20 h). One call per format; returns one entry (with `sources`)
        per token, in request order."""
        ud = self.user_data()
        url_media = (self._user_data or {}).get("URL_MEDIA") \
            or "https://media.deezer.com"
        lic = ((ud.get("OPTIONS") or {}).get("license_token"))
        if not lic:
            raise click.ClickException(
                "No license_token in getUserData — the account may not be "
                "entitled to stream (check your subscription)."
            )
        r = self.s.post(
            f"{url_media}/v1/get_url",
            json={
                "license_token": lic,
                "media": [{"type": "FULL",
                           "formats": [{"cipher": "BF_CBC_STRIPE", "format": fmt}]}],
                "track_tokens": track_tokens,
            },
            timeout=30,
        )
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict) or "data" not in data:
            raise click.ClickException(f"get_url failed: {str(data)[:200]}")
        return data["data"]


# --------------------------------------------------------------------------- #
# Formatting helpers
# --------------------------------------------------------------------------- #
def _dur(seconds) -> str:
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "?:??"
    return f"{seconds // 60}:{seconds % 60:02d}"


def _harvest_ids(data) -> list[tuple]:
    """Pull (type, id, name) tuples out of any track/artist/album/playlist
    objects in an API payload (public lowercase or gw UPPER_SNAKE), so a read
    populates the id cache. Descends one level into obvious nested objects
    (a track's artist/album, an album's track list)."""
    out: list[tuple] = []

    def visit(obj):
        if isinstance(obj, list):
            for x in obj:
                visit(x)
            return
        if not isinstance(obj, dict):
            return
        # public shapes
        if "id" in obj and ("title" in obj or "name" in obj):
            t = obj.get("type")
            kind = {"artist": "artist", "album": "album", "playlist": "playlist",
                    "track": "track"}.get(t) or ("artist" if "name" in obj and "title" not in obj else "track")
            out.append((kind, str(obj["id"]), obj.get("title") or obj.get("name")))
            visit(obj.get("artist"))
            visit(obj.get("album"))
            visit((obj.get("tracks") or {}).get("data") if isinstance(obj.get("tracks"), dict) else None)
        # gw shapes
        if obj.get("SNG_ID"):
            out.append(("track", str(obj["SNG_ID"]), obj.get("SNG_TITLE")))
        if obj.get("ART_ID"):
            out.append(("artist", str(obj["ART_ID"]), obj.get("ART_NAME")))
        if obj.get("ALB_ID"):
            out.append(("album", str(obj["ALB_ID"]), obj.get("ALB_TITLE")))
        if obj.get("PLAYLIST_ID"):
            out.append(("playlist", str(obj["PLAYLIST_ID"]), obj.get("TITLE")))

    visit(data)
    return out


def _emit(rows: list[str], as_json: bool, data) -> None:
    _cache_ids(_harvest_ids(data))  # every read records the ids it resolved
    if as_json:
        click.echo(jsonlib.dumps(data, ensure_ascii=False, indent=2))
    else:
        click.echo("\n".join(rows))


def _fmt_track_public(t: dict) -> str:
    """One line for a public-API track object."""
    artist = (t.get("artist") or {}).get("name", "?")
    album = (t.get("album") or {}).get("title", "")
    tail = f"\t[{album}]" if album else ""
    return f"{t.get('id')}\t{artist} — {t.get('title')}\t{_dur(t.get('duration'))}{tail}"


def _fmt_track_gw(t: dict) -> str:
    """One line for a gw-light SNG object (UPPER_SNAKE keys)."""
    return (
        f"{t.get('SNG_ID')}\t{t.get('ART_NAME','?')} — {t.get('SNG_TITLE','?')}"
        f"\t{_dur(t.get('DURATION'))}\t[{t.get('ALB_TITLE','')}]"
    )


NO_SESSION_MESSAGE = (
    "Not connected to a Deezer account. Log in at https://www.deezer.com in Chrome, Arc, Brave, Edge or Dia "
    "on this computer, then retry: the session is read from the browser. If macOS asks to allow access "
    "to \"Chrome Safe Storage\" (or your browser's), click Always Allow. Or paste your arl cookie into "
    "the Deezer extension's settings (Claude Desktop → Settings → Extensions → Deezer). "
    "In a terminal: `deezer login`."
)


def env_arl() -> str | None:
    """$DEEZER_ARL; Claude Desktop passes an unfilled optional setting as its raw `${user_config.…}` template."""
    value = (os.environ.get("DEEZER_ARL") or "").strip()
    return None if not value or value.startswith("${") else value


def browser_session(source: str | None = None) -> tuple[str, str, dict] | None:
    """(browser, arl, user) for the first browser `arl` cookie Deezer accepts, saved for later runs."""
    for label, arl in iter_arls():
        if source and label != source:
            continue
        try:
            user = Deezer(arl).user_data()
        except click.ClickException:
            continue
        if user.get("USER_ID"):
            save_config({"arl": arl, "source": label})
            return label, arl, user
    return None


def get_client(require_account: bool = False) -> Deezer:
    """Build a client from $DEEZER_ARL, else the saved config, else (for account commands) the browser."""
    arl = env_arl()
    if arl:
        return Deezer(arl)
    arl = load_config().get("arl")
    if not require_account:
        return Deezer(arl)
    if not arl:
        found = browser_session()
        if found is None:
            raise click.ClickException(NO_SESSION_MESSAGE)
        arl = found[1]
    # A saved arl that expired is replaced by the browser's current one.
    return Deezer(arl, refresh=lambda: (browser_session() or (None, None))[1])


# --------------------------------------------------------------------------- #
# Name -> id resolution (commands accept names anywhere an id is expected)
# --------------------------------------------------------------------------- #
def _is_id(ref) -> bool:
    """Numeric refs are Deezer ids; anything else is a name to search for."""
    return str(ref).isdigit()


def _match_track_in(tracks: list[dict], ref: str, where: str) -> dict:
    """Find exactly one gw track by name inside an already-fetched collection
    (your likes, a playlist). An exact title match wins; otherwise a unique
    'artist — title' substring. Ambiguity or no hit is an error — a removal
    must never guess."""
    q = ref.lower()
    exact = [t for t in tracks if (t.get("SNG_TITLE") or "").lower() == q]
    matches = exact or [
        t for t in tracks
        if q in f"{t.get('ART_NAME', '')} — {t.get('SNG_TITLE', '')}".lower()
    ]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise click.ClickException(f'"{ref}" not found in {where}.')
    listing = "\n".join("  " + _fmt_track_gw(t) for t in matches)
    raise click.ClickException(
        f'"{ref}" matches several tracks in {where}:\n{listing}\nUse the id.')


def _match_playlist_in(playlists: list[dict], ref: str) -> dict | None:
    """Find one playlist by title in your (owned + followed) list: exact
    case-insensitive match first, then a unique substring. None if no hit;
    ambiguity is an error listing the candidates."""
    q = ref.lower()
    exact = [p for p in playlists if (p.get("TITLE") or "").lower() == q]
    matches = exact or [p for p in playlists if q in (p.get("TITLE") or "").lower()]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        return None
    listing = "\n".join(f"  {p.get('PLAYLIST_ID')}\t{p.get('TITLE')}" for p in matches)
    raise click.ClickException(
        f'"{ref}" matches several of your playlists:\n{listing}\nUse the id.')


def _search_top(dz: Deezer, kind: str, query: str) -> dict:
    """Top public-search hit for a name; error if nothing matches."""
    path = "search" if kind == "track" else f"search/{kind}"
    data = dz.public(path, {"q": query, "limit": 1}).get("data", [])
    _cache_ids(_harvest_ids(data))
    if not data:
        raise click.ClickException(f'No {kind} found for "{query}".')
    return data[0]


def resolve_ref(dz: Deezer, ref: str, kind: str) -> str:
    """Turn a track/artist/album ref (numeric id OR name) into an id. Names go
    through public search, picking the top hit; the pick is logged to stderr
    so a wrong guess is visible and correctable."""
    if _is_id(ref):
        return str(ref)
    top = _search_top(dz, kind, ref)
    name = top.get("title") or top.get("name") or "?"
    by = (top.get("artist") or {}).get("name")
    label = f"{by} — {name}" if by else name
    log.info(f'"{ref}" → {kind} {top["id"]} ({label})')
    return str(top["id"])


def resolve_playlist_ref(dz: Deezer, ref: str, search_fallback: bool = True) -> str:
    """Turn a playlist ref (numeric id OR name) into an id. Names match your
    own + followed playlists by title; unknown titles fall back to public
    search unless `search_fallback` is off (destructive commands only ever
    target your own list)."""
    if _is_id(ref):
        return str(ref)
    uid = dz.user_data().get("USER_ID")
    res = dz.gw("deezer.pageProfile", {"user_id": uid, "tab": "playlists", "nb": 500})
    mine = ((res.get("TAB") or {}).get("playlists") or {}).get("data", [])
    hit = _match_playlist_in(mine, ref)
    if hit:
        log.info(f'"{ref}" → playlist {hit["PLAYLIST_ID"]} ({hit.get("TITLE")})')
        return str(hit["PLAYLIST_ID"])
    if not search_fallback:
        raise click.ClickException(f'"{ref}" matches none of your playlists.')
    top = _search_top(dz, "playlist", ref)
    log.info(f'"{ref}" → playlist {top["id"]} ({top.get("title")}, public search)')
    return str(top["id"])


# --------------------------------------------------------------------------- #
# Likes export helpers
# --------------------------------------------------------------------------- #
def _all_favorites(dz: Deezer) -> list[dict]:
    """Every liked track, paginated (the API caps a page at ~2000)."""
    uid = dz.user_data().get("USER_ID")
    out, start, page = [], 0, 2000
    while True:
        res = dz.gw("favorite_song.getList", {"user_id": uid, "start": start, "nb": page})
        batch = res.get("data", [])
        out.extend(batch)
        total = res.get("total", len(out))
        start += len(batch)
        if not batch or start >= total:
            break
    return out


def _load_ids_cache() -> dict:
    if IDS_CACHE.exists():
        try:
            return jsonlib.loads(IDS_CACHE.read_text())
        except (OSError, ValueError):
            return {}
    return {}


def _cache_ids(entries: list[tuple]) -> None:
    """Record resolved ids as {"<type>:<id>": name}. `entries` are (type, id,
    name) tuples; ids are namespaced by type since a track and an artist can
    share a numeric id. Best-effort — never fails a read."""
    if not entries:
        return
    try:
        cache = _load_ids_cache()
        for kind, _id, name in entries:
            if _id is None or name is None:
                continue
            cache[f"{kind}:{_id}"] = name
        IDS_CACHE.parent.mkdir(parents=True, exist_ok=True)
        IDS_CACHE.write_text(jsonlib.dumps(cache, ensure_ascii=False))
    except OSError:
        pass


def _load_album_cache() -> dict:
    if ALBUM_CACHE.exists():
        try:
            return jsonlib.loads(ALBUM_CACHE.read_text())
        except (OSError, ValueError):
            return {}
    return {}


def _save_album_cache(cache: dict) -> None:
    try:
        ALBUM_CACHE.parent.mkdir(parents=True, exist_ok=True)
        ALBUM_CACHE.write_text(jsonlib.dumps(cache))
    except OSError:
        pass  # cache is best-effort


def _enrich_albums(dz: Deezer, album_ids: list[str]) -> dict:
    """Map album_id -> {genre_id, genres, album_release, label}, hitting the
    public album API only for ids not already on disk. Honours 429 backoff."""
    cache = _load_album_cache()
    todo = [a for a in album_ids if str(a) not in cache]
    with click.progressbar(todo, label=f"Enriching {len(todo)} new albums") as bar:
        for i, aid in enumerate(bar):
            try:
                a = dz.public(f"album/{aid}")
                cache[str(aid)] = {
                    "genre_id": a.get("genre_id"),
                    "genres": [g["name"] for g in (a.get("genres") or {}).get("data", [])],
                    "album_release": a.get("release_date"),
                    "label": a.get("label"),
                }
            except (click.ClickException, requests.RequestException):
                cache[str(aid)] = {}  # negative-cache so a re-run skips it
            if i % 50 == 49:
                _save_album_cache(cache)  # checkpoint against interruption
                time.sleep(1)  # stay under the public API's ~50 req / 5 s ceiling
    _save_album_cache(cache)
    return cache


def _like_export_row(t: dict, album_meta: dict | None) -> dict:
    """Flatten a liked-track record (+ optional album enrichment) for export."""
    explicit = (t.get("EXPLICIT_TRACK_CONTENT") or {}).get("EXPLICIT_LYRICS_STATUS")
    ts = t.get("DATE_ADD")
    row = {
        "track_id": t.get("SNG_ID"),
        "title": t.get("SNG_TITLE"),
        "artist_id": t.get("ART_ID"),
        "artist": t.get("ART_NAME"),
        "album_id": t.get("ALB_ID"),
        "album": t.get("ALB_TITLE"),
        "duration_s": t.get("DURATION"),
        "rank": t.get("RANK_SNG"),
        "explicit": explicit,
        "track_release": t.get("DATE_START"),
        "date_added": (time.strftime("%Y-%m-%d", time.gmtime(int(ts))) if ts else None),
        "date_added_ts": ts,
    }
    if album_meta is not None:
        m = album_meta.get(str(t.get("ALB_ID"))) or {}
        row["genre_id"] = m.get("genre_id")
        row["genres"] = "; ".join(m.get("genres", [])) or None
        row["album_release"] = m.get("album_release")
        row["label"] = m.get("label")
    return row


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
@click.group(context_settings={"help_option_names": ["-h", "--help"]}, epilog="\b\nExamples:\n  deezer search \"daft punk\" --limit 5\n  deezer likes --json\n  deezer login")
def cli():
    """Deezer from the terminal: search & discover (public API), manage likes
    and playlists, and download DRM-free MP3/FLAC files (your account via the
    browser arl cookie)."""


# -- auth -------------------------------------------------------------------- #
@cli.command(epilog="\b\nExamples:\n  deezer login\n  deezer login --source arc")
@click.option("--source", help="Only try this browser (chrome/arc/brave/edge/dia).")
def login(source):
    """Import the `arl` cookie from a locally logged-in browser and validate it."""
    found = browser_session(source)
    if found is None:
        raise click.ClickException(
            "No valid `arl` cookie found in any local browser. Log into deezer.com "
            "in Chrome/Arc/Brave/Edge/Dia first, then re-run `deezer login`."
        )
    label, _, u = found
    name = u.get("BLOG_NAME") or u.get("FIRSTNAME") or u.get("USER_ID")
    click.echo(f"Logged in as {name} (id {u['USER_ID']}) via {label}. Saved to {CONFIG_PATH}.")


@cli.command(epilog="\b\nExamples:\n  deezer auth")
@click.option("--arl", prompt=True, hide_input=True,
              help="Paste the arl cookie value (deezer.com → devtools → cookies).")
def auth(arl):
    """Manually store an `arl` cookie value (fallback when `login` can't read it)."""
    dz = Deezer(arl.strip())
    u = dz.user_data()
    save_config({"arl": arl.strip(), "source": "manual"})
    name = u.get("BLOG_NAME") or u.get("FIRSTNAME") or u.get("USER_ID")
    click.echo(f"Logged in as {name} (id {u['USER_ID']}). Saved to {CONFIG_PATH}.")


@cli.command(epilog="\b\nExamples:\n  deezer whoami\n  deezer whoami --json")
@click.option("--json", "as_json", is_flag=True)
def whoami(as_json):
    """Show the logged-in account."""
    dz = get_client(require_account=True)
    u = dz.user_data()
    data = {
        "user_id": u.get("USER_ID"),
        "name": u.get("BLOG_NAME"),
        "first_name": u.get("FIRSTNAME"),
        "email": u.get("EMAIL"),
        "country": u.get("COUNTRY"),
        "offer": (u.get("OFFER_NAME") or (u.get("OPTIONS") or {}).get("license_country")),
    }
    rows = [f"{k}: {v}" for k, v in data.items() if v is not None]
    _emit(rows, as_json, data)


# -- discovery (public API) -------------------------------------------------- #
@cli.command(epilog="\b\nExamples:\n  deezer search \"daft punk\"\n  deezer search \"random access\" --type album --limit 5")
@click.argument("query")
@click.option("--type", "kind", type=click.Choice(["track", "album", "artist", "playlist"]),
              default="track", help="What to search for (default: track).")
@click.option("--limit", default=25, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def search(query, kind, limit, as_json):
    """Search Deezer's catalogue (no login needed)."""
    dz = get_client()
    path = "search" if kind == "track" else f"search/{kind}"
    data = dz.public(path, {"q": query, "limit": limit}).get("data", [])
    rows = []
    for item in data:
        if kind == "track":
            rows.append(_fmt_track_public(item))
        elif kind == "album":
            rows.append(f"{item['id']}\t{(item.get('artist') or {}).get('name','?')} — "
                        f"{item.get('title')}\t{item.get('nb_tracks','?')} tracks")
        elif kind == "artist":
            rows.append(f"{item['id']}\t{item.get('name')}\t{item.get('nb_fan','?')} fans")
        else:  # playlist
            rows.append(f"{item['id']}\t{item.get('title')}\t{item.get('nb_tracks','?')} tracks"
                        f"\tby {(item.get('user') or {}).get('name','?')}")
    _emit(rows or ["(no results)"], as_json, data)


@cli.command(epilog="\b\nExamples:\n  deezer track 3135553\n  deezer track \"one more time daft punk\" --json")
@click.argument("ref", metavar="TRACK")
@click.option("--json", "as_json", is_flag=True)
def track(ref, as_json):
    """Show a track's details (by id or name)."""
    dz = get_client()
    t = dz.public(f"track/{resolve_ref(dz, ref, 'track')}")
    rows = [
        f"{t.get('id')}\t{(t.get('artist') or {}).get('name')} — {t.get('title')}",
        f"album: {(t.get('album') or {}).get('title')}",
        f"duration: {_dur(t.get('duration'))}",
        f"release: {t.get('release_date')}",
        f"bpm: {t.get('bpm')}  rank: {t.get('rank')}",
        f"isrc: {t.get('isrc')}",
        f"link: {t.get('link')}",
    ]
    _emit(rows, as_json, t)


@cli.command(epilog="\b\nExamples:\n  deezer album \"random access memories\"\n  deezer album 302127 --json")
@click.argument("ref", metavar="ALBUM")
@click.option("--json", "as_json", is_flag=True)
def album(ref, as_json):
    """Show an album and its track list (by id or name)."""
    dz = get_client()
    a = dz.public(f"album/{resolve_ref(dz, ref, 'album')}")
    rows = [
        f"{a.get('id')}\t{(a.get('artist') or {}).get('name')} — {a.get('title')}",
        f"released {a.get('release_date')}  ·  {a.get('nb_tracks')} tracks  ·  "
        f"{a.get('fans')} fans",
        "",
    ]
    for t in (a.get("tracks") or {}).get("data", []):
        rows.append(_fmt_track_public(t))
    _emit(rows, as_json, a)


@cli.command(epilog="\b\nExamples:\n  deezer artist \"daft punk\"\n  deezer artist 27 --json")
@click.argument("ref", metavar="ARTIST")
@click.option("--json", "as_json", is_flag=True)
def artist(ref, as_json):
    """Show an artist's profile (by id or name)."""
    dz = get_client()
    a = dz.public(f"artist/{resolve_ref(dz, ref, 'artist')}")
    rows = [
        f"{a.get('id')}\t{a.get('name')}",
        f"{a.get('nb_fan')} fans  ·  {a.get('nb_album')} albums",
        f"link: {a.get('link')}",
    ]
    _emit(rows, as_json, a)


@cli.command(name="artist-top", epilog="\b\nExamples:\n  deezer artist-top \"daft punk\"\n  deezer artist-top 27 --limit 10 --json")
@click.argument("ref", metavar="ARTIST")
@click.option("--limit", default=25, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def artist_top(ref, limit, as_json):
    """An artist's most popular tracks (by id or name)."""
    dz = get_client()
    aid = resolve_ref(dz, ref, "artist")
    data = dz.public(f"artist/{aid}/top", {"limit": limit}).get("data", [])
    _emit([_fmt_track_public(t) for t in data] or ["(none)"], as_json, data)


@cli.command(name="artist-related", epilog="\b\nExamples:\n  deezer artist-related 27\n  deezer artist-related \"daft punk\" --limit 5")
@click.argument("ref", metavar="ARTIST")
@click.option("--limit", default=20, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def artist_related(ref, limit, as_json):
    """Artists similar to this one (by id or name) — a discovery jump-off."""
    dz = get_client()
    aid = resolve_ref(dz, ref, "artist")
    data = dz.public(f"artist/{aid}/related", {"limit": limit}).get("data", [])
    rows = [f"{a['id']}\t{a.get('name')}\t{a.get('nb_fan','?')} fans" for a in data]
    _emit(rows or ["(none)"], as_json, data)


@cli.command(name="artist-radio", epilog="\b\nExamples:\n  deezer artist-radio 27\n  deezer artist-radio \"daft punk\" --limit 10 --json")
@click.argument("ref", metavar="ARTIST")
@click.option("--limit", default=25, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def artist_radio(ref, limit, as_json):
    """A radio-style track mix seeded from an artist (by id or name)."""
    dz = get_client()
    aid = resolve_ref(dz, ref, "artist")
    data = dz.public(f"artist/{aid}/radio", {"limit": limit}).get("data", [])
    _emit([_fmt_track_public(t) for t in data] or ["(none)"], as_json, data)


@cli.command(epilog="\b\nExamples:\n  deezer chart\n  deezer chart --limit 10 --json")
@click.option("--limit", default=25, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def chart(limit, as_json):
    """The global top-tracks chart."""
    dz = get_client()
    data = dz.public("chart", {"limit": limit}).get("tracks", {}).get("data", [])
    _emit([_fmt_track_public(t) for t in data] or ["(none)"], as_json, data)


# -- account: likes ---------------------------------------------------------- #
@cli.command(epilog="\b\nExamples:\n  deezer likes\n  deezer likes --oldest --limit 100\n  deezer likes --json")
@click.option("--limit", default=50, show_default=True)
@click.option("--oldest", is_flag=True,
              help="Oldest likes first (default is most-recently-liked first).")
@click.option("--json", "as_json", is_flag=True)
def likes(limit, oldest, as_json):
    """List your liked (favourite) tracks, most-recently-liked first."""
    dz = get_client(require_account=True)
    uid = dz.user_data().get("USER_ID")
    # The API returns favourites oldest-first, so to show the newest we fetch the
    # tail (start = total - limit) and reverse it. `total` comes back on any page.
    first = dz.gw("favorite_song.getList", {"user_id": uid, "start": 0, "nb": limit})
    total = first.get("total", 0)
    if oldest or total <= limit:
        data = first.get("data", [])[:limit]
        if not oldest:
            data = sorted(data, key=lambda t: t.get("DATE_ADD", 0), reverse=True)
    else:
        tail = dz.gw("favorite_song.getList",
                     {"user_id": uid, "start": max(0, total - limit), "nb": limit})
        data = sorted(tail.get("data", []),
                      key=lambda t: t.get("DATE_ADD", 0), reverse=True)
    _emit([_fmt_track_gw(t) for t in data] or ["(no likes)"], as_json, data)


@cli.command(epilog="\b\nExamples:\n  deezer like \"veridis quo daft punk\"\n  deezer like 3135553 3135563")
@click.argument("tracks", nargs=-1, required=True, metavar="TRACK...")
def like(tracks):
    """Like one or more tracks (by id or name — names are searched)."""
    dz = get_client(require_account=True)
    ids = [resolve_ref(dz, t, "track") for t in tracks]
    dz.gw("song.addFavorites", {"IDS": ids})  # batched: one call for all ids
    click.echo(f"liked {len(ids)} track(s): {' '.join(ids)}")


@cli.command(epilog="\b\nExamples:\n  deezer unlike \"veridis quo\"\n  deezer unlike 3135553")
@click.argument("tracks", nargs=-1, required=True, metavar="TRACK...")
def unlike(tracks):
    """Remove one or more tracks from your likes (by id or name).

    Names are matched against your likes themselves (not a catalogue search),
    so the removed track is always one you actually liked."""
    dz = get_client(require_account=True)
    # Fetch the likes once, only when at least one ref is a name.
    favs = None if all(_is_id(t) for t in tracks) else _all_favorites(dz)
    ids = []
    for t in tracks:
        if _is_id(t):
            ids.append(str(t))
        else:
            hit = _match_track_in(favs, t, "your likes")
            log.info(f'"{t}" → track {hit["SNG_ID"]} '
                     f'({hit.get("ART_NAME")} — {hit.get("SNG_TITLE")})')
            ids.append(str(hit["SNG_ID"]))
    dz.gw("song.removeFavorites", {"IDS": ids})
    click.echo(f"unliked {len(ids)} track(s): {' '.join(ids)}")


# -- account: playlists ------------------------------------------------------ #
@cli.command(epilog="\b\nExamples:\n  deezer playlists\n  deezer playlists --owned --json")
@click.option("--limit", default=200, show_default=True)
@click.option("--owned", is_flag=True, help="Only playlists you own (hide followed ones).")
@click.option("--json", "as_json", is_flag=True)
def playlists(limit, owned, as_json):
    """List your playlists (owned + followed). Use --owned for just yours."""
    dz = get_client(require_account=True)
    uid = dz.user_data().get("USER_ID")
    res = dz.gw("deezer.pageProfile",
                {"user_id": uid, "tab": "playlists", "nb": limit})
    data = ((res.get("TAB") or {}).get("playlists") or {}).get("data", [])
    if owned:
        data = [p for p in data if str(p.get("PARENT_USER_ID")) == str(uid)]
    # pageProfile ignores `nb` and returns every playlist.
    data = data[:limit]
    rows = []
    for p in data:
        is_mine = str(p.get("PARENT_USER_ID")) == str(uid)
        mine = "★" if is_mine else " "
        who = "you" if is_mine else (p.get("PARENT_USERNAME") or "?")
        rows.append(f"{mine} {p.get('PLAYLIST_ID')}\t{p.get('TITLE')}"
                    f"\t{p.get('NB_SONG','?')} tracks\tby {who}")
    _emit(rows or ["(no playlists)"], as_json, data)


@cli.command(name="playlist", epilog="\b\nExamples:\n  deezer playlist \"Running\"\n  deezer playlist 1234567890 --limit 50 --json")
@click.argument("ref", metavar="PLAYLIST")
@click.option("--limit", default=200, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def playlist_show(ref, limit, as_json):
    """Show a playlist's tracks (by id or name; yours first, then public)."""
    dz = get_client(require_account=True)
    pid = resolve_playlist_ref(dz, ref)
    res = dz.gw("playlist.getSongs", {"playlist_id": pid, "start": 0, "nb": limit})
    data = res.get("data", [])
    _emit([_fmt_track_gw(t) for t in data] or ["(empty)"], as_json, data)


@cli.command(name="playlist-create", epilog="\b\nExamples:\n  deezer playlist-create \"Running\" --description \"fast songs\"")
@click.argument("title")
@click.option("--description", default="")
@click.option("--json", "as_json", is_flag=True)
def playlist_create(title, description, as_json):
    """Create a new (empty) playlist and print its id."""
    dz = get_client(require_account=True)
    res = dz.gw("playlist.create", {
        "title": title, "description": description,
        "songs": [], "status": 0,
    })
    pid = res if isinstance(res, (str, int)) else (res or {}).get("PLAYLIST_ID", res)
    click.echo(jsonlib.dumps(res) if as_json else f"created playlist {pid}: {title}")


@cli.command(name="playlist-add", epilog="\b\nExamples:\n  deezer playlist-add \"Running\" \"get lucky daft punk\"\n  deezer playlist-add 1234567890 3135553 3135563")
@click.argument("playlist_ref", metavar="PLAYLIST")
@click.argument("tracks", nargs=-1, required=True, metavar="TRACK...")
def playlist_add(playlist_ref, tracks):
    """Add tracks to a playlist (playlist and tracks by id or name)."""
    dz = get_client(require_account=True)
    pid = resolve_playlist_ref(dz, playlist_ref, search_fallback=False)
    songs = [[resolve_ref(dz, t, "track"), 0] for t in tracks]
    dz.gw("playlist.addSongs", {"playlist_id": pid, "songs": songs})
    click.echo(f"added {len(tracks)} track(s) to playlist {pid}")


@cli.command(name="playlist-remove", epilog="\b\nExamples:\n  deezer playlist-remove \"Running\" \"get lucky\"\n  deezer playlist-remove 1234567890 3135553")
@click.argument("playlist_ref", metavar="PLAYLIST")
@click.argument("tracks", nargs=-1, required=True, metavar="TRACK...")
def playlist_remove(playlist_ref, tracks):
    """Remove tracks from a playlist (by id or name).

    Track names are matched against the playlist's own contents (not a
    catalogue search), so the removed track is always one that is in it."""
    dz = get_client(require_account=True)
    pid = resolve_playlist_ref(dz, playlist_ref, search_fallback=False)
    contents = None
    if not all(_is_id(t) for t in tracks):
        contents = dz.gw("playlist.getSongs",
                         {"playlist_id": pid, "start": 0, "nb": 2000}).get("data", [])
    songs = []
    for t in tracks:
        if _is_id(t):
            songs.append([str(t), 0])
        else:
            hit = _match_track_in(contents, t, f"playlist {pid}")
            log.info(f'"{t}" → track {hit["SNG_ID"]} '
                     f'({hit.get("ART_NAME")} — {hit.get("SNG_TITLE")})')
            songs.append([str(hit["SNG_ID"]), 0])
    dz.gw("playlist.deleteSongs", {"playlist_id": pid, "songs": songs})
    click.echo(f"removed {len(tracks)} track(s) from playlist {pid}")


@cli.command(name="playlist-delete", epilog="\b\nExamples:\n  deezer playlist-delete \"Running\"\n  deezer playlist-delete 1234567890")
@click.argument("ref", metavar="PLAYLIST")
def playlist_delete(ref):
    """Delete one of your playlists (by id or name — never resolved via
    public search, only against your own list)."""
    dz = get_client(require_account=True)
    pid = resolve_playlist_ref(dz, ref, search_fallback=False)
    dz.gw("playlist.delete", {"playlist_id": pid})
    click.echo(f"deleted playlist {pid}")


# -- account: discovery ------------------------------------------------------ #
@cli.command(epilog="\b\nExamples:\n  deezer flow\n  deezer flow --limit 10 --json")
@click.option("--limit", default=25, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def flow(limit, as_json):
    """Deezer Flow — personalised track recommendations for your account."""
    dz = get_client(require_account=True)
    res = dz.gw("radio.getUserRadio", {"user_id": dz.user_data().get("USER_ID")})
    data = res.get("data", [])[:limit]
    _emit([_fmt_track_gw(t) for t in data] or ["(none)"], as_json, data)


@cli.command(epilog="\b\nExamples:\n  deezer history\n  deezer history --limit 20 --json")
@click.option("--limit", default=50, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def history(limit, as_json):
    """Your recent listening history."""
    dz = get_client(require_account=True)
    uid = dz.user_data().get("USER_ID")
    res = dz.gw("deezer.pageProfile", {"user_id": uid, "tab": "history", "nb": limit})
    data = ((res.get("TAB") or {}).get("history") or {}).get("data", [])
    _emit([_fmt_track_gw(t) for t in data] or ["(none)"], as_json, data)


@cli.command(name="export-likes", epilog="\b\nExamples:\n  deezer export-likes -o likes.json\n  deezer export-likes --enrich --csv -o likes.csv")
@click.option("--enrich", is_flag=True,
              help="Join album genre / release / label from the public API "
                   "(fetches each unique album once, cached on disk).")
@click.option("--csv", "as_csv", is_flag=True, help="Output CSV instead of JSON.")
@click.option("-o", "--out", type=click.Path(dir_okay=False, writable=True),
              help="Write to this file instead of stdout.")
def export_likes(enrich, as_csv, out):
    """Dump ALL your liked tracks with their metadata (JSON, or --csv).

    Base fields come from the favourites API (artist, album, popularity, dates,
    duration, explicit). --enrich adds genre/label by joining each album via the
    public API — genre is stored on the album, not the track."""
    dz = get_client(require_account=True)
    likes_data = _all_favorites(dz)
    log.info(f"Fetched {len(likes_data)} liked tracks.")
    album_meta = None
    if enrich:
        album_ids = list({str(t.get("ALB_ID")) for t in likes_data if t.get("ALB_ID")})
        album_meta = _enrich_albums(dz, album_ids)
    rows = [_like_export_row(t, album_meta) for t in likes_data]

    if as_csv:
        buf = io.StringIO()
        writer = csvlib.DictWriter(buf, fieldnames=list(rows[0].keys()) if rows else [])
        writer.writeheader()
        writer.writerows(rows)
        text = buf.getvalue()
    else:
        text = jsonlib.dumps(rows, ensure_ascii=False, indent=2)

    if out:
        Path(out).write_text(text)
        log.info(f"Wrote {len(rows)} rows to {out}")
    else:
        click.echo(text)


@cli.command(epilog="\b\nExamples:\n  deezer download \"one more time daft punk\"\n  deezer download 3135553 --quality flac -o ~/Music/Deezer\n  deezer download 3135553 3135563 --overwrite")
@click.argument("tracks", nargs=-1, required=True, metavar="TRACK...")
@click.option("--quality",
              type=click.Choice(["mp3_128", "mp3_320", "flac"]),
              default="mp3_128", show_default=True,
              help="Audio format (all three use the same DRM cipher).")
@click.option("-o", "--out-dir",
              type=click.Path(file_okay=False, writable=True),
              default=".", show_default=True)
@click.option("--overwrite", is_flag=True, help="Replace files that already exist.")
def download(tracks, quality, out_dir, overwrite):
    """Download tracks as local MP3/FLAC files — DRM-decrypted and tagged.

    Tracks are given by id or name (names are searched; the pick is logged).
    Reverse-engineered from the web player: song.getData -> track token,
    {URL_MEDIA}/v1/get_url -> signed CDN URL, then Blowfish-CBC "stripe"
    decryption keyed by the track id. Files are written as
    '<artist> - <title>.mp3' (or .flac) with ID3 / Vorbis tags.

    Examples:
      deezer download 3135553
      deezer download "daft punk one more time" --quality mp3_320
      deezer download 3135553 3135554 --quality mp3_320 -o ~/Music/Deezer
    """
    dz = get_client(require_account=True)
    out = Path(out_dir).expanduser()
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise click.ClickException(f"Cannot write to {out}: {e}")

    # 1) track tokens + metadata (one gw call per track; keep order, skip dead refs)
    songs: list[tuple[str, dict]] = []
    for ref in tracks:
        try:
            tid = resolve_ref(dz, ref, "track")
            songs.append((tid, dz.song_data(tid)))
        except (click.ClickException, requests.RequestException) as e:
            log.warning(f"track {ref}: {getattr(e, 'message', None) or e}")

    if not songs:
        raise click.ClickException("No tracks could be resolved.")

    # 2) one get_url call for every token (single format per call)
    fmt = quality.upper()  # MP3_128 / MP3_320 / FLAC
    try:
        media = dz.media_urls([sd["TRACK_TOKEN"] for _, sd in songs], fmt)
    except (click.ClickException, requests.RequestException) as e:
        raise click.ClickException(f"get_url: {getattr(e, 'message', None) or e}")

    ext = "flac" if quality == "flac" else "mp3"
    used: set[str] = set()
    failures = 0
    for (tid, sd), entry in zip(songs, media):
        title = sd.get("SNG_TITLE") or f"track {tid}"
        artist = (sd.get("ART_NAME") or "Unknown Artist").strip()
        album = sd.get("ALB_TITLE") or ""

        # unique, filesystem-safe name (append the track id on collisions)
        base = _safe_filename(f"{artist} - {title}")
        name = f"{base}.{ext}"
        if name in used:
            name = f"{base} ({tid}).{ext}"
        used.add(name)
        target = out / name

        if target.exists() and not overwrite:
            click.echo(f"skip   {artist} — {title}\t{target} (exists)")
            continue

        # 3) download the encrypted stream (try each CDN source in turn)
        sources = ((entry.get("media") or [{}])[0].get("sources")) or []
        if not sources:
            log.error(f"track {tid}: no media source (unavailable?)")
            failures += 1
            continue
        blob = None
        for src in sources:
            try:
                r = dz.s.get(src["url"], timeout=180)
                if r.status_code == 200:
                    blob = r.content
                    break
            except requests.RequestException:
                continue
        if blob is None:
            log.error(f"track {tid}: CDN download failed")
            failures += 1
            continue

        # 4) decrypt + tag + write
        dec = drm_decrypt(blob, tid)
        if quality == "flac":
            dec = _flac_tag(dec, title, artist, album)
        else:
            dec = _id3v2_tag(title, artist, album) + dec
        target.write_bytes(dec)
        click.echo(f"saved  {artist} — {title}\t{target} ({len(dec) / 1e6:.1f} MB)")

    if failures:
        raise click.ClickException(f"{failures}/{len(songs)} track(s) failed")


@cli.command(epilog="\b\nExamples:\n  deezer resolve track:3135553 artist:27\n  deezer resolve 27 --type artist")
@click.argument("ids", nargs=-1, required=True)
@click.option("--type", "kind", type=click.Choice(["track", "artist", "album", "playlist"]),
              help="Restrict the API fallback to this type (default: try all).")
def resolve(ids, kind):
    """Resolve ids to names, local cache first, API only for unseen ids.

    Ids are cached (namespaced by type) as a side effect of every other read, so
    an id you've already encountered resolves for free. Pass `type:id` to scope
    one lookup, or a bare id to search all types."""
    dz = get_client()
    cache = _load_ids_cache()
    kinds = [kind] if kind else ["track", "artist", "album", "playlist"]
    for raw in ids:
        want_kind, _id = (raw.split(":", 1) if ":" in raw else (None, raw))
        search_kinds = [want_kind] if want_kind else kinds
        hit = next((cache.get(f"{k}:{_id}") for k in search_kinds
                    if cache.get(f"{k}:{_id}")), None)
        if hit:
            click.echo(f"{raw}\t{hit}\t(cached)")
            continue
        found = None
        for k in search_kinds:
            try:
                obj = dz.public(f"{k}/{_id}")
                name = obj.get("title") or obj.get("name")
                if name:
                    _cache_ids([(k, _id, name)])
                    found = (k, name)
                    break
            except (click.ClickException, requests.RequestException):
                continue
        click.echo(f"{raw}\t{found[1]}\t({found[0]})" if found else f"{raw}\t(not found)")


@cli.command(epilog="\b\nExamples:\n  deezer genres\n  deezer genres --json")
@click.option("--json", "as_json", is_flag=True)
def genres(as_json):
    """List Deezer's top-level genres (id + name)."""
    dz = get_client()
    data = dz.public("genre").get("data", [])
    rows = [f"{g['id']}\t{g['name']}" for g in data]
    _emit(rows or ["(none)"], as_json, data)


@cli.command("auth-status", epilog="\b\nExamples:\n  deezer auth-status\n  deezer auth-status --json")
@click.option("--json", "as_json", is_flag=True, help="Return credential metadata without secrets.")
def auth_status(as_json: bool) -> None:
    """Inspect vault synchronization. Example: auth-status --json."""
    metadata = auth_broker("status") or {
        "connector": "deezer", "account": "default", "source": "unavailable",
        "configured": False, "pending": False, "last_sync": None,
    }
    metadata["legacy_available"] = CONFIG_PATH.exists()
    if CONFIG_PATH.with_suffix(".pending").exists():
        metadata.update(source="pending", pending=True, configured=CONFIG_PATH.exists())
    click.echo(jsonlib.dumps(metadata) if as_json else
               f"{metadata['source']}; pending={metadata['pending']}; local={metadata['legacy_available']}")


@cli.command("auth-sync", epilog="\b\nExamples:\n  deezer auth-sync")
def auth_sync() -> None:
    """Retry pending vault sync or import local credentials. Example: auth-sync."""
    # Broker pending data is newer than any compatibility copy.
    config = vault_config()
    if not config and CONFIG_PATH.exists():
        config = jsonlib.loads(CONFIG_PATH.read_text())
    if not config:
        raise click.ClickException("No credentials available to synchronize; run `deezer login` first.")
    metadata = auth_broker("save", config)
    if not metadata:
        raise click.ClickException("Credential broker unavailable; local login is preserved.")
    if metadata.get("source") == "vault" and not metadata.get("pending"):
        CONFIG_PATH.with_suffix(".pending").unlink(missing_ok=True)
    click.echo(jsonlib.dumps(metadata))
    if metadata.get("pending"):
        raise click.exceptions.Exit(3)


if __name__ == "__main__":
    cli()
