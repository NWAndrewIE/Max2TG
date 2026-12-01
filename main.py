"""
MAX → Telegram Bridge  (версия для зарубежного VPS)

    MAX  ◄── российский прокси ──  [ этот скрипт на зарубежном VPS ]  ── напрямую ──►  Telegram

* MAX (userbot, библиотека pymax 2.x) подключается через РОССИЙСКИЙ прокси —
  MAX ограничивает доступ с зарубежных IP.
* Telegram с зарубежного VPS доступен напрямую (опционально — свой прокси).
* Входящие из MAX приходят в личку бота; Reply на сообщение бота — ответ в тот же чат MAX.

Запуск:
    python main.py            # обычный запуск
    python main.py --check    # проверить прокси до MAX и доступ к Telegram, затем выйти
"""

from __future__ import annotations

import argparse
import asyncio
import html
import logging
import mimetypes
import os
import re
import signal
import sqlite3
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from python_socks.async_.asyncio import Proxy
from pymax import Client, ExtraConfig, Message, WebClient
from telegram import LinkPreviewOptions, Update
from telegram.error import NetworkError, RetryAfter, TimedOut
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)
from telegram.request import HTTPXRequest

if TYPE_CHECKING:
    from pymax.base import BaseClient

log = logging.getLogger("max_bridge")

TG_TEXT_LIMIT = 4000  # лимит Telegram 4096, оставляем запас на разметку
TG_CAPTION_LIMIT = 1000  # лимит подписи к медиа в Telegram 1024
AUDIO_INLINE_LIMIT = 2 * 1024 * 1024  # до 2 МБ — аудиовложение, больше — ссылка


# ═════════════════════════════════════════════════════════════════════════════
# Логирование (с маскированием секретов)
# ═════════════════════════════════════════════════════════════════════════════

# pymax пишет URL прокси в INFO-лог ("tcp connected via proxy socks5://user:pass@..."),
# а httpx — URL запросов с токеном бота ("…/bot123:AA…/getUpdates"). Прячем и то и другое.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)", re.I), r"\1***\2"),
    (re.compile(r"(/bot)\d+:[\w-]+"), r"\1***"),
]


def redact(text: str) -> str:
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactingFormatter(logging.Formatter):
    """Маскирует секреты в ГОТОВОЙ строке лога — включая текст traceback,
    который строится уже внутри форматтера (фильтр до этого не добирается)."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(
        RedactingFormatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s")
    )
    logging.basicConfig(level=level.upper(), handlers=[handler], force=True)
    for noisy in ("httpx", "httpcore", "telegram.ext.Application"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


# ═════════════════════════════════════════════════════════════════════════════
# Конфигурация
# ═════════════════════════════════════════════════════════════════════════════

class ConfigError(Exception):
    pass


def mask_proxy(url: str | None) -> str:
    """Для показа пользователю: схема://хост:порт без логина и пароля."""
    if not url:
        return "нет"
    p = urlparse(url)
    return f"{p.scheme}://{p.hostname}:{p.port}"


def _require(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ConfigError(f"Не задана обязательная переменная {name} (см. .env.example)")
    return value


def normalize_max_proxy(url: str, *, web: bool) -> str:
    """Приводит URL прокси к виду, который принимает транспорт MAX-клиента.

    * Client  (TCP)       → python-socks: socks5 / socks4 / http.
      Схемы socks5h:// и https:// он НЕ принимает (ValueError на старте).
      Имя хоста при socks5 всё равно передаётся прокси, так что DNS-резолв удалённый.
    * WebClient (WebSocket) → websockets: socks5h (удалённый DNS) / socks4a / http.
    """
    p = urlparse(url)
    scheme = (p.scheme or "").lower()
    if scheme == "https":
        raise ConfigError(
            "MAX_PROXY_URL: https:// (TLS до самого прокси) не поддерживается. "
            "Используй http:// или socks5://"
        )
    if scheme not in {"socks5", "socks5h", "socks4", "socks4a", "http"}:
        raise ConfigError(
            f"MAX_PROXY_URL: неподдерживаемая схема {scheme!r}. "
            "Допустимо: socks5://, socks5h://, socks4://, http://"
        )
    if not p.hostname or not p.port:
        raise ConfigError("MAX_PROXY_URL должен содержать хост и порт: socks5://user:pass@host:1080")

    if web:
        scheme = {"socks5": "socks5h", "socks4": "socks4a"}.get(scheme, scheme)
    else:
        scheme = {"socks5h": "socks5", "socks4a": "socks4"}.get(scheme, scheme)
    return p._replace(scheme=scheme).geturl()


def validate_tg_proxy(url: str) -> str:
    p = urlparse(url)
    if (p.scheme or "").lower() not in {"socks5", "socks5h", "http", "https"} or not p.hostname:
        raise ConfigError(
            "TG_PROXY_URL: допустимо socks5://, socks5h://, http://, https:// с хостом и портом"
        )
    return url


@dataclass(slots=True)
class Config:
    tg_token: str
    tg_chat_id: int
    tg_proxy: str | None
    max_mode: str  # "sms" (Client, TCP) | "qr" (WebClient, WebSocket)
    max_phone: str
    max_proxy: str | None  # уже нормализован под max_mode (или None — напрямую)
    max_token: str | None
    work_dir: Path
    session_name: str
    chat_filter: frozenset[int] = field(default_factory=frozenset)
    forward_own: bool = False
    log_level: str = "INFO"

    @property
    def web(self) -> bool:
        return self.max_mode == "qr"

    @property
    def session_path(self) -> Path:
        return self.work_dir / self.session_name

    @classmethod
    def from_env(cls) -> "Config":
        mode = os.getenv("MAX_MODE", "sms").strip().lower()
        if mode not in {"sms", "qr"}:
            raise ConfigError("MAX_MODE должен быть 'sms' или 'qr'")

        phone = os.getenv("MAX_PHONE", "").strip()
        if mode == "sms" and not phone:
            raise ConfigError("Для MAX_MODE=sms нужен MAX_PHONE (+7XXXXXXXXXX)")

        try:
            tg_chat_id = int(_require("TG_CHAT_ID"))
        except ValueError:
            raise ConfigError("TG_CHAT_ID должен быть числом") from None

        try:
            chat_filter = frozenset(
                int(x) for x in os.getenv("MAX_CHAT_IDS", "").split(",") if x.strip()
            )
        except ValueError:
            raise ConfigError("MAX_CHAT_IDS: ожидается список чисел через запятую") from None

        tg_proxy = os.getenv("TG_PROXY_URL", "").strip() or None
        max_proxy = os.getenv("MAX_PROXY_URL", "").strip() or None
        return cls(
            tg_token=_require("TG_BOT_TOKEN"),
            tg_chat_id=tg_chat_id,
            tg_proxy=validate_tg_proxy(tg_proxy) if tg_proxy else None,
            max_mode=mode,
            max_phone=phone,
            max_proxy=normalize_max_proxy(max_proxy, web=(mode == "qr")) if max_proxy else None,
            max_token=os.getenv("MAX_TOKEN", "").strip() or None,
            work_dir=Path(os.getenv("MAX_WORK_DIR", "cache")),
            session_name=os.getenv("MAX_SESSION_NAME", "session.db"),
            chat_filter=chat_filter,
            forward_own=os.getenv("MAX_FORWARD_OWN", "false").strip().lower() in {"1", "true", "yes"},
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        )


# ═════════════════════════════════════════════════════════════════════════════
# Хранилище «сообщение в TG → чат в MAX»  (переживает рестарт сервиса)
# ═════════════════════════════════════════════════════════════════════════════

class ReplyStore:
    def __init__(self, path: Path, keep: int = 20_000) -> None:
        self._db = sqlite3.connect(path)
        self._keep = keep
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS reply_map ("
            " tg_msg_id INTEGER PRIMARY KEY,"
            " max_chat_id INTEGER NOT NULL,"
            " created REAL NOT NULL)"
        )
        self._db.commit()

    def put(self, tg_msg_id: int, max_chat_id: int) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO reply_map VALUES (?, ?, ?)",
            (tg_msg_id, max_chat_id, time.time()),
        )
        self._db.execute(
            "DELETE FROM reply_map WHERE tg_msg_id NOT IN "
            "(SELECT tg_msg_id FROM reply_map ORDER BY created DESC LIMIT ?)",
            (self._keep,),
        )
        self._db.commit()

    def get(self, tg_msg_id: int) -> int | None:
        row = self._db.execute(
            "SELECT max_chat_id FROM reply_map WHERE tg_msg_id = ?", (tg_msg_id,)
        ).fetchone()
        return row[0] if row else None

    def close(self) -> None:
        self._db.close()


# ═════════════════════════════════════════════════════════════════════════════
# Мост
# ═════════════════════════════════════════════════════════════════════════════

def _user_display_name(user) -> str:
    for n in getattr(user, "names", None) or []:
        if n.name:
            return n.name
        full = " ".join(p for p in (n.first_name, n.last_name) if p)
        if full:
            return full
    return f"id{user.id}"


def _attachment_label(attach) -> str:
    t = getattr(attach, "type", None)
    return str(getattr(t, "value", t) or type(attach).__name__).lower()


def _attach_attr(attach: Any, *names: str, default: Any = None) -> Any:
    extra = getattr(attach, "model_extra", None) or {}
    for name in names:
        val = getattr(attach, name, None)
        if val is not None:
            return val
        if name in extra and extra[name] is not None:
            return extra[name]
    return default


def _guess_filename(url: str | None, content_type: str | None, fallback: str) -> str:
    if url:
        name = Path(urlparse(url).path).name
        if name and "." in name:
            return name
    if content_type:
        mime = content_type.split(";", 1)[0].strip().lower()
        ext = mimetypes.guess_extension(mime)
        if ext:
            stem = Path(fallback).stem or "file"
            return f"{stem}{ext}"
    return fallback


def _extract_video_url(info: Any) -> str | None:
    if info is None:
        return None
    url = _attach_attr(info, "url", "external")
    if isinstance(url, str) and url:
        return url
    cache = _attach_attr(info, "cache")
    if isinstance(cache, dict):
        for key in ("MP4_1080", "MP4_720", "MP4_480", "MP4_360", "MP4_240", "MP4_144"):
            val = cache.get(key)
            if isinstance(val, str) and val:
                return val
        for val in cache.values():
            if isinstance(val, str) and val:
                return val
    elif cache is not None:
        return _attach_attr(cache, "MP4_1080", "MP4_720", "MP4_480", "MP4_360", "url")
    return None


_IMAGE_TYPES = {"photo", "image", "photoattachment", "photoattach"}
_AUDIO_TYPES = {"audio", "voice", "audioattachment", "audioattach", "voiceattachment"}
_VIDEO_TYPES = {
    "video",
    "video_note",
    "videonote",
    "round_video",
    "circle",
    "videoattachment",
    "videonoteattachment",
}
_FILE_TYPES = {"file", "document", "fileattachment", "fileattach"}


def _format_source_time(ts: int | None) -> str | None:
    if not ts:
        return None
    seconds = ts / 1000.0 if ts > 1_000_000_000_000 else float(ts)
    return datetime.fromtimestamp(seconds).astimezone().strftime("%d.%m.%Y %H:%M:%S")


class Bridge:
    def __init__(self, cfg: Config, store: ReplyStore) -> None:
        self.cfg = cfg
        self.store = store
        self.tg_app: Application | None = None
        self.max_client: BaseClient | None = None
        self._users: dict[int, str] = {}
        self._chats: dict[int, str] = {}
        self._max_down = False
        self._sync_lock = asyncio.Lock()
        self._seen_messages: dict[tuple[int, int], None] = {}

    def _remember_message(self, chat_id: int, msg_id: int) -> bool:
        """Возвращает False, если сообщение уже обработано, иначе запоминает его."""
        key = (chat_id, msg_id)
        if key in self._seen_messages:
            return False
        self._seen_messages[key] = None
        if len(self._seen_messages) > 5000:
            self._seen_messages.pop(next(iter(self._seen_messages)))
        return True

    # ── Telegram: отправка с повторами ───────────────────────────────────────
    async def _tg_call(self, call: Callable[[], Awaitable[Any]]):
        assert self.tg_app is not None
        for attempt in range(1, 4):
            try:
                return await call()
            except RetryAfter as e:
                await asyncio.sleep(float(e.retry_after) + 1)
            except (TimedOut, NetworkError) as e:
                log.warning("Telegram недоступен (попытка %d/3): %s", attempt, e)
                await asyncio.sleep(2 * attempt)
        log.error("Не удалось отправить сообщение в Telegram — пропущено")
        return None

    async def tg_send(self, text: str, *, html_mode: bool = True):
        assert self.tg_app is not None
        text = text if len(text) <= TG_TEXT_LIMIT else text[:TG_TEXT_LIMIT] + "…"
        return await self._tg_call(
            lambda: self.tg_app.bot.send_message(
                chat_id=self.cfg.tg_chat_id,
                text=text,
                parse_mode="HTML" if html_mode else None,
                link_preview_options=LinkPreviewOptions(is_disabled=True),
            )
        )

    async def tg_send_document(self, data: bytes, filename: str, caption: str):
        assert self.tg_app is not None
        cap = caption if len(caption) <= TG_CAPTION_LIMIT else caption[:TG_CAPTION_LIMIT] + "…"
        return await self._tg_call(
            lambda: self.tg_app.bot.send_document(
                chat_id=self.cfg.tg_chat_id,
                document=data,
                filename=filename,
                caption=cap,
                parse_mode="HTML",
            )
        )

    async def tg_send_audio(self, data: bytes, filename: str, caption: str):
        assert self.tg_app is not None
        cap = caption if len(caption) <= TG_CAPTION_LIMIT else caption[:TG_CAPTION_LIMIT] + "…"
        return await self._tg_call(
            lambda: self.tg_app.bot.send_audio(
                chat_id=self.cfg.tg_chat_id,
                audio=data,
                filename=filename,
                caption=cap,
                parse_mode="HTML",
            )
        )

    # ── Скачивание и резолв вложений MAX ─────────────────────────────────────
    async def _download_bytes(
        self, url: str, *, max_bytes: int | None = None
    ) -> tuple[bytes | None, str | None, bool]:
        """Скачивает файл по URL. Возвращает (bytes | None, content_type, too_large)."""
        try:
            async with httpx.AsyncClient(
                proxy=self.cfg.max_proxy, timeout=30.0, follow_redirects=True
            ) as http:
                async with http.stream("GET", url) as resp:
                    resp.raise_for_status()
                    ctype = resp.headers.get("content-type")
                    cl = resp.headers.get("content-length")
                    if max_bytes is not None and cl and cl.isdigit() and int(cl) > max_bytes:
                        return None, ctype, True
                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        buf.extend(chunk)
                        if max_bytes is not None and len(buf) > max_bytes:
                            return None, ctype, True
                    return bytes(buf), ctype, False
        except Exception as e:
            log.warning("Не удалось скачать вложение MAX (%s): %s", url, e)
            return None, None, False

    async def _resolve_file_info(
        self, client: BaseClient, message: Message, attach: Any
    ) -> tuple[str | None, int | None, str | None]:
        url = _attach_attr(attach, "url", "base_url", "audio_url")
        size = _attach_attr(attach, "size", "file_size")
        name = _attach_attr(attach, "name", "file_name", "title")
        if url:
            return url, int(size) if size is not None else None, name

        fid = _attach_attr(attach, "file_id", "audio_id", "id")
        if fid is None:
            return None, int(size) if size is not None else None, name
        try:
            info = await client.get_file_by_id(
                chat_id=message.chat_id, message_id=message.id, file_id=fid
            )
        except Exception as e:
            log.warning("get_file_by_id(%s) не удался: %s", fid, e)
            return None, int(size) if size is not None else None, name

        if info is None:
            return None, int(size) if size is not None else None, name
        url = _attach_attr(info, "url")
        info_size = _attach_attr(info, "size", "file_size")
        info_name = _attach_attr(info, "name", "file_name")
        final_size = info_size if info_size is not None else size
        return url, int(final_size) if final_size is not None else None, info_name or name

    async def _resolve_video_url(
        self, client: BaseClient, message: Message, attach: Any
    ) -> str | None:
        url = _attach_attr(attach, "url", "base_url")
        if url:
            return url
        vid = _attach_attr(attach, "video_id", "id")
        if vid is not None:
            try:
                info = await client.get_video_by_id(
                    chat_id=message.chat_id, message_id=message.id, video_id=vid
                )
                url = _extract_video_url(info)
                if url:
                    return url
            except Exception as e:
                log.warning("get_video_by_id(%s) не удался: %s", vid, e)

        fid = _attach_attr(attach, "file_id")
        if fid is not None:
            url, _, _ = await self._resolve_file_info(client, message, attach)
            return url
        return None

    # ── Имена вместо числовых ID ─────────────────────────────────────────────
    async def _sender_name(self, client: BaseClient, user_id: int | None) -> str:
        if user_id is None:
            return "неизвестно"
        if user_id not in self._users:
            try:
                user = await client.get_user(user_id)
                self._users[user_id] = _user_display_name(user) if user else f"id{user_id}"
            except Exception as e:  # имя — не критично
                log.debug("get_user(%s) не удался: %s", user_id, e)
                return f"id{user_id}"
        return self._users[user_id]

    async def _chat_title(self, client: BaseClient, chat_id: int) -> tuple[str, bool]:
        """(название, это_личный_диалог)"""
        try:
            chat = await client.get_chat(chat_id)
        except Exception as e:
            log.debug("get_chat(%s) не удался: %s", chat_id, e)
            return self._chats.get(chat_id, f"чат {chat_id}"), False
        is_dialog = str(getattr(chat.type, "value", chat.type)) == "DIALOG"
        if chat.title:
            self._chats[chat_id] = chat.title
        return (chat.title or ""), is_dialog

    async def _collect_attaches(
        self, client: BaseClient, message: Message
    ) -> tuple[list[tuple[str, bytes]], list[tuple[str, bytes]], list[str]]:
        """Разбирает вложения MAX на (документы-картинки, аудио<=2МБ, текстовые строки/ссылки)."""
        documents: list[tuple[str, bytes]] = []
        audios: list[tuple[str, bytes]] = []
        lines: list[str] = []

        for idx, attach in enumerate(message.attaches or (), start=1):
            label = _attachment_label(attach)

            if label in _IMAGE_TYPES:
                url = _attach_attr(attach, "base_url", "url")
                pid = _attach_attr(attach, "photo_id", "id", default=idx)
                name = _attach_attr(attach, "name", "file_name")
                if url:
                    data, ctype, _ = await self._download_bytes(url)
                    if data is not None:
                        fname = name or _guess_filename(url, ctype, f"photo_{pid}.jpg")
                        documents.append((fname, data))
                        continue
                    lines.append(f'🖼️ <a href="{html.escape(url)}">{html.escape(name or f"photo_{pid}")}</a>')
                else:
                    lines.append("<i>🖼️ картинка (ссылка недоступна)</i>")

            elif label in _AUDIO_TYPES:
                url, size, name = await self._resolve_file_info(client, message, attach)
                aid = _attach_attr(attach, "audio_id", "file_id", "id", default=idx)
                default_name = f"voice_{aid}.ogg" if "voice" in label else f"audio_{aid}.mp3"
                display = name or ("голосовое" if "voice" in label else "аудио")
                if url:
                    if size is None or size <= AUDIO_INLINE_LIMIT:
                        data, ctype, too_large = await self._download_bytes(
                            url, max_bytes=AUDIO_INLINE_LIMIT
                        )
                        if data is not None and not too_large:
                            fname = name or _guess_filename(url, ctype, default_name)
                            audios.append((fname, data))
                            continue
                    lines.append(f'🎵 <a href="{html.escape(url)}">{html.escape(display)}</a>')
                else:
                    lines.append(f"<i>🎵 {html.escape(display)} (ссылка недоступна)</i>")

            elif label in _VIDEO_TYPES:
                url = await self._resolve_video_url(client, message, attach)
                is_circle = "note" in label or "round" in label or "circle" in label
                display = _attach_attr(attach, "name", "file_name") or ("кружок" if is_circle else "видео")
                if url:
                    lines.append(f'🎬 <a href="{html.escape(url)}">{html.escape(display)}</a>')
                else:
                    lines.append(f"<i>🎬 {html.escape(display)} (ссылка недоступна)</i>")

            elif label in _FILE_TYPES:
                url, _, name = await self._resolve_file_info(client, message, attach)
                display = name or "файл"
                if url:
                    lines.append(f'📎 <a href="{html.escape(url)}">{html.escape(display)}</a>')
                else:
                    lines.append(f"<i>📎 {html.escape(display)} (ссылка недоступна)</i>")

            else:
                lines.append(f"<i>📎 {html.escape(label)}</i>")

        return documents, audios, lines

    # ── MAX → Telegram ───────────────────────────────────────────────────────
    async def on_max_message(self, message: Message, client: BaseClient) -> None:
        await self._forward_message(message, client, include_date=False)

    async def _forward_message(
        self, message: Message, client: BaseClient, *, include_date: bool = False
    ) -> None:
        if message.chat_id is None:
            return
        if self.cfg.chat_filter and message.chat_id not in self.cfg.chat_filter:
            return

        # Свои сообщения не пересылаем: иначе ответ, отправленный из Telegram,
        # вернётся эхом (сервер присылает событие и для исходящих) → бесконечный цикл.
        me = getattr(client, "me", None)
        if not self.cfg.forward_own and me and message.sender == me.contact.id:
            return

        if not self._remember_message(message.chat_id, message.id):
            return

        sender = await self._sender_name(client, message.sender)
        title, is_dialog = await self._chat_title(client, message.chat_id)

        if is_dialog or not title:
            header = f"👤 <b>{html.escape(sender)}</b>"
        else:
            header = f"👥 <b>{html.escape(title)}</b> · {html.escape(sender)}"

        if include_date:
            src_date = _format_source_time(getattr(message, "time", None))
            if src_date:
                header = f"{header}\n🕒 <i>{html.escape(src_date)}</i>"

        documents, audios, attach_lines = await self._collect_attaches(client, message)

        parts: list[str] = []
        if message.text:
            parts.append(html.escape(message.text))
        parts.extend(attach_lines)
        body = "\n".join(parts)

        sent_any = False
        if body or (not documents and not audios):
            sent = await self.tg_send(f"{header}\n\n{body or '<i>[пустое сообщение]</i>'}")
            if sent is not None:
                self.store.put(sent.message_id, message.chat_id)
                sent_any = True

        # Картинки отправляем файлами, строго по 1 на сообщение
        for fname, data in documents:
            sent = await self.tg_send_document(data, fname, caption=header)
            if sent is not None:
                self.store.put(sent.message_id, message.chat_id)
                sent_any = True

        for fname, data in audios:
            sent = await self.tg_send_audio(data, fname, caption=header)
            if sent is not None:
                self.store.put(sent.message_id, message.chat_id)
                sent_any = True

        if sent_any:
            log.info(
                "MAX→TG chat=%s msg=%s docs=%d audio=%d links=%d",
                message.chat_id,
                message.id,
                len(documents),
                len(audios),
                len(attach_lines),
            )

    # ── Telegram → MAX ───────────────────────────────────────────────────────
    async def on_tg_reply(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.message
        if msg is None or update.effective_chat is None:
            return
        if update.effective_chat.id != self.cfg.tg_chat_id:
            return  # чужие игнорируем молча
        if msg.reply_to_message is None:
            return

        max_chat_id = self.store.get(msg.reply_to_message.message_id)
        if max_chat_id is None:
            await msg.reply_text("⚠️ Не знаю, в какой чат MAX это отправить (старое сообщение?).")
            return
        if not msg.text:
            await msg.reply_text("⚠️ Пока поддерживается только текст.")
            return
        client = self.max_client
        if client is None or not client.is_connected:
            await msg.reply_text("⚠️ MAX сейчас не подключён, сообщение не отправлено.")
            return

        try:
            await client.send_message(chat_id=max_chat_id, text=msg.text)
        except Exception as e:
            log.exception("TG→MAX не удалось")
            await msg.reply_text(f"❌ Ошибка отправки в MAX: {e}")
            return

        confirm = await msg.reply_text("✅ Отправлено в MAX")
        # Можно ответить ещё раз прямо на «✅» — продолжение диалога.
        self.store.put(confirm.message_id, max_chat_id)
        log.info("TG→MAX chat=%s len=%d", max_chat_id, len(msg.text))

    async def on_tg_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if update.effective_chat is None or update.effective_chat.id != self.cfg.tg_chat_id:
            return
        up = self.max_client is not None and self.max_client.is_connected
        await update.effective_message.reply_text(
            "🤖 MAX Bridge\n"
            f"MAX: {'подключён ✅' if up else 'нет соединения ⚠️'}\n"
            f"MAX-прокси: {mask_proxy(self.cfg.max_proxy)}\n"
            f"Telegram-прокси: {mask_proxy(self.cfg.tg_proxy)}\n\n"
            "Ответь (Reply) на пересланное сообщение — текст уйдёт в тот же чат MAX."
        )

    # ── Состояние соединения MAX ─────────────────────────────────────────────
    async def on_max_start(self, client: BaseClient) -> None:
        me = getattr(client, "me", None)
        log.info("MAX подключён%s", f" (id {me.contact.id})" if me else "")
        if self._max_down:
            self._max_down = False
            await self.tg_send("✅ MAX: соединение восстановлено")
        await self.sync_unread_messages(client)

    async def sync_unread_messages(self, client: BaseClient) -> None:
        """Проверяет чаты на непрочитанные сообщения при старте/реконнекте,
        пересылает их в Telegram с датой источника и отмечает чаты прочитанными."""
        async with self._sync_lock:
            try:
                chats = await client.fetch_chats()
            except Exception as e:
                log.warning("Не удалось получить список чатов MAX при синхронизации: %s", e)
                chats = []

            chats_by_id: dict[int, Any] = {c.id: c for c in (client.chats or [])}
            for c in chats:
                chats_by_id[c.id] = c

            for chat in chats_by_id.values():
                if self.cfg.chat_filter and chat.id not in self.cfg.chat_filter:
                    continue
                unread = getattr(chat, "new_messages", 0) or 0
                if unread <= 0:
                    continue

                log.info("Чат %s: найдено %d непрочитанных сообщений", chat.id, unread)
                try:
                    history = await client.fetch_history(
                        chat_id=chat.id,
                        backward=min(unread, 100),
                    )
                except Exception as e:
                    log.warning("Не удалось загрузить историю чата %s: %s", chat.id, e)
                    history = []

                if not history and getattr(chat, "last_message", None) is not None:
                    history = [chat.last_message]

                if not history:
                    continue

                for msg in history:
                    if msg.chat_id is None:
                        msg.chat_id = chat.id

                history.sort(key=lambda m: (getattr(m, "time", 0) or 0, m.id))
                to_forward = history[-unread:]

                for msg in to_forward:
                    try:
                        await self._forward_message(msg, client, include_date=True)
                    except Exception:
                        log.exception(
                            "Ошибка при пересылке непрочитанного сообщения chat=%s msg=%s",
                            chat.id,
                            msg.id,
                        )

                latest_msg = history[-1]
                try:
                    await client.read_message(message_id=latest_msg.id, chat_id=chat.id)
                    log.info("Чат %s отмечен как прочитанный (msg=%s)", chat.id, latest_msg.id)
                except Exception as e:
                    log.warning("Не удалось отметить чат %s как прочитанный: %s", chat.id, e)

    async def on_max_disconnect(self, exc: Exception, reconnect: bool, delay: float) -> None:
        log.warning("MAX: соединение потеряно: %r (reconnect=%s, через %.0fс)", exc, reconnect, delay)
        if not self._max_down:  # одно уведомление на период недоступности
            self._max_down = True
            await self.tg_send(
                "⚠️ MAX: соединение потеряно"
                + (", переподключаюсь…" if reconnect else "")
                + "\nЕсли повторяется — проверь российский прокси."
            )


# ═════════════════════════════════════════════════════════════════════════════
# Сборка клиентов
# ═════════════════════════════════════════════════════════════════════════════

def build_max_client(cfg: Config, bridge: Bridge) -> BaseClient:
    cfg.work_dir.mkdir(parents=True, exist_ok=True)
    try:
        cfg.work_dir.chmod(0o700)  # в сессии лежит токен = полный доступ к аккаунту MAX
    except OSError:
        pass

    extra = ExtraConfig(token=cfg.max_token, proxy=cfg.max_proxy, log_level=cfg.log_level)
    if cfg.web:
        client: BaseClient = WebClient(
            session_name=cfg.session_name, work_dir=str(cfg.work_dir), extra_config=extra
        )
    else:
        client = Client(
            phone=cfg.max_phone,
            session_name=cfg.session_name,
            work_dir=str(cfg.work_dir),
            extra_config=extra,
        )

    # Диспетчер pymax зовёт handler(event, client); в роутере выполняется
    # только ПЕРВЫЙ подходящий обработчик — поэтому на сообщения он один.
    client.on_message()(bridge.on_max_message)
    client.on_start()(bridge.on_max_start)
    client.on_disconnect()(bridge.on_max_disconnect)
    return client


def build_tg_app(cfg: Config, bridge: Bridge) -> Application:
    common = dict(connect_timeout=15.0, write_timeout=15.0, pool_timeout=5.0)
    if cfg.tg_proxy:
        common["proxy"] = cfg.tg_proxy
    # Для обычных запросов и для long-polling — два РАЗНЫХ экземпляра (рекомендация PTB).
    request = HTTPXRequest(connection_pool_size=8, read_timeout=30.0, **common)
    updates_request = HTTPXRequest(connection_pool_size=1, read_timeout=30.0, **common)

    app = (
        Application.builder()
        .token(cfg.tg_token)
        .request(request)
        .get_updates_request(updates_request)
        .build()
    )
    app.add_handler(CommandHandler(["start", "status"], bridge.on_tg_status))
    app.add_handler(MessageHandler(filters.REPLY & ~filters.COMMAND, bridge.on_tg_reply))
    bridge.tg_app = app
    return app


# ═════════════════════════════════════════════════════════════════════════════
# Диагностика  (python main.py --check)
# ═════════════════════════════════════════════════════════════════════════════

async def check_max_proxy(cfg: Config, timeout: float = 15.0) -> None:
    """Открывает TCP-соединение до сервера MAX (через прокси или напрямую, без авторизации)."""
    defaults = ExtraConfig()
    if cfg.web:
        u = urlparse(defaults.url)
        host, port = u.hostname, u.port or 443
    else:
        host, port = defaults.host, defaults.port

    if not cfg.max_proxy:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return

    # python-socks не знает socks5h/socks4a — для проверки приводим к его схемам
    p = urlparse(cfg.max_proxy)
    plain = {"socks5h": "socks5", "socks4a": "socks4"}.get(p.scheme, p.scheme)
    proxy = Proxy.from_url(p._replace(scheme=plain).geturl())
    sock = await proxy.connect(dest_host=host, dest_port=port, timeout=timeout)
    sock.close()


async def run_check(cfg: Config) -> int:
    ok = True
    via = f"через {mask_proxy(cfg.max_proxy)}" if cfg.max_proxy else "напрямую (без прокси)"

    try:
        await check_max_proxy(cfg)
        print(f"✅ MAX: соединение {via} до сервера MAX открыто")
    except Exception as e:
        ok = False
        print(f"❌ MAX: не удалось подключиться {via}: {redact(repr(e))}")

    store = ReplyStore(Path(":memory:"))
    bridge = Bridge(cfg, store)
    app = build_tg_app(cfg, bridge)
    try:
        await app.initialize()
        me = await app.bot.get_me()
        print(f"✅ Telegram: бот @{me.username} доступен"
              f" (прокси: {mask_proxy(cfg.tg_proxy)})")
    except Exception as e:
        ok = False
        print(f"❌ Telegram: {redact(repr(e))}")
    finally:
        await app.shutdown()
        store.close()
    return 0 if ok else 1


# ═════════════════════════════════════════════════════════════════════════════
# Запуск
# ═════════════════════════════════════════════════════════════════════════════

async def run(cfg: Config) -> None:
    # Первый вход (SMS-код / QR) интерактивный. Под systemd stdin отсутствует —
    # лучше сразу сказать об этом, чем падать с EOFError в цикле рестартов.
    if not cfg.max_token and not cfg.session_path.exists() and not sys.stdin.isatty():
        log.error(
            "Нет сохранённой сессии MAX (%s), а терминала для ввода SMS-кода/QR нет. "
            "Сначала запусти `python main.py` вручную по SSH и пройди вход.",
            cfg.session_path,
        )
        sys.exit(2)

    cfg.work_dir.mkdir(parents=True, exist_ok=True)
    store = ReplyStore(cfg.work_dir / "bridge.db")
    bridge = Bridge(cfg, store)
    app = build_tg_app(cfg, bridge)

    # Сначала Telegram — чтобы первые же сообщения из MAX было куда отправлять.
    await app.initialize()
    await app.start()
    await app.updater.start_polling(drop_pending_updates=True)
    log.info("Telegram запущен (прокси: %s)", mask_proxy(cfg.tg_proxy))

    client = build_max_client(cfg, bridge)
    bridge.max_client = client
    log.info("MAX: режим=%s, прокси=%s", cfg.max_mode, mask_proxy(cfg.max_proxy))

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            pass

    max_task = asyncio.create_task(client.start(), name="max")
    stop_task = asyncio.create_task(stop.wait(), name="stop")
    try:
        done, _ = await asyncio.wait({max_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
        if max_task in done:
            max_task.result()  # если клиент упал — пробросит исключение (systemd перезапустит)
            log.warning("MAX-клиент завершился без ошибки")
    finally:
        log.info("Останавливаюсь…")
        for t in (max_task, stop_task):
            t.cancel()
        await asyncio.gather(max_task, stop_task, return_exceptions=True)
        try:
            await client.close()
        except Exception:
            pass
        await app.updater.stop()
        await app.stop()
        await app.shutdown()
        store.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="MAX → Telegram bridge")
    parser.add_argument("--check", action="store_true", help="проверить прокси/Telegram и выйти")
    args = parser.parse_args()

    load_dotenv()
    try:
        cfg = Config.from_env()
    except ConfigError as e:
        print(f"Ошибка конфигурации: {e}", file=sys.stderr)
        sys.exit(2)

    setup_logging(cfg.log_level)

    if args.check:
        sys.exit(asyncio.run(run_check(cfg)))
    asyncio.run(run(cfg))


if __name__ == "__main__":
    main()
