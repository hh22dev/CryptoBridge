# -*- coding: utf-8 -*-
"""
CryptoBridge — десктопный мессенджер: Telegram (Telethon, MTProto) как транспорт
для сообщений, зашифрованных Fernet + PBKDF2HMAC.

Формат сообщения в Telegram:  <salt_base64>:<fernet_token>

Запуск:           python cryptobridge.py
Самопроверка:     python cryptobridge.py --selftest

Архитектура:
  * GUI — CustomTkinter, главный поток.
  * Telethon — отдельный поток со своим asyncio-циклом (без qasync: стабильнее).
  * PBKDF2 (480 000 итераций) — в ThreadPoolExecutor, интерфейс не фризится.
  * Связь backend -> GUI: потокобезопасная queue.Queue, GUI опрашивает её через after().
"""

import asyncio
import base64
import binascii
import json
import os
import queue
import sys
import threading
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ----------------------------------------------------------------------------
# Настройки
# ----------------------------------------------------------------------------
APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "cryptobridge_config.json"   # тут только API_ID/API_HASH/собеседник
SESSION_PATH = str(APP_DIR / "cryptobridge")         # файл сессии Telethon (cryptobridge.session)

KDF_ITERATIONS = 480_000
SALT_SIZE = 16
# True  -> соль кодируется urlsafe-base64 (-_), False -> стандартный base64 (+/).
# Декодер принимает ОБА варианта, это влияет только на то, что мы отправляем.
SALT_URLSAFE = False
TG_MAX_LEN = 4096        # лимит длины сообщения Telegram
KEY_CACHE_SIZE = 32


# ----------------------------------------------------------------------------
# Криптография
# ----------------------------------------------------------------------------
class CryptoBridge:
    """Fernet + PBKDF2HMAC(SHA256, 32 байта, 480000 итераций)."""

    def __init__(self):
        # кэш (passphrase, salt) -> fernet-ключ; живёт только в памяти
        self._cache: "OrderedDict[tuple, bytes]" = OrderedDict()
        self._lock = threading.Lock()

    # --- работа с солью ---
    @staticmethod
    def _b64_encode_salt(salt: bytes) -> str:
        enc = base64.urlsafe_b64encode if SALT_URLSAFE else base64.b64encode
        return enc(salt).decode("ascii")

    @staticmethod
    def _b64_decode_salt(s: str) -> bytes:
        # принимаем и стандартный, и urlsafe base64, с паддингом и без
        s = s.strip().replace("+", "-").replace("/", "_")
        s += "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s.encode("ascii"))

    # --- деривация ключа ---
    def _derive_key(self, passphrase: str, salt: bytes) -> bytes:
        cache_key = (passphrase, salt)
        with self._lock:
            if cache_key in self._cache:
                self._cache.move_to_end(cache_key)
                return self._cache[cache_key]
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=KDF_ITERATIONS,
        )
        key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
        with self._lock:
            self._cache[cache_key] = key
            while len(self._cache) > KEY_CACHE_SIZE:
                self._cache.popitem(last=False)
        return key

    # --- публичный API (синхронный; вызывать из executor) ---
    def encrypt(self, text: str, passphrase: str) -> str:
        salt = os.urandom(SALT_SIZE)
        key = self._derive_key(passphrase, salt)
        token = Fernet(key).encrypt(text.encode("utf-8")).decode("ascii")
        return f"{self._b64_encode_salt(salt)}:{token}"

    def decrypt(self, payload: str, passphrase: str) -> str:
        salt_b64, sep, token = payload.strip().partition(":")
        if not sep or not salt_b64 or not token:
            raise ValueError("неверный формат")
        salt = self._b64_decode_salt(salt_b64)
        key = self._derive_key(passphrase, salt)
        return Fernet(key).decrypt(token.encode("ascii")).decode("utf-8")

    def wipe(self):
        """Сбросить кэш ключей."""
        with self._lock:
            self._cache.clear()


def selftest():
    c = CryptoBridge()
    p = c.encrypt("привет, мир", "secret")
    print("Пример пакета:", p[:60] + "...")
    assert c.decrypt(p, "secret") == "привет, мир"
    try:
        c.decrypt(p, "wrong")
        raise SystemExit("ОШИБКА: неверный ключ принят")
    except InvalidToken:
        pass
    print("OK: шифрование/расшифровка работают, формат salt:token")


# ----------------------------------------------------------------------------
# Telegram backend (отдельный поток + свой asyncio-цикл)
# ----------------------------------------------------------------------------
class TgWorker:
    def __init__(self, ui_queue: "queue.Queue", crypto: CryptoBridge, get_passphrase):
        self.ui = ui_queue
        self.crypto = crypto
        self.get_passphrase = get_passphrase  # callable -> str
        self.loop = asyncio.new_event_loop()
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.client = None
        self.entity = None
        self._handler = None
        self._creds = None
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def submit(self, coro):
        """Запустить корутину в цикле Telethon из GUI-потока."""
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        fut.add_done_callback(self._report_errors)
        return fut

    def _report_errors(self, fut):
        try:
            fut.result()
        except Exception as e:  # noqa: BLE001
            self.ui.put(("system", f"Ошибка: {type(e).__name__}: {e}"))

    async def _ask(self, prompt: str, secret: bool = False) -> str:
        """Попросить GUI показать диалог ввода и дождаться ответа."""
        fut: Future = Future()
        self.ui.put(("ask", prompt, secret, fut))
        res = await asyncio.wrap_future(fut)
        if res is None:
            raise RuntimeError("Авторизация отменена")
        return res.strip()

    # --- подключение ---
    async def connect(self, api_id: int, api_hash: str, target: str):
        from telethon import TelegramClient
        from telethon.errors import SessionPasswordNeededError

        creds = (api_id, api_hash)
        if self.client is None or self._creds != creds:
            if self.client is not None:
                await self.client.disconnect()
            self.client = TelegramClient(SESSION_PATH, api_id, api_hash)
            self._creds = creds
            self._handler = None

        client = self.client
        self.ui.put(("status", "Подключение..."))
        await client.connect()

        if not await client.is_user_authorized():
            phone = await self._ask("Номер телефона (в формате +79991234567):")
            await client.send_code_request(phone)
            code = await self._ask("Код из Telegram:")
            try:
                await client.sign_in(phone, code)
            except SessionPasswordNeededError:
                pwd = await self._ask("Введите облачный пароль:", secret=True)
                await client.sign_in(password=pwd)

        await self.set_target(target)
        self.ui.put(("status", f"Подключено: {self._entity_name()}"))
        self.ui.put(("connected", None))

    def _entity_name(self) -> str:
        e = self.entity
        if e is None:
            return "—"
        name = getattr(e, "username", None)
        if name:
            return "@" + name
        parts = [getattr(e, "first_name", None), getattr(e, "last_name", None)]
        return " ".join(p for p in parts if p) or str(getattr(e, "id", "?"))

    async def set_target(self, target: str):
        """Сменить собеседника на лету (перерегистрация обработчика)."""
        from telethon import events

        client = self.client
        if client is None:
            raise RuntimeError("Сначала подключитесь")
        t = target.strip()
        if not t:
            raise ValueError("Укажите собеседника")
        key = int(t) if t.lstrip("-").isdigit() else t.lstrip("@")
        try:
            self.entity = await client.get_entity(key)
        except ValueError:
            # числовой ID может быть не в кэше — подгружаем диалоги и пробуем снова
            await client.get_dialogs()
            self.entity = await client.get_entity(key)

        if self._handler is not None:
            client.remove_event_handler(self._handler)

        async def on_msg(event):
            await self._on_incoming(event)

        self._handler = on_msg
        client.add_event_handler(
            on_msg, events.NewMessage(incoming=True, from_users=self.entity)
        )
        self.ui.put(("status", f"Подключено: {self._entity_name()}"))

    # --- входящие ---
    async def _on_incoming(self, event):
        text = event.raw_text or ""
        ts = event.date.astimezone() if event.date else datetime.now()
        passphrase = self.get_passphrase()
        plain = None
        if passphrase:
            try:
                plain = await self.loop.run_in_executor(
                    self.pool, self.crypto.decrypt, text, passphrase
                )
            except (InvalidToken, ValueError, binascii.Error, UnicodeError):
                plain = None
            except Exception:  # noqa: BLE001  — приложение не должно падать
                plain = None
        if plain is None:
            self.ui.put(("incoming_fail", ts))
        else:
            self.ui.put(("incoming", plain, ts))

    # --- исходящие ---
    async def send(self, text: str):
        if self.client is None or self.entity is None:
            self.ui.put(("system", "Сначала подключитесь."))
            return
        passphrase = self.get_passphrase()
        if not passphrase:
            self.ui.put(("system", "Введите passphrase."))
            return
        payload = await self.loop.run_in_executor(
            self.pool, self.crypto.encrypt, text, passphrase
        )
        if len(payload) > TG_MAX_LEN:
            self.ui.put((
                "system",
                f"Сообщение слишком длинное после шифрования ({len(payload)} > {TG_MAX_LEN}). "
                "Разбейте его на части.",
            ))
            return
        await self.client.send_message(self.entity, payload)
        self.ui.put(("outgoing", text, datetime.now()))

    async def shutdown(self):
        if self.client is not None:
            await self.client.disconnect()


# ----------------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------------
def run_gui():
    import tkinter as tk
    from tkinter import simpledialog

    import customtkinter as ctk

    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")

    class App(ctk.CTk):
        def __init__(self):
            super().__init__()
            self.title("CryptoBridge — шифрованный чат через Telegram")
            self.geometry("1060x740")
            self.minsize(820, 600)

            self.ui_queue: "queue.Queue" = queue.Queue()
            self.crypto = CryptoBridge()
            self._passphrase = ""          # только в RAM
            self.worker = TgWorker(self.ui_queue, self.crypto, lambda: self._passphrase)
            self.connected = False

            self._build_ui()
            self._load_config()
            self.protocol("WM_DELETE_WINDOW", self._on_close)
            self.after(100, self._poll_queue)

        # ---------- построение интерфейса ----------
        def _build_ui(self):
            # Палитра вдохновлена космическим неоном: глубокий синий и фиолетовый.
            bg, panel, field = "#09091c", "#12102b", "#1b1739"
            muted, violet, text = "#9992c4", "#a45cff", "#f4efff"
            self.configure(fg_color=bg)
            self.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(1, weight=1)

            header = ctk.CTkFrame(self, fg_color=panel, corner_radius=18, border_width=1, border_color="#302053")
            header.grid(row=0, column=0, sticky="ew", padx=22, pady=(20, 10))
            header.grid_columnconfigure(1, weight=1)
            ctk.CTkLabel(header, text="✦", font=ctk.CTkFont(size=30), text_color="#c794ff").grid(row=0, column=0, rowspan=2, padx=(20, 12), pady=12)
            ctk.CTkLabel(header, text="CRYPTOBRIDGE", font=ctk.CTkFont(size=19, weight="bold"), text_color=text, anchor="w").grid(row=0, column=1, sticky="sw", pady=(14, 0))
            ctk.CTkLabel(header, text="ВАШЕ ЛИЧНОЕ ПРОСТРАНСТВО ДЛЯ ОБЩЕНИЯ", font=ctk.CTkFont(size=10), text_color=muted, anchor="w").grid(row=1, column=1, sticky="nw", pady=(2, 14))
            self.status = ctk.CTkLabel(header, text="●  Не подключено", text_color="#b9a4dd", fg_color="#241a40", corner_radius=14, padx=16, pady=6)
            self.status.grid(row=0, column=2, rowspan=2, padx=18)

            body = ctk.CTkFrame(self, fg_color="transparent")
            body.grid(row=1, column=0, sticky="nsew", padx=22, pady=5)
            body.grid_columnconfigure(1, weight=1)
            body.grid_rowconfigure(0, weight=1)

            top = ctk.CTkFrame(body, width=280, fg_color=panel, corner_radius=18, border_width=1, border_color="#302053")
            top.grid(row=0, column=0, sticky="ns", padx=(0, 12))
            top.grid_propagate(False)
            top.grid_columnconfigure(0, weight=1)
            ctk.CTkLabel(top, text="ПОДКЛЮЧЕНИЕ", font=ctk.CTkFont(size=12, weight="bold"), text_color="#d9c7ff", anchor="w").grid(row=0, column=0, sticky="ew", padx=18, pady=(20, 3))
            ctk.CTkLabel(top, text="Настройте свой защищённый чат", font=ctk.CTkFont(size=11), text_color=muted, anchor="w").grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 12))
            def entry(row, label, placeholder="", secret=False):
                ctk.CTkLabel(top, text=label, text_color="#bcb1d9", font=ctk.CTkFont(size=11), anchor="w").grid(row=row, column=0, sticky="ew", padx=18, pady=(8, 3))
                widget = ctk.CTkEntry(top, placeholder_text=placeholder, show="•" if secret else None, height=36, fg_color=field, border_color="#3a2a5d", text_color=text, corner_radius=9)
                widget.grid(row=row+1, column=0, sticky="ew", padx=18)
                return widget
            self.e_api_id = entry(2, "API ID", "Telegram API ID")
            self.e_api_hash = entry(4, "API HASH", "Telegram API hash")
            self.e_target = entry(6, "СОБЕСЕДНИК", "@username или ID")
            self.e_pass = entry(8, "СЕКРЕТНАЯ ФРАЗА", "Общий пароль", True)
            self.var_save = tk.BooleanVar(value=True)
            ctk.CTkCheckBox(top, text="Сохранить API в конфиг", variable=self.var_save, font=ctk.CTkFont(size=11), text_color=muted, fg_color="#8d49df", hover_color="#a661f5", border_color="#615080", checkbox_width=17, checkbox_height=17).grid(row=10, column=0, sticky="w", padx=18, pady=(15, 8))
            self.btn_connect = ctk.CTkButton(top, text="Подключиться  ✦", height=38, corner_radius=10, fg_color="#883ee0", hover_color="#a45cff", command=self._on_connect)
            self.btn_connect.grid(row=11, column=0, sticky="ew", padx=18, pady=5)
            self.btn_apply = ctk.CTkButton(top, text="Применить настройки", height=34, corner_radius=10, fg_color="#282044", hover_color="#3a2a61", command=self._on_apply, state="disabled")
            self.btn_apply.grid(row=12, column=0, sticky="ew", padx=18, pady=5)
            ctk.CTkButton(top, text="Очистить чат и сбросить ключ", height=34, corner_radius=10, fg_color="transparent", border_width=1, border_color="#49315f", hover_color="#302043", text_color="#c7b4de", command=self._on_reset).grid(row=13, column=0, sticky="ew", padx=18, pady=(5, 18))

            credit = ctk.CTkFrame(top, fg_color="transparent")
            credit.grid(row=14, column=0, pady=(0, 14))
            ctk.CTkLabel(credit, text="Создатель: ", font=ctk.CTkFont(size=11), text_color=muted).pack(side="left")
            ctk.CTkLabel(credit, text="Hh22", font=ctk.CTkFont(size=11, weight="bold"), text_color="#bd93e8").pack(side="left")

            conversation = ctk.CTkFrame(body, fg_color=panel, corner_radius=18, border_width=1, border_color="#302053")
            conversation.grid(row=0, column=1, sticky="nsew")
            conversation.grid_columnconfigure(0, weight=1)
            conversation.grid_rowconfigure(1, weight=1)
            title = ctk.CTkFrame(conversation, fg_color="transparent")
            title.grid(row=0, column=0, sticky="ew", padx=20, pady=(15, 8))
            ctk.CTkLabel(title, text="✧", text_color="#cf9cff", font=ctk.CTkFont(size=28)).pack(side="left", padx=(0, 12))
            labels = ctk.CTkFrame(title, fg_color="transparent")
            labels.pack(side="left")
            ctk.CTkLabel(labels, text="Ваш диалог", font=ctk.CTkFont(size=18, weight="bold"), text_color=text, anchor="w").pack(anchor="w")
            ctk.CTkLabel(labels, text="Сообщения через Telegram", font=ctk.CTkFont(size=11), text_color=muted, anchor="w").pack(anchor="w")
            ctk.CTkLabel(title, text="✦  PRIVATE SPACE", text_color="#b78be9", font=ctk.CTkFont(size=10, weight="bold")).pack(side="right", padx=4)
            self.chat = ctk.CTkTextbox(conversation, wrap="word", state="disabled", fg_color="#0d0c22", text_color=text, corner_radius=12, border_width=1, border_color="#211a3c", font=ctk.CTkFont(size=14))
            self.chat.grid(row=1, column=0, sticky="nsew", padx=18, pady=(5, 10))
            self.chat.tag_config("me", foreground="#cba5ff", justify="right")
            self.chat.tag_config("peer", foreground="#8cddf3", justify="left")
            self.chat.tag_config("sys", foreground="#c6a3d9", justify="center")
            self.chat.tag_config("meta", foreground="#8174a6")
            bottom = ctk.CTkFrame(conversation, fg_color=field, corner_radius=12, border_width=1, border_color="#382657")
            bottom.grid(row=2, column=0, sticky="ew", padx=18, pady=(0, 18))
            bottom.grid_columnconfigure(0, weight=1)
            self.t_input = ctk.CTkTextbox(bottom, height=64, wrap="word", fg_color="transparent", text_color=text, font=ctk.CTkFont(size=13))
            self.t_input.grid(row=0, column=0, sticky="ew", padx=10, pady=6)
            self.t_input.bind("<Return>", self._on_enter)
            ctk.CTkButton(bottom, text="Отправить  ➜", width=130, height=42, corner_radius=10, fg_color="#883ee0", hover_color="#a45cff", command=self._send).grid(row=0, column=1, padx=10, pady=10)

        # ---------- конфиг (без passphrase!) ----------
        def _load_config(self):
            try:
                cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return
            self.e_api_id.insert(0, str(cfg.get("api_id", "")))
            self.e_api_hash.insert(0, cfg.get("api_hash", ""))
            self.e_target.insert(0, cfg.get("target", ""))

        def _save_config(self):
            cfg = {
                "api_id": self.e_api_id.get().strip(),
                "api_hash": self.e_api_hash.get().strip(),
                "target": self.e_target.get().strip(),
            }
            CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

        # ---------- вывод в чат ----------
        def _append(self, text: str, tag: str, ts=None):
            self.chat.configure(state="normal")
            if ts is not None:
                self.chat.insert("end", ts.strftime("%H:%M:%S") + "\n", ("meta", tag))
            self.chat.insert("end", text + "\n\n", tag)
            self.chat.configure(state="disabled")
            self.chat.see("end")

        # ---------- обработчики кнопок ----------
        def _on_connect(self):
            try:
                api_id = int(self.e_api_id.get().strip())
            except ValueError:
                self._append("API_ID должен быть числом.", "sys")
                return
            api_hash = self.e_api_hash.get().strip()
            target = self.e_target.get().strip()
            if not api_hash or not target:
                self._append("Заполните API_HASH и собеседника.", "sys")
                return
            self._passphrase = self.e_pass.get()
            if self.var_save.get():
                try:
                    self._save_config()
                except OSError as e:
                    self._append(f"Не удалось сохранить конфиг: {e}", "sys")
            self.btn_connect.configure(state="disabled")
            fut = self.worker.submit(self.worker.connect(api_id, api_hash, target))
            fut.add_done_callback(lambda _f: self.ui_queue.put(("connect_done", None)))

        def _on_apply(self):
            """Сменить passphrase и/или собеседника без перезапуска."""
            self._passphrase = self.e_pass.get()
            self.worker.submit(self.worker.set_target(self.e_target.get()))
            self._append("Параметры обновлены.", "sys")

        def _on_reset(self):
            self.chat.configure(state="normal")
            self.chat.delete("1.0", "end")
            self.chat.configure(state="disabled")
            self.t_input.delete("1.0", "end")
            self.e_pass.delete(0, "end")
            self._passphrase = ""
            self.crypto.wipe()
            self._append("Чат очищен, passphrase сброшен.", "sys")

        def _on_enter(self, event):
            if event.state & 0x0001:      # Shift+Enter -> перенос строки
                return None
            self._send()
            return "break"

        def _send(self):
            text = self.t_input.get("1.0", "end").strip()
            if not text:
                return
            if not self.connected:
                self._append("Сначала подключитесь.", "sys")
                return
            self._passphrase = self.e_pass.get()
            self.t_input.delete("1.0", "end")
            self.worker.submit(self.worker.send(text))

        # ---------- очередь событий backend -> GUI ----------
        def _poll_queue(self):
            try:
                while True:
                    ev = self.ui_queue.get_nowait()
                    kind = ev[0]
                    if kind == "incoming":
                        self._append(ev[1], "peer", ev[2])
                    elif kind == "incoming_fail":
                        self._append(
                            "[Не удалось расшифровать сообщение: неверный ключ или формат]",
                            "sys", ev[1],
                        )
                    elif kind == "outgoing":
                        self._append(ev[1], "me", ev[2])
                    elif kind == "system":
                        self._append(ev[1], "sys")
                    elif kind == "status":
                        self.status.configure(text=ev[1])
                    elif kind == "connected":
                        self.connected = True
                        self.btn_apply.configure(state="normal")
                    elif kind == "connect_done":
                        self.btn_connect.configure(state="normal")
                    elif kind == "ask":
                        _, prompt, secret, fut = ev
                        val = simpledialog.askstring(
                            "Авторизация Telegram", prompt, show="*" if secret else None, parent=self
                        )
                        fut.set_result(val)
            except queue.Empty:
                pass
            self.after(100, self._poll_queue)

        def _on_close(self):
            try:
                self.worker.submit(self.worker.shutdown()).result(timeout=3)
            except Exception:  # noqa: BLE001
                pass
            self.destroy()

    App().mainloop()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        run_gui()

