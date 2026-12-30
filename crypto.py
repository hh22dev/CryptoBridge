import base64
import getpass
import pyperclip
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Общая соль (должна быть одинаковой у вас и собеседника)
SALT = b"messenger_secret_salt_2026"


def key_from_password(password: str) -> bytes:
    """Надёжно превращает пароль в ключ с помощью PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=SALT,
        iterations=480_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def main():
    print("=== Шифратор сообщений для Windows ===")
    password = getpass.getpass ("Введите общий секретный пароль: ").strip()
    if not password:
        print("Пароль не может быть пустым.")
        return

    print("Генерация ключа...")
    cipher = Fernet(key_from_password(password))
    print("Готово!\n")

    while True:
        mode = input("[1] Зашифровать | [2] Расшифровать (из буфера) | [0] Выход: ").strip()

        if mode == "1":
            text = input("Текст для отправки: ")
            encrypted = cipher.encrypt(text.encode("utf-8")).decode("utf-8")
            pyperclip.copy(encrypted)
            print("\nШифр скопирован в буфер обмена! Просто нажмите Ctrl+V в мессенджере.\n")

        elif mode == "2":
            # Берём текст прямо из буфера обмена, если вы уже скопировали сообщение
            clipboard_text = pyperclip.paste().strip()
            token = input(f"Нажмите Enter, чтобы расшифровать из буфера, или вставьте вручную:\n> ").strip()
            if not token:
                token = clipboard_text

            try:
                decrypted = cipher.decrypt(token.encode("utf-8")).decode("utf-8")
                print(f"\nСообщение: {decrypted}\n")
            except InvalidToken:
                print("\nОшибка: неверный пароль или в буфере не шифр!\n")

        elif mode == "0":
            break
        else:
            print("Неизвестная команда.\n")


if __name__ == "__main__":
    main()