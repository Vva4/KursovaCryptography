import os
import re
import hashlib
from cryptography.fernet import Fernet
import mysql.connector

# --- Настройки за базата чрез променливи на средата ---

DB_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "localhost"),
    "user": os.environ.get("MYSQL_USER", "root"),
    "password": os.environ.get("MYSQL_PASSWORD"),  # задължително трябва да е зададена
    "database": os.environ.get("MYSQL_DB", "secure_demo")
}

KEY_FILE = "secret.key"


# --- Работа с ключа ---

def generate_key():
    """Генерира нов ключ и го записва във файл."""
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)


def load_key():
    """Зарежда ключа от файл (ако няма – създава го)."""
    try:
        with open(KEY_FILE, "rb") as f:
            key = f.read()
    except FileNotFoundError:
        generate_key()
        with open(KEY_FILE, "rb") as f:
            key = f.read()
    return key


key = load_key()
fernet = Fernet(key)


# --- Криптиране / декриптиране и хеш на ЕГН ---

def encrypt_egn(egn: str) -> bytes:
    """Криптира ЕГН (или друга чувствителна стойност)."""
    return fernet.encrypt(egn.encode("utf-8"))


def decrypt_egn(token: bytes) -> str:
    """Декриптира криптираното ЕГН."""
    return fernet.decrypt(token).decode("utf-8")


def hash_egn(egn: str) -> bytes:
    """Връща SHA-256 хеш на ЕГН-то като 32 байта."""
    return hashlib.sha256(egn.encode("utf-8")).digest()


# --- Валидация на входните данни ---

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_valid_email(email: str) -> bool:
    """Проверява дали имейлът има базово валиден формат."""
    return bool(EMAIL_REGEX.match(email))


def is_valid_egn(egn: str) -> bool:
    """
    Проверява дали ЕГН-то е валидно по базови критерии:
    - точно 10 символа
    - всички са цифри
    (Не правим пълна проверка на контролната сума, достатъчно е за демото.)
    """
    return len(egn) == 10 and egn.isdigit()


# --- Работа с MySQL ---

def get_connection():
    """Създава връзка към MySQL, използвайки DB_CONFIG."""
    if DB_CONFIG["password"] is None:
        raise ValueError(
            "MYSQL_PASSWORD не е зададена. Задай я като променлива на средата "
            "преди да стартираш скрипта."
        )
    return mysql.connector.connect(**DB_CONFIG)


def insert_user(name: str, email: str, egn_plain: str) -> int:
    """
    Добавя потребител с криптирано ЕГН в базата.
    Връща 1, ако е добавен нов ред, или 0, ако е игнориран
    (дублиращ email или ЕГН).
    """
    conn = get_connection()
    cursor = conn.cursor()

    egn_encrypted = encrypt_egn(egn_plain)
    egn_hashed = hash_egn(egn_plain)

    sql = """
        INSERT IGNORE INTO users (name, email, egn_enc, egn_hash)
        VALUES (%s, %s, %s, %s)
    """
    cursor.execute(sql, (name, email, egn_encrypted, egn_hashed))
    conn.commit()

    inserted = cursor.rowcount  # 1 ако е добавен, 0 ако е игнориран

    cursor.close()
    conn.close()
    return inserted


def fetch_users():
    """Вади всички потребители и декриптира ЕГН-то им."""
    conn = get_connection()
    cursor = conn.cursor()

    sql = "SELECT id, name, email, egn_enc, created_at FROM users"
    cursor.execute(sql)
    rows = cursor.fetchall()

    cursor.close()
    conn.close()

    result = []
    for row in rows:
        user_id, name, email, egn_enc, created_at = row
        egn_plain = decrypt_egn(egn_enc)
        result.append((user_id, name, email, egn_plain, created_at))
    return result


if __name__ == "__main__":
    print("=== Демонстрация за криптиране и декриптиране на данни в MySQL ===")
    print("Въведи потребители. Остави Име празно и натисни Enter за край.\n")

    while True:
        name = input("Име (Enter за край): ").strip()
        if not name:
            break

        email = input("Имейл: ").strip()
        egn = input("ЕГН: ").strip()

        if not email or not egn:
            print("Имейл и ЕГН са задължителни.\n")
            continue

        if not is_valid_email(email):
            print("Невалиден имейл. Моля, въведи адрес във формат user@example.com.\n")
            continue

        if not is_valid_egn(egn):
            print("Невалидно ЕГН. Трябва да съдържа точно 10 цифри.\n")
            continue

        try:
            inserted = insert_user(name, email, egn)
            if inserted == 1:
                print("-> Потребителят е добавен успешно.\n")
            else:
                print("-> Записът не беше добавен (дублиращ email или ЕГН).\n")
        except Exception as e:
            print(f"Възникна грешка при добавяне на потребител: {e}\n")

    print("\nВсички потребители в базата (с декриптирано ЕГН):")
    users = fetch_users()
    for user_id, name, email, egn_plain, created_at in users:
        print(f"{user_id}: {name} | {email} | ЕГН: {egn_plain} | {created_at}")