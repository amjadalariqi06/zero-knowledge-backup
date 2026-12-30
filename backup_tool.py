"""
Zero-Knowledge Backup Tool
Hybrid encryption: AES-256-GCM (file data) + RSA-2048-OAEP (session key)
Authenticity:      RSA-PSS-SHA256 signature over the whole backup (v2)
Integrity proof:   SHA-256 fingerprint stored in the encrypted manifest

File format v2 (.zbk), signed:
    "ZBK2" | enc_key_len (2B BE) | encrypted AES key | nonce (12B) |
    sig_len (2B BE) | RSA-PSS signature | ciphertext + GCM tag
    Signature covers: "ZBK2" + enc_key_len + encrypted key + nonce + ciphertext

File format v1 (.zbk), unsigned (still readable):
    "ZBK1" | enc_key_len (2B BE) | encrypted AES key | nonce (12B) |
    ciphertext + GCM tag

Plaintext package (inside the encryption, v2):
    "ZBP1" | manifest_len (4B BE) | manifest JSON | payload
    manifest: {name, kind: file|bundle, sha256, files:[{name,size,sha256}]}
    payload:  file bytes, or a ZIP archive for folders / multiple files
"""

import argparse
import getpass
import hashlib
import io
import json
import os
import struct
import sys
import webbrowser
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE_DIR, "keys")
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")
MAGIC_V1 = b"ZBK1"
MAGIC_V2 = b"ZBK2"
PACKAGE_MAGIC = b"ZBP1"


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- keys
def generate_keys(password: str | None = None, force: bool = False) -> bool:
    """Generate an RSA-2048 key pair into keys/."""
    if os.path.exists(PRIVATE_KEY_PATH) and not force:
        print("[-] توجد مفاتيح حالية. توليد مفاتيح جديدة سيجعل النسخ القديمة غير قابلة للاستعادة.")
        answer = input("    هل أنت متأكد؟ اكتب yes للمتابعة: ").strip().lower()
        if answer != "yes":
            print("[*] تم الإلغاء، المفاتيح الحالية لم تتغير.")
            return False

    os.makedirs(KEYS_DIR, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    encryption_algo = (
        serialization.BestAvailableEncryption(password.encode())
        if password
        else serialization.NoEncryption()
    )

    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algo,
        ))
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print(f"[+] تم توليد المفاتيح بنجاح في: {KEYS_DIR}")
    print("    public_key.pem  -> يمكن مشاركته، للتشفير والتحقق من التوقيع")
    print("    private_key.pem -> سرّي، لفك التشفير والتوقيع. لا ترفعه للسحابة أبداً.")
    return True


def load_public_key():
    with open(PUBLIC_KEY_PATH, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key(password: str | None = None):
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(), password=password.encode() if password else None
        )


# ---------------------------------------------------------------- packaging
def build_package(paths: list[str]) -> tuple[bytes, dict]:
    """Return (package_bytes, manifest) for one file, many files, or a folder."""
    paths = [p.strip().strip('"') for p in paths]
    files: list[tuple[str, bytes]] = []  # (archive name, data)

    if len(paths) == 1 and os.path.isfile(paths[0]):
        data = Path(paths[0]).read_bytes()
        manifest = {
            "name": os.path.basename(paths[0]),
            "kind": "file",
            "sha256": sha256_hex(data),
            "files": [{"name": os.path.basename(paths[0]),
                       "size": len(data), "sha256": sha256_hex(data)}],
        }
        payload = data
    else:
        for p in paths:
            if os.path.isdir(p):
                root = Path(p)
                for fp in sorted(root.rglob("*")):
                    if fp.is_file():
                        files.append((str(fp.relative_to(root.parent)), fp.read_bytes()))
            elif os.path.isfile(p):
                files.append((os.path.basename(p), Path(p).read_bytes()))
            else:
                raise FileNotFoundError(p)
        if not files:
            raise ValueError("لا توجد ملفات للنسخ")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in files:
                zf.writestr(name, data)
        payload = buf.getvalue()
        bundle_name = (os.path.basename(os.path.normpath(paths[0]))
                       if len(paths) == 1 else "backup-bundle")
        manifest = {
            "name": bundle_name,
            "kind": "bundle",
            "sha256": sha256_hex(payload),
            "files": [{"name": n, "size": len(d), "sha256": sha256_hex(d)}
                      for n, d in files],
        }

    manifest_json = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
    package = PACKAGE_MAGIC + struct.pack(">I", len(manifest_json)) + manifest_json + payload
    return package, manifest


def parse_package(package: bytes) -> tuple[dict | None, bytes]:
    """Split a decrypted package into (manifest, payload). v1 = (None, raw)."""
    if not package.startswith(PACKAGE_MAGIC):
        return None, package
    mlen = struct.unpack(">I", package[4:8])[0]
    manifest = json.loads(package[8:8 + mlen].decode("utf-8"))
    return manifest, package[8 + mlen:]


# ---------------------------------------------------------------- backup
def encrypt_backup(input_paths, output_path: str | None = None,
                   password: str | None = None, sign: bool = True) -> bool:
    """Encrypt a file/folder/many files; sign with RSA-PSS when possible."""
    if isinstance(input_paths, str):
        input_paths = [input_paths]
    if not os.path.exists(PUBLIC_KEY_PATH):
        print("[-] لا يوجد مفتاح عام. ولّد المفاتيح أولاً (الخيار 1).")
        return False

    try:
        package, manifest = build_package(input_paths)
    except (FileNotFoundError, ValueError) as e:
        print(f"[-] تعذّر قراءة المدخلات: {e}")
        return False

    if not output_path:
        base = input_paths[0].rstrip("/\\")
        output_path = base + ".zbk"
    output_path = output_path.strip().strip('"')

    public_key = load_public_key()

    # Fresh random session key + nonce for every backup (never reused).
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, package, MAGIC_V2)
    encrypted_aes_key = public_key.encrypt(aes_key, _oaep())

    header = MAGIC_V2 + struct.pack(">H", len(encrypted_aes_key)) + encrypted_aes_key + nonce

    signature = b""
    if sign:
        if not os.path.exists(PRIVATE_KEY_PATH):
            print("[-] التوقيع يحتاج المفتاح الخاص، وهو غير موجود.")
            return False
        try:
            private_key = load_private_key(password)
        except ValueError:
            print("[-] كلمة مرور المفتاح الخاص خاطئة.")
            return False
        signature = private_key.sign(header + ciphertext, _pss(), hashes.SHA256())

    with open(output_path, "wb") as f:
        f.write(header)
        f.write(struct.pack(">H", len(signature)))
        f.write(signature)
        f.write(ciphertext)

    kind_ar = "ملف" if manifest["kind"] == "file" else f"حزمة ({len(manifest['files'])} ملف)"
    print(f"[+] تم تشفير النسخة الاحتياطية ({kind_ar}): {output_path}")
    print(f"    SHA-256 للأصل: {manifest['sha256']}")
    print(f"    التوقيع الرقمي RSA-PSS: {'تم' if signature else 'بدون توقيع'}")
    return True


# ---------------------------------------------------------------- restore
def decrypt_backup(backup_path: str, output_path: str,
                   password: str | None = None) -> bool:
    """Verify signature, decrypt, verify SHA-256, then write/extract."""
    backup_path = backup_path.strip().strip('"')
    output_path = output_path.strip().strip('"')
    if not os.path.isfile(backup_path):
        print(f"[-] ملف النسخة الاحتياطية غير موجود: {backup_path}")
        return False
    if not os.path.exists(PRIVATE_KEY_PATH):
        print("[-] لا يوجد مفتاح خاص في مجلد keys.")
        return False

    try:
        private_key = load_private_key(password)
    except ValueError:
        print("[-] كلمة مرور المفتاح الخاص خاطئة.")
        return False

    data = Path(backup_path).read_bytes()
    magic = data[:4]
    if magic not in (MAGIC_V1, MAGIC_V2):
        print("[-] صيغة الملف غير صحيحة أو تم العبث برأس الملف.")
        return False
    enc_key_len = struct.unpack(">H", data[4:6])[0]
    encrypted_aes_key = data[6:6 + enc_key_len]
    nonce = data[6 + enc_key_len:6 + enc_key_len + 12]
    rest = data[6 + enc_key_len + 12:]

    signature = b""
    if magic == MAGIC_V2:
        sig_len = struct.unpack(">H", rest[:2])[0]
        signature, ciphertext = rest[2:2 + sig_len], rest[2 + sig_len:]
    else:
        ciphertext = rest

    # 1) Authenticity: verify RSA-PSS signature BEFORE decrypting.
    if signature:
        header = data[:6 + enc_key_len + 12]
        try:
            private_key.public_key().verify(
                signature, header + ciphertext, _pss(), hashes.SHA256())
            print("[+] التوقيع الرقمي صحيح: النسخة أصلية ولم تُعدّل.")
        except InvalidSignature:
            print("[!] تحذير أمني: التوقيع الرقمي غير صحيح!")
            print("    النسخة معدّلة أو ليست من صاحب المفتاح. تم إلغاء الاستعادة.")
            return False
    else:
        print("[*] نسخة بدون توقيع رقمي (صيغة قديمة أو توقيع معطّل).")

    # 2) Unwrap AES key, 3) decrypt + GCM tag check.
    try:
        aes_key = private_key.decrypt(encrypted_aes_key, _oaep())
    except ValueError:
        print("[-] فشل فك تشفير المفتاح (مفتاح خاص خاطئ أو بيانات تالفة).")
        return False
    try:
        package = AESGCM(aes_key).decrypt(nonce, ciphertext, magic)
    except InvalidTag:
        print("[!] تحذير أمني: تم اكتشاف تعديل/تلاعب في ملف النسخة الاحتياطية!")
        print("    تم إلغاء الاستعادة، ولم يُكتب أي ملف.")
        return False

    manifest, payload = parse_package(package)

    # 4) SHA-256 fingerprint check against the manifest.
    if manifest:
        actual = sha256_hex(payload)
        print(f"    SHA-256 بعد الاستعادة: {actual}")
        if actual != manifest["sha256"]:
            print("[!] بصمة SHA-256 لا تطابق الأصل! تم إلغاء الاستعادة.")
            return False
        print("[+] بصمة SHA-256 مطابقة للأصل.")

    if manifest and manifest["kind"] == "bundle":
        out_dir = Path(output_path)
        out_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                target = (out_dir / info.filename).resolve()
                if not str(target).startswith(str(out_dir.resolve())):
                    print(f"[-] مسار خطير داخل الحزمة، تم تخطيه: {info.filename}")
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(info.filename))
        print(f"[+] تمت استعادة الحزمة ({len(manifest['files'])} ملف) إلى: {output_path}")
        for entry in manifest["files"]:
            print(f"    - {entry['name']}  ({entry['size']} بايت)  {entry['sha256'][:16]}…")
    else:
        Path(output_path).write_bytes(payload)
        print(f"[+] تمت الاستعادة والتحقق من سلامة الملف: {output_path}")
    return True


# ---------------------------------------------------------------- GUI / CLI
def open_gui() -> bool:
    """Open the HTML GUI (index.html next to this script) in the browser."""
    gui_path = Path(BASE_DIR) / "index.html"
    if not gui_path.is_file():
        print(f"[-] ملف الواجهة غير موجود: {gui_path}")
        return False
    url = gui_path.as_uri()
    print(f"[+] فتح الواجهة الرسومية في المتصفح: {url}")
    return webbrowser.open(url)


def interactive() -> None:
    while True:
        print("\n=== أداة النسخ الاحتياطي المشفّر (Zero-Knowledge Backup) ===")
        print("1. توليد مفاتيح RSA (Generate Keys)")
        print("2. تشفير ملف أو مجلد / نسخة احتياطية موقّعة (Backup)")
        print("3. فك تشفير واستعادة (Restore)")
        print("4. فتح الواجهة الرسومية HTML في المتصفح (GUI)")
        print("0. خروج")
        choice = input("اختر رقم العملية: ").strip()

        if choice == "1":
            pwd = getpass.getpass("كلمة مرور لحماية المفتاح الخاص (Enter = بدون): ") or None
            generate_keys(pwd)
        elif choice == "2":
            src = input("مسار الملف أو المجلد (عدة مسارات تفصلها فاصلة منقوطة ;): ").strip()
            dst = input("مسار الحفظ (Enter = الافتراضي .zbk): ").strip() or None
            pwd = getpass.getpass("كلمة مرور المفتاح الخاص للتوقيع (Enter = بدون): ") or None
            encrypt_backup([s for s in src.split(";") if s.strip()], dst, pwd)
        elif choice == "3":
            src = input("مسار ملف النسخة الاحتياطية (.zbk): ").strip()
            dst = input("مسار الاستعادة (ملف، أو مجلد للحزم): ").strip()
            pwd = getpass.getpass("كلمة مرور المفتاح الخاص (Enter = بدون): ") or None
            decrypt_backup(src, dst, pwd)
        elif choice == "4":
            open_gui()
        elif choice == "0":
            break
        else:
            print("خيار غير صحيح.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zero-Knowledge Backup (AES-256-GCM + RSA-2048 + RSA-PSS signature)")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("genkeys", help="توليد مفاتيح RSA")
    sub.add_parser("gui", help="فتح الواجهة الرسومية HTML في المتصفح")
    p_enc = sub.add_parser("backup", help="تشفير ملف أو مجلد أو عدة ملفات")
    p_enc.add_argument("inputs", nargs="+", help="ملف/مجلد واحد أو أكثر")
    p_enc.add_argument("-o", "--output", help="مسار ملف .zbk الناتج")
    p_enc.add_argument("--no-sign", action="store_true", help="بدون توقيع رقمي")
    p_dec = sub.add_parser("restore", help="استعادة ملف أو حزمة")
    p_dec.add_argument("input")
    p_dec.add_argument("output", help="ملف، أو مجلد عند استعادة حزمة")

    args = parser.parse_args()
    if args.cmd == "gui":
        return 0 if open_gui() else 1
    if args.cmd == "genkeys":
        pwd = getpass.getpass("كلمة مرور المفتاح الخاص (Enter = بدون): ") or None
        return 0 if generate_keys(pwd) else 1
    if args.cmd == "backup":
        # Legacy form: backup <input> <output.zbk>
        if (len(args.inputs) == 2 and args.inputs[1].endswith(".zbk")
                and not os.path.exists(args.inputs[1]) and not args.output):
            args.output = args.inputs.pop()
        pwd = None
        if not args.no_sign:
            pwd = getpass.getpass("كلمة مرور المفتاح الخاص للتوقيع (Enter = بدون): ") or None
        return 0 if encrypt_backup(args.inputs, args.output, pwd,
                                   sign=not args.no_sign) else 1
    if args.cmd == "restore":
        pwd = getpass.getpass("كلمة مرور المفتاح الخاص (Enter = بدون): ") or None
        return 0 if decrypt_backup(args.input, args.output, pwd) else 1

    interactive()
    return 0


if __name__ == "__main__":
    sys.exit(main())
