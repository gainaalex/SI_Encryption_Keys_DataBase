import os
import subprocess
import hashlib
from db_config import SessionLocal
from models.models import Algoritm, EncryptionKey, File

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import os as os_sys

def calculate_file_hash(file_path):
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:

        while chunk := f.read(8192):
            hasher.update(chunk)
    return hasher.hexdigest()

def afisare_debug_cheie(cale_cheie):

    print(f"\n[DEBUG] Se incarca cheia de la calea: {cale_cheie}")
    try:
        with open(cale_cheie, 'r') as f:
            continut = f.read()
            print(f"[DEBUG] Continut cheie: {continut}")
    except Exception as e:
        print(f"[DEBUG] Eroare citire cheie: {e}")


def encrypt_ssl(input_file_path, output_file_path, key_file_path, alg_name_openssl):
    print(f"Se apeleaza OpenSSL pentru criptare ({alg_name_openssl})...")

    comanda = [
        "openssl", "enc", f"--{alg_name_openssl}",
        "-in", input_file_path,
        "-out", output_file_path,
        "-pass", f"file:{key_file_path}",
        "-pbkdf2"
    ]

    try:
        subprocess.run(comanda, capture_output=True, text = True, check = True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Eroare, OpenSSL a esuat:\n {e.stderr}")
        return False

def decrypt_ssl(input_file_path, output_file_path, key_file_path, alg_name_openssl):
    print(f"Se apeleaza OpenSSL pt decriptare ({alg_name_openssl})...")

    comanda = [
        "openssl", "enc", "-d", f"--{alg_name_openssl}",
        "-in", input_file_path,
        "-out", output_file_path,
        "-pass", f"file:{key_file_path}",
        "-pbkdf2"
    ]

    try:
        subprocess.run(comanda, capture_output=True, text = True, check = True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Eroare, decriptare OpenSSL a esuat:\n {e.stderr}")
        return False

def framework_alternativ(input_file_path):

    print("\n TEST FRAMEWORK ALTERNATIV")

    cheie_aes = os_sys.urandom(32)
    iv = os_sys.urandom(16)

    cipher = Cipher(algorithms.AES(cheie_aes), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()

    output_path = input_file_path + ".crypto_alternativ"

    try:
        with open(input_file_path, "rb") as f:
            date_org = f.read()

        date_padded = padder.update(date_org) + padder.finalize()
        date_encrypted = encryptor.update(date_padded) + encryptor.finalize()

        with open(output_path, "wb") as f:
            f.write(iv + date_encrypted)

        print(f"Succes, fisierul a fost criptat cu alt framework: {output_path}")
    except Exception as e:
        print(f"Err in framework: {e}")
def interface():
    db = SessionLocal()
    while True:
        print("\n" + "="*40)
        print(" MENIU CRIPTARE(Interfata OpenSSL) ")
        print("="*40)
        print("1. Vezi / Alege Algoritmii disponibili")
        print("2. Vezi / Alege Cheile disponibile")
        print("3. Adauga un fisier in baza de date")
        print("4. CRIPTEAZA UN  FISIER (Folosind DB + OpenSSL)")
        print("5. DECRIPTEAZA UN  FISIER (Folosind DB + OpenSSL)")
        print("6. DEBUG: Afiseaza continut cheie")
        print("7. TEST: Criptare cu alt framework")
        print("0. Iesire")
        print("=" * 40)

        optiune = input()
        if optiune == "0":
            print("Ceau!")
            break
        elif optiune == "1":
            algoritmi = db.query(Algoritm).all()
            print("\n---Algoritmi din DB---")
            for alg in algoritmi:
                print(f"ID: {alg.id} | Nume: {alg.name} | Mod: {alg.mode}")
        elif optiune == "2":
            chei = db.query(EncryptionKey).all()
            print("\n---Encryption Key din DB---")
            for c in chei:
                print(f"ID Cheie: {c.id} | Algoritm ID: {c.alg_id} | Path File Key: {c.private_key_path}")
        elif optiune == "3":
            nume_fisier = input("Introdu numele fisierului: ")
            cale_fisier = input("Introdu calea fisierului: ")

            if not os.path.exists(cale_fisier):
                print("Eroare: Fisierul nu exista")
                continue

            hash_real = calculate_file_hash(cale_fisier)
            print(f"Hash generat: {hash_real}")

            new_file = File(
                name = nume_fisier,
                path = cale_fisier,
                size_bytes = os.path.getsize(cale_fisier),
                hash_original = hash_real
            )
            db.add(new_file)
            db.commit()
            print("Fisier adaugat in baza de date!")
        elif optiune == "4":
            print("\n---SELECTIE PENTRU CRIPTARE---")

            fisiere = db.query(File).filter(File.encrypted_file_path == None).all()
            if not fisiere:
                print("Nu ai niciun fisier in DB!")
                continue
            for f in fisiere:
                print(f"ID: {f.id} | Nume: {f.name} | Cale: {f.path}")
            fisier_id = int(input("Alege ID-ul fisierului de criptat: "))
            fisier_ales = db.query(File).filter(File.id == fisier_id).first()



            keys = db.query(EncryptionKey).all()
            if not keys:
                print("Nu ai nicio cheie in DB!")
                continue
            for c in keys:
                print(f"ID Cheie: {c.id} | Algoritm ID: {c.alg_id} | Path File Key: {c.private_key_path}")
            key_id = int(input("Alege ID-ul cheii de folosit: "))
            key_aleasa = db.query(EncryptionKey).filter(EncryptionKey.id == key_id).first()

            alg_key = key_aleasa.algoritm

            alg_name_openssl = alg_key.name.lower()
            if alg_key.mode:
                alg_name_openssl += f"-{alg_key.mode.lower()}"
            folder = os.path.dirname(fisier_ales.path)
            nume = os.path.basename(fisier_ales.path)
            cale_output = os.path.join(folder, "enc_" + nume)

            succes = encrypt_ssl(
                input_file_path=fisier_ales.path,
                output_file_path=cale_output,
                key_file_path=key_aleasa.private_key_path,
                alg_name_openssl=alg_name_openssl
            )

            if succes:
                fisier_ales.encrypted_file_path = cale_output
                db.commit()
                print(f"Fisierul a fost actualizat in DB cu noua cale criptate: {cale_output}")
        elif optiune == "5":
            print("\n---SELECTIE PENTRU DECRIPTARE---")
            fisiere = db.query(File).filter(File.encrypted_file_path != None).all()
            if not fisiere:
                print("Nu ai niciun fisier criptat in DB!")
                continue
            for f in fisiere:
                print(f"ID: {f.id} | Nume: {f.name} | Encrypted Path: {f.encrypted_file_path}")

            fisier_id = int(input("Alege ID-ul fisierului de decriptat: "))
            fisier_ales = db.query(File).filter(File.id == fisier_id).first()

            keys = db.query(EncryptionKey).all()
            for c in keys:
                print(f"ID Cheie: {c.id} | Path Key: {c.private_key_path}")
            key_id = int(input("Alege ID-ul cheii cu care a fost criptat: "))
            key_aleasa = db.query(EncryptionKey).filter(EncryptionKey.id == key_id).first()

            alg_key = key_aleasa.algoritm
            alg_name_openssl = alg_key.name.lower()
            if alg_key.mode:
                alg_name_openssl += f"-{alg_key.mode.lower()}"

            folder = os.path.dirname(fisier_ales.path)
            nume = os.path.basename(fisier_ales.path)
            cale_output = os.path.join(folder, "dec_" + nume)

            succes = decrypt_ssl(
                input_file_path = fisier_ales.encrypted_file_path,
                output_file_path = cale_output,
                key_file_path = key_aleasa.private_key_path,
                alg_name_openssl=alg_name_openssl
            )

            if succes:
                hash_decrypted = calculate_file_hash(cale_output)
                print(f"\nHash fisier orginal: {fisier_ales.hash_original}")
                print(f"Hash fisier decriptat: {hash_decrypted}")
                if hash_decrypted == fisier_ales.hash_original:
                    print("Fisier restaurat")
                else:
                    print("Nu se potrivesc hash-urile")

                fisier_ales.encrypted_file_path = None
                db.commit()
        elif optiune == "6":
            print("\n---DEBUG CHEIE---")
            keys = db.query(EncryptionKey).all()
            for c in keys:
                print(f"ID Cheie: {c.id} | Path Key: {c.private_key_path}")

            try:
                key_id = int(input("Alege ID-ul cheii pt debug: "))
                key_aleasa = db.query(EncryptionKey).filter(EncryptionKey.id == key_id).first()
                afisare_debug_cheie(key_aleasa.private_key_path)
            except Exception:
                print("ID invalid")
        elif optiune == "7":
            print("\n---TEST ALT FRAMEWORK---")
            fisiere =db.query(File).all()
            if not fisiere:
                print("Adaugati un fisier in DB(Optiunea 3).")
                continue
            for f in fisiere:
                print(f"ID: {f.id} | Nume: {f.name} | Cale: {f.path}")
            fisier_id = int(input("Alege ID-ul fisierului pt test: "))
            fisier_ales = db.query(File).filter(File.id == fisier_id).first()

            framework_alternativ(fisier_ales.path)

        else:
            print("Optiune invalida.")
        db.close()


if __name__ == "__main__":
    interface()