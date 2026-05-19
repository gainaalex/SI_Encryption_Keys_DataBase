import os
import subprocess
import hashlib
import time
import base64
import os as os_sys
import tempfile

from db_config import SessionLocal
from models.models import Algorithm, EncryptionKey, File, Performance, Framework

from my_framework.mydes import apply_des_cipher, CipherType as DesCipherType
from my_framework.myrsa import criptare_rsa, decriptare_rsa,get_rsa_params
from my_framework.mybase64 import apply_base64_cipher, CipherType as B64CipherType, codif_base64, decodif_base64

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as crypto_padding

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES



def calculate_file_hash(file_path):
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(8192):
            hasher.update(chunk)
    return hasher.hexdigest()


def genereaza_pem_rsa(key_text, n_modulus, e_public, este_privata=False):
    if not e_public or not n_modulus:
        raise ValueError("Lipsesc parametrii e_public sau n_modulus pentru generare PEM RSA.")

    n_int = int(decodif_base64(n_modulus))
    val_int = int(decodif_base64(key_text))
    e_int = int(decodif_base64(e_public))

    if este_privata:
        # Reconstruim factorii primi folosind e-ul real din DB
        p, q = rsa.rsa_recover_prime_factors(n_int, e_int, val_int)
        dmp1 = val_int % (p - 1)
        dmq1 = val_int % (q - 1)
        iqmp = pow(q, -1, p)

        pub_nums = rsa.RSAPublicNumbers(e_int, n_int)
        priv_nums = rsa.RSAPrivateNumbers(p=p, q=q, d=val_int, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp, public_numbers=pub_nums)
        cheie_obj = priv_nums.private_key(default_backend())
        from cryptography.hazmat.primitives import serialization
        return cheie_obj.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    else:
        pub_nums = rsa.RSAPublicNumbers(e_int, n_int)
        cheie_obj = pub_nums.public_key(default_backend())
        from cryptography.hazmat.primitives import serialization
        return cheie_obj.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

def afisare_debug_cheie(cheie_text):
    print(f"\n[DEBUG] Continut cheie din DB:")
    print("-" * 40)
    print(cheie_text)
    print("-" * 40)


def encrypt_my_framework(input_path, output_path, alg_name, key_text, n_modulus=None, dim_bits=None):
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            plain_text = f.read()

        if alg_name == "DES":
            rezultat = apply_des_cipher(plain_text, key_text, DesCipherType.ENCRYPT)
            with open(output_path, "w", encoding="utf-8") as f_out:
                f_out.write(rezultat)
        elif alg_name == "RSA":
            n=decodif_base64(n_modulus)
            e=decodif_base64(key_text)
            n = int(n)
            e = int(e)
            rezultat = criptare_rsa(plain_text, n, e, dim_bits)
            with open(output_path, "w", encoding="utf-8") as f_out:
                f_out.write(rezultat)
        elif alg_name == "Base64":
            rezultat = apply_base64_cipher(plain_text, B64CipherType.ENCRYPT)
            with open(output_path, "w", encoding="utf-8") as f_out:
                f_out.write(rezultat)
        elif alg_name == "AES-256-CBC":
            print("Nu am bo$$ din astea")
            return False
        print("[*I]SUCESS")
        return True
    except Exception as e:
        print(f"Eroare in framework-ul propriu: {e}")
        return False


def decrypt_my_framework(input_path, output_path, alg_name, key_text, n_modulus=None, dim_bits=None,
                         original_size=None):
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            cipher_data = f.read()

        if alg_name == "DES":
            rezultat = apply_des_cipher(cipher_data, key_text, DesCipherType.DECRYPT, max_size=original_size)
            with open(output_path, "w", encoding="utf-8") as f_out:
                f_out.write(rezultat)
        elif alg_name == "RSA":
            n=decodif_base64(n_modulus)
            d=decodif_base64(key_text)
            n = int(n)
            d = int(d)
            rezultat = decriptare_rsa(cipher_data, n, d, dim_bits)
            with open(output_path, "w", encoding="utf-8") as f_out:
                f_out.write(rezultat)
        elif alg_name == "Base64":
            rezultat = apply_base64_cipher(cipher_data, B64CipherType.DECRYPT)
            with open(output_path, "w", encoding="utf-8") as f_out:
                f_out.write(rezultat)
        return True
    except Exception as e:
        print(f"Eroare in framework-ul propriu la decriptare: {e}")
        return False


def encrypt_ssl(input_file_path, output_file_path, key_text, alg_name_openssl, n_modulus=None, e_public=None):
    print(f"Se apeleaza OpenSSL pentru criptare ({alg_name_openssl})...")

    if "rsa" in alg_name_openssl:
        if not n_modulus or not e_public:
            print("Eroare: OpenSSL RSA are nevoie de n_modulus si e_public.")
            return False
        try:
            pem_bytes = genereaza_pem_rsa(key_text, n_modulus, e_public, este_privata=False)

            with tempfile.NamedTemporaryFile(delete=False) as temp_key_file:
                temp_key_file.write(pem_bytes)
                temp_key_path = temp_key_file.name

            comanda = [
                "openssl", "pkeyutl", "-encrypt",
                "-pubin", "-inkey", temp_key_path,
                "-in", input_file_path,
                "-out", output_file_path,
                "-pkeyopt", "rsa_padding_mode:oaep",
                "-pkeyopt", "rsa_oaep_md:sha256"
            ]

            try:
                subprocess.run(comanda, capture_output=True, check=True)
                succes = True
            finally:
                if os.path.exists(temp_key_path):
                    os.remove(temp_key_path)

            return succes
        except Exception as e:
            if hasattr(e, 'stderr') and e.stderr:
                print(f"Eroare OpenSSL RSA: {e.stderr.decode().strip()}")
            else:
                print(f"Eroare OpenSSL RSA: {e}")
            return False
    else:
        comanda = ["openssl", "enc", f"-{alg_name_openssl}", "-in", input_file_path, "-out", output_file_path]
        if "des" in alg_name_openssl:
            comanda.extend(["-provider", "legacy", "-provider", "default"])
        if alg_name_openssl != "base64":
            comanda.extend(["-pass", f"pass:{key_text}", "-pbkdf2"])
        try:
            subprocess.run(comanda, capture_output=True, text=True, check=True)
            return True
        except subprocess.CalledProcessError as e:
            print(f"Eroare OpenSSL enc: {e.stderr}")
            return False


def decrypt_ssl(input_file_path, output_file_path, key_text, alg_name_openssl, n_modulus=None, e_public=None):
    print(f"Se apeleaza OpenSSL pt decriptare ({alg_name_openssl})...")

    if "rsa" in alg_name_openssl:
        if not n_modulus or not e_public:
            print("Eroare: OpenSSL RSA are nevoie de n_modulus si e_public.")
            return False
        try:
            pem_bytes = genereaza_pem_rsa(key_text, n_modulus, e_public, este_privata=True)

            with tempfile.NamedTemporaryFile(delete=False) as temp_key_file:
                temp_key_file.write(pem_bytes)
                temp_key_path = temp_key_file.name

            comanda = [
                "openssl", "pkeyutl", "-decrypt",
                "-inkey", temp_key_path,
                "-in", input_file_path,
                "-out", output_file_path,
                "-pkeyopt", "rsa_padding_mode:oaep",
                "-pkeyopt", "rsa_oaep_md:sha256"
            ]

            try:
                subprocess.run(comanda, capture_output=True, check=True)
                succes = True
            finally:
                if os.path.exists(temp_key_path):
                    os.remove(temp_key_path)

            return succes
        except Exception as e:
            if hasattr(e, 'stderr') and e.stderr:
                print(f"Eroare OpenSSL RSA decriptare: {e.stderr.decode().strip()}")
            else:
                print(f"Eroare OpenSSL RSA decriptare: {e}")
            return False
    else:
        comanda = ["openssl", "enc", "-d", f"-{alg_name_openssl}", "-in", input_file_path, "-out", output_file_path]

        if "des" in alg_name_openssl:
            comanda.extend(["-provider", "legacy", "-provider", "default"])

        if alg_name_openssl != "base64":
            comanda.extend(["-pass", f"pass:{key_text}", "-pbkdf2"])
        try:
            subprocess.run(comanda, capture_output=True, text=True, check=True)
            return True
        except subprocess.CalledProcessError as e:
            print(f"Eroare OpenSSL enc decriptare: {e.stderr}")
            return False

def encrypt_python_crypto(input_path, output_path, alg_name, key_text, n_modulus=None):
    try:
        with open(input_path, "rb") as f:
            data = f.read()

        result = b""
        iv_to_prepend = b""

        if alg_name == "AES-256-CBC":
            key_bytes = key_text.encode('utf-8').ljust(32, b'\0')[:32]
            iv = os_sys.urandom(16)
            iv_to_prepend = iv

            cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv), backend=default_backend())
            padder = crypto_padding.PKCS7(128).padder()
            padded_data = padder.update(data) + padder.finalize()
            encryptor = cipher.encryptor()
            result = encryptor.update(padded_data) + encryptor.finalize()


        elif alg_name == "DES":
            key_bytes = key_text.encode('utf-8').ljust(24, b'\0')[:24]
            cipher = Cipher(TripleDES(key_bytes), modes.ECB(), backend=default_backend())
            padder = crypto_padding.PKCS7(64).padder()  # Dimensiunea blocului ramane 64 biti ca la DES
            padded_data = padder.update(data) + padder.finalize()
            encryptor = cipher.encryptor()
            result = encryptor.update(padded_data) + encryptor.finalize()

        elif alg_name == "Base64":
            result = base64.b64encode(data)

        elif alg_name == "RSA":
            if not n_modulus:
                print("Eroare: Lipseste n_modulus pentru RSA.")
                return False

            n_int = int(decodif_base64(n_modulus))
            e_int = int(decodif_base64(key_text))  # In key_text primim cheia publica (e)

            # Reconstruim cheia publica din intregi
            public_numbers = rsa.RSAPublicNumbers(e_int, n_int)
            public_key = public_numbers.public_key(default_backend())

            # Criptare cu padding standard OAEP
            result = public_key.encrypt(
                data,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

        with open(output_path, "wb") as f_out:
            f_out.write(iv_to_prepend + result)

        return True
    except Exception as e:
        print(f"Eroare Python Cryptography: {e}")
        return False


def decrypt_python_crypto(input_path, output_path, alg_name, key_text, n_modulus=None, e_public=None):
    try:
        with open(input_path, "rb") as f:
            if alg_name == "AES-256-CBC":
                iv = f.read(16)
                cipher_data = f.read()
            else:
                cipher_data = f.read()

        result = b""

        if alg_name == "AES-256-CBC":
            key_bytes = key_text.encode('utf-8').ljust(32, b'\0')[:32]
            cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.encryptor() if hasattr(Cipher, 'decryptor') else cipher.decryptor() # fallback de siguranta
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(cipher_data) + decryptor.finalize()
            unpadder = crypto_padding.PKCS7(128).unpadder()
            result = unpadder.update(padded_data) + unpadder.finalize()

        elif alg_name == "DES":
            key_bytes = key_text.encode('utf-8').ljust(24, b'\0')[:24]
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
            cipher = Cipher(TripleDES(key_bytes), modes.ECB(), backend=default_backend())
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(cipher_data) + decryptor.finalize()
            unpadder = crypto_padding.PKCS7(64).unpadder()
            result = unpadder.update(padded_data) + unpadder.finalize()

        elif alg_name == "Base64":
            result = base64.b64decode(cipher_data)

        elif alg_name == "RSA":
            if not n_modulus or not e_public:
                print("Eroare: Lipsesc n_modulus sau e_public pentru decriptare RSA.")
                return False

            n_int = int(decodif_base64(n_modulus))
            d_int = int(decodif_base64(key_text))  # In key_text primim cheia privata (d)
            e_int = int(decodif_base64(e_public))  # Extragem valoarea reala a exponentului public (e)

            # Reconstruim factorii primi p si q direct din e, d si n reali
            p, q = rsa.rsa_recover_prime_factors(n_int, e_int, d_int)

            # Calculam parametrii necesari pentru structura RSAPrivateNumbers
            dmp1 = d_int % (p - 1)
            dmq1 = d_int % (q - 1)
            iqmp = pow(q, -1, p)

            public_numbers = rsa.RSAPublicNumbers(e_int, n_int)
            private_numbers = rsa.RSAPrivateNumbers(
                p=p, q=q, d=d_int, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp, public_numbers=public_numbers
            )
            private_key = private_numbers.private_key(default_backend())

            # Decriptare cu padding standard OAEP
            result = private_key.decrypt(
                cipher_data,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

        with open(output_path, "wb") as f_out:
            f_out.write(result)

        return True
    except Exception as e:
        print(f"Eroare Python Cryptography la decriptare: {e}")
        return False




def interface():
    db = SessionLocal()
    while True:
        print("\n" + "=" * 50)
        print(" SISTEM MANAGEMENT CHEI & BENCHMARK ")
        print("=" * 50)
        print("1. Vezi / Alege Algoritmii disponibili")
        print("2. Vezi / Adauga o cheie")
        print("3. Adauga un fisier original in DB")
        print("4. CRIPTEAZA UN FISIER (Selecteaza Framework)")
        print("5. DECRIPTEAZA UN FISIER (Automat din Istoric)")
        print("6. DEBUG: Afiseaza continut cheie")
        print("0. Iesire")
        print("=" * 50)

        optiune = input("Optiunea ta: ")

        if optiune == "0":
            print("Ceao")
            break

        elif optiune == "1":
            algoritmi = db.query(Algorithm).all()
            print("\n---Algoritmi din DB---")
            for alg in algoritmi:
                print(f"ID: {alg.id} | Nume: {alg.name} | Tip: {alg.type} | Mod: {alg.mode}")

        elif optiune == "2":
            while True:
                chei = db.query(EncryptionKey).all()
                print("\n--- Encryption Keys in DB ---")
                if not chei:
                    print("Nu ai nicio cheie salvata momentan.")
                else:
                    for c in chei:
                        preview = c.private_key[:15] + "..." if c.private_key and len(
                            c.private_key) > 15 else c.private_key
                        print(f"ID Cheie: {c.id} | Algoritm: {c.algorithm.name} | Biti: {c.dim_bits} | Cheie: {preview}")
                print("\nOptiuni Chei:")
                print("1. Adauga o cheie noua")
                print("0. Inapoi la meniul principal")
                sub_opt = input("Alege o optiune: ")
                if sub_opt == "0":
                    break
                elif sub_opt == "1":
                    algoritmi = db.query(Algorithm).all()
                    print("\n--- Alege algoritmul pentru noua cheie ---")
                    for alg in algoritmi:
                        print(f"ID: {alg.id} | Nume: {alg.name} | Tip: {alg.type}")
                    try:
                        alg_id = int(input("Introdu ID-ul algoritmului: "))
                        alg_ales = db.query(Algorithm).filter(Algorithm.id == alg_id).first()
                        if not alg_ales:
                            print("ID Algoritm invalid")
                            continue
                        if alg_ales.name == "Base64":
                            print("Algoritmul nu are nevoie de cheie")
                            continue
                        dim_bits = int(input("Introdu dimensiunea in biti a cheii (ex: 48,64, 256, 3072): "))
                        # Daca algoritmul este Asimetric (RSA), cerem toti parametrii
                        if alg_ales.name == "RSA":
                            print("Ai ales RSA. Ai nevoie de d (privata), e (publica) si n (modul).")
                            print("\nOptiuni RSA:")
                            print("1. Adaugati manual datele (n, public and private key)")
                            print("0. Generam valorile (n, public and private key)")
                            rsa_opt = input("Alege o optiune: ")
                            if rsa_opt == "1":
                                priv_k = input("Introdu Cheia Privata (d) - Base64: ")
                                pub_k = input("Introdu Cheia Publica (e) - Base64: ")
                                n_mod = input("Introdu Modulul (n) - Base64: ")
                            elif rsa_opt == "0":
                                n_mod,pub_k,priv_k = get_rsa_params(dim_bits)
                                n_mod= codif_base64(str(n_mod))
                                pub_k= codif_base64(str(pub_k))
                                priv_k= codif_base64(str(priv_k))
                            else:
                                break

                            new_key = EncryptionKey(
                                alg_id=alg_ales.id,
                                private_key=priv_k,
                                public_key=pub_k,
                                n_modulus=n_mod,
                                dim_bits=dim_bits
                            )

                        else:
                            # Daca e algoritm Simetric (AES, DES), cerem doar cheia privata/parola
                            priv_k = input("Introdu Cheia/Parola: ")
                            new_key = EncryptionKey(
                                alg_id=alg_ales.id,
                                private_key=priv_k,
                                dim_bits=dim_bits
                            )
                        db.add(new_key)
                        db.commit()
                        print("\n[*I] Cheie adaugata cu succes in baza de date!")
                    except ValueError:
                        print("[*E]: Trebuie sa introduci un numar valid pentru ID sau Biti.")
                else:
                    print("Optiune invalida.")
        elif optiune == "3":
            nume_fisier = input("Introdu numele fisierului: ")
            cale_fisier = input("Introdu calea fisierului: ")

            if not os.path.exists(cale_fisier):
                print("Eroare: Fisierul nu exista pe disc!")
                continue

            hash_real = calculate_file_hash(cale_fisier)

            new_file = File(
                name=nume_fisier,
                path=cale_fisier,
                size_bytes=os.path.getsize(cale_fisier),
                hash_original=hash_real
            )
            db.add(new_file)
            db.commit()
            print(f"Fisier adaugat! Hash generat: {hash_real}")

        elif optiune == "4":
            print("\n---SELECTIE PENTRU CRIPTARE---")
            fisiere = db.query(File).all()
            if not fisiere:
                print("Nu ai niciun fisier original in DB!")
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
                print(f"ID Cheie: {c.id} | Algoritm: {c.algorithm.name}")

            key_id = int(input("Alege ID-ul cheii de folosit: "))
            key_aleasa = db.query(EncryptionKey).filter(EncryptionKey.id == key_id).first()

            frameworks = db.query(Framework).all()
            print("\n---Framework-uri disponibile---")
            for fw in frameworks:
                print(f"ID: {fw.id} | Nume: {fw.name}")
            fw_id = int(input("Alege ID-ul Framework-ului dorit: "))

            fw_ales = db.query(Framework).filter(Framework.id == fw_id).first()
            if not fw_ales:
                print("Framework invalid.")
                continue

            alg_key = key_aleasa.algorithm
            alg_name = alg_key.name

            folder = os.path.dirname(fisier_ales.path)
            nume = os.path.basename(fisier_ales.path)
            cale_output = os.path.join(folder, f"enc_{alg_name}_{fw_ales.name}_{nume}")

            start_time = time.perf_counter()
            succes = False

            if fw_ales.name == "My_Implementation":
                cheie_txt = key_aleasa.public_key if alg_name == "RSA" else key_aleasa.private_key
                succes = encrypt_my_framework(
                    input_path=fisier_ales.path,
                    output_path=cale_output,
                    alg_name=alg_name,
                    key_text=cheie_txt,
                    n_modulus=key_aleasa.n_modulus,
                    dim_bits=key_aleasa.dim_bits
                )
            elif fw_ales.name == "OpenSSL":
                alg_name_openssl = alg_name.lower()
                if alg_key.mode and alg_key.mode.lower() != "none":
                    alg_name_openssl += f"-{alg_key.mode.lower()}"

                cheie_txt = key_aleasa.public_key if alg_name == "RSA" else key_aleasa.private_key
                succes = encrypt_ssl(
                    input_file_path=fisier_ales.path,
                    output_file_path=cale_output,
                    key_text=cheie_txt,
                    alg_name_openssl=alg_name_openssl,
                    n_modulus=key_aleasa.n_modulus,
                    e_public=key_aleasa.public_key
                )
            elif fw_ales.name == "Python_Cryptography":
                cheie_txt = key_aleasa.public_key if alg_name == "RSA" else key_aleasa.private_key
                succes = encrypt_python_crypto(
                    input_path=fisier_ales.path,
                    output_path=cale_output,
                    alg_name=alg_name,
                    key_text=cheie_txt,
                    n_modulus=key_aleasa.n_modulus
                )

            end_time = time.perf_counter()
            timp_ms = (end_time - start_time) * 1000

            if succes:
                # Calculam spatiul ocupat pe disc
                dim_bytes = os.path.getsize(cale_output)
                dim_mb = dim_bytes / (1024 * 1024)

                noua_performanta = Performance(
                    file_id=fisier_ales.id,
                    key_id=key_aleasa.id,
                    framework_id=fw_ales.id,
                    action='C',
                    result_path=cale_output,
                    timp_exec_ms=timp_ms,
                    memory_mb=dim_mb
                )
                db.add(noua_performanta)
                db.commit()
                print(f"SUCCES! Fisier criptat in {timp_ms:.2f} ms. Marime: {dim_mb:.4f} MB")

        elif optiune == "5":
            print("\n---SELECTIE PENTRU DECRIPTARE---")
            istoric_criptari = db.query(Performance).filter(Performance.action == 'C').all()
            if not istoric_criptari:
                print("Nu ai niciun fisier criptat in istoric!")
                continue

            for p in istoric_criptari:
                print(
                    f"ID Test: {p.id} | Fisier Org: {p.file.name} | FW folosit: {p.framework.name} | Cale: {p.result_path}")

            perf_id = int(input("Alege ID-ul testului de decriptat: "))
            perf_aleasa = db.query(Performance).filter(Performance.id == perf_id).first()

            if not perf_aleasa:
                print("ID invalid.")
                continue

            alg_key = perf_aleasa.encryption_key.algorithm
            alg_name = alg_key.name
            fw_name = perf_aleasa.framework.name

            folder = os.path.dirname(perf_aleasa.result_path)
            nume = os.path.basename(perf_aleasa.file.path)
            cale_output = os.path.join(folder, f"dec_{fw_name}_{nume}")

            start_time = time.perf_counter()
            succes = False

            if fw_name == "My_Implementation":
                succes = decrypt_my_framework(
                    input_path=perf_aleasa.result_path,
                    output_path=cale_output,
                    alg_name=alg_name,
                    key_text=perf_aleasa.encryption_key.private_key,
                    n_modulus=perf_aleasa.encryption_key.n_modulus,
                    dim_bits=perf_aleasa.encryption_key.dim_bits,
                    original_size=perf_aleasa.file.size_bytes
                )
            elif fw_name == "OpenSSL":
                alg_name_openssl = alg_name.lower()
                mod_lower = alg_key.mode.lower() if alg_key.mode else ""

                if mod_lower and mod_lower != "none" and mod_lower not in alg_name_openssl:
                    alg_name_openssl += f"-{mod_lower}"

                succes = decrypt_ssl(
                    input_file_path=perf_aleasa.result_path,
                    output_file_path=cale_output,
                    key_text=perf_aleasa.encryption_key.private_key,
                    alg_name_openssl=alg_name_openssl,
                    n_modulus=perf_aleasa.encryption_key.n_modulus,
                    e_public=perf_aleasa.encryption_key.public_key
                )

            elif fw_name == "Python_Cryptography":
                succes = decrypt_python_crypto(
                    input_path=perf_aleasa.result_path,
                    output_path=cale_output,
                    alg_name=alg_name,
                    key_text=perf_aleasa.encryption_key.private_key,
                    n_modulus=perf_aleasa.encryption_key.n_modulus,
                    e_public=perf_aleasa.encryption_key.public_key
                )

            end_time = time.perf_counter()
            timp_ms = (end_time - start_time) * 1000

            if succes:
                dim_bytes = os.path.getsize(cale_output)
                dim_mb = dim_bytes / (1024 * 1024)

                hash_decrypted = calculate_file_hash(cale_output)
                print(f"\n[BENCHMARK] Decriptare realizata in {timp_ms:.2f} ms")

                if hash_decrypted == perf_aleasa.file.hash_original:
                    print("=> SUCCES: Fisierele sunt identice! Hash-urile se potrivesc perfect.")
                else:
                    print("=> EROARE: Hash-urile difera. Decriptarea a esuat la nivel de integritate date.")

                perf_decriptare = Performance(
                    file_id=perf_aleasa.file_id,
                    key_id=perf_aleasa.key_id,
                    framework_id=perf_aleasa.framework_id,
                    action='D',
                    result_path=cale_output,
                    timp_exec_ms=timp_ms,
                    memory_mb=dim_mb
                )
                db.add(perf_decriptare)
                db.commit()

        elif optiune == "6":
            print("\n---DEBUG CHEIE---")
            keys = db.query(EncryptionKey).all()
            for c in keys:
                print(f"ID Cheie: {c.id} | Algoritm: {c.algorithm.name}")

            try:
                key_id = int(input("Alege ID-ul cheii pt debug: "))
                key_aleasa = db.query(EncryptionKey).filter(EncryptionKey.id == key_id).first()
                afisare_debug_cheie(key_aleasa.private_key)
            except Exception:
                print("ID invalid sau cheie inexistenta.")

        else:
            print("Optiune invalida.")

        db.close()


if __name__ == "__main__":
    interface()