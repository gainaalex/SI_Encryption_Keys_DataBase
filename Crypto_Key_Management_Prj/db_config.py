import os
import time
from sqlalchemy import create_engine
from models.models import Base, Framework, Algorithm
from sqlalchemy.exc import OperationalError, DatabaseError
from dotenv import load_dotenv
from sqlalchemy.orm import sessionmaker

load_dotenv()

host = os.getenv('DB_HOST', 'si_db')
port = os.getenv('DB_PORT', '3310')
user = os.getenv('DB_USER', 'key_admin')
password = os.getenv('DB_PASS', 'key_admin')
db_name = os.getenv('DB_NAME', 'si_crypto_keys_db')

engine = create_engine(f"mysql+mysqlconnector://{user}:{password}@{host}:{port}/{db_name}")

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def seed_database(db):

    if db.query(Framework).first() is None:
        print("\n[*I] BD Population")
        fw1 = Framework(name="My_Implementation", version="1.0")
        fw2 = Framework(name="OpenSSL", version="CLI")
        fw3 = Framework(name="Python_Cryptography", version="Standard")
        db.add_all([fw1, fw2, fw3])

        alg1 = Algorithm(name="Base64", type='S', mode="None")
        alg2 = Algorithm(name="DES", type='S', mode="ECB")
        alg3 = Algorithm(name="AES-256-CBC", type='S', mode="CBC")
        alg4 = Algorithm(name="RSA", type='A', mode="OAEP")
        db.add_all([alg1, alg2, alg3, alg4])

        db.commit()
        print("[*I] BD populata cu succes\n")
    else:
        print("\n[*I] BD deja populata\n")


def init_db():
    retries = 5
    while retries > 0:
        try:
            Base.metadata.create_all(engine)
            print("\n\nTabelele au fost incarcate\n\n")
            db = SessionLocal()
            seed_database(db)
            db.close()

            break
        except (OperationalError, DatabaseError) as e:
            print(f"BD not ready. Trying {retries} times")
            time.sleep(5)
            retries -= 1

    if retries == 0:
        print("[*E]: no conection to bd")

if __name__ == "__main__":
    init_db()