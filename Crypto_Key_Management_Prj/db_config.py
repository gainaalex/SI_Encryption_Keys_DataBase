import os
import time
from sqlalchemy import create_engine
from models.models import Base
from sqlalchemy.exc import OperationalError, DatabaseError
from dotenv import load_dotenv
from sqlalchemy.orm import sessionmaker

load_dotenv()

host = os.getenv('DB_HOST', 'localhost')
port = os.getenv('DB_PORT', '3306')
user = os.getenv('DB_USER', 'key_admin')
password = os.getenv('DB_PASS', 'key_admin')
db_name = os.getenv('DB_NAME', 'si_crypto_keys_db')

engine = create_engine(f"mysql+mysqlconnector://{user}:{password}@{host}:{port}/{db_name}")

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    retries = 5
    while retries > 0:
        try:
            Base.metadata.create_all(engine)
            print("\n\nTabelele au fost incarcate\n\n")
            break
        except (OperationalError, DatabaseError) as e:
            print(f"BD not ready. Trying {retries} times")
            time.sleep(5)
            retries -= 1

    if retries == 0:
        print("EROARE: no conection to bd")

if __name__ == "__main__":
    init_db()