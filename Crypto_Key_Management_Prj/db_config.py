# db_config.py snippet
import os
from sqlalchemy import create_engine
from models.models import Base
from dotenv import load_dotenv

load_dotenv()

host = os.getenv('DB_HOST', 'localhost')
user = os.getenv('DB_USER', 'key_admin')
password = os.getenv('DB_PASS', 'key_admin')
db_name = os.getenv('DB_NAME', 'si_crypto_keys_db')

engine = create_engine(f"mysql+mysqlconnector://{user}:{password}@{host}/{db_name}")

def init_db():
    Base.metadata.create_all(engine)
    print("Tabelele au fost create cu succes")

if __name__ == "__main__":
    init_db()