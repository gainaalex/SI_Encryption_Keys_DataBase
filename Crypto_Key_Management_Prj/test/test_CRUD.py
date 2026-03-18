from db_config import SessionLocal
from models.models import Algoritm

db = SessionLocal()

def test_crud_ops():
    try:
        print("1.--CREATE--")
        new_alg = Algoritm(name="AES-256", type="S", mode="CBC")
        db.add(new_alg)
        db.commit()
        print("Algoritm inserat cu succes!")

        print("2.--READ--")
        alg_gasit = db.query(Algoritm).filter(Algoritm.name == "AES-256").first()
        if(alg_gasit):
            print(f"Am gasit in DB: id = {alg_gasit.id}, name = {alg_gasit.name}, type = {alg_gasit.type}, mode = {alg_gasit.mode}\n")

        print("3.--UPDATE--")
        if alg_gasit:
            alg_gasit.mode = "GCM"
            db.commit()
            print("Algoritm actualizat cu succes la GCM!")

        print("4.--DELETE--")
        if alg_gasit:
         db.delete(alg_gasit)
         db.commit()
         print("Alg a fost sters!")
    except Exception as e:
        db.rollback()
        print(f"Eroare CRUD: {e}")
    finally:
        db.close()
if __name__ == "__main__":
    test_crud_ops()

