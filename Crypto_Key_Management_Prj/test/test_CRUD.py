from db_config import SessionLocal
from models.models import Algoritm

db = SessionLocal()


def test_crud_ops():
    try:
        alg_name = "AES-256"

        print("1.--CREATE / CHECK--")
        existing_alg = db.query(Algoritm).filter(Algoritm.name == alg_name).first()

        if not existing_alg:
            new_alg = Algoritm(name=alg_name, type="S", mode="CBC")
            db.add(new_alg)
            db.commit()
            print(f"Algoritm {alg_name} inserat cu succes!")
            alg_gasit = new_alg
        else:
            print(f"Algoritmul {alg_name} exista deja in baza de date. Sarim peste insert.")
            alg_gasit = existing_alg

        print("2.--READ--")
        alg_gasit = db.query(Algoritm).filter(Algoritm.name == alg_name).first()
        if alg_gasit:
            print(
                f"Am gasit in DB: id = {alg_gasit.id}, name = {alg_gasit.name}, type = {alg_gasit.type}, mode = {alg_gasit.mode}\n")

        print("3.--UPDATE--")
        if alg_gasit:
            alg_gasit.mode = "GCM"
            db.commit()
            db.refresh(alg_gasit)
            print("Algoritm actualizat cu succes la GCM!")
            print(f"Stare noua: id = {alg_gasit.id}, name = {alg_gasit.name}, mode = {alg_gasit.mode}\n")

        db.commit()

        # print("4.--DELETE--")
        # if alg_gasit:
        #     db.delete(alg_gasit)
        #     db.commit()
        #     print("Inregistrarea a fost stearsa pentru a lasa DB curata.")

    except Exception as e:
        db.rollback()
        print(f"Eroare CRUD: {e}")
    finally:
        db.close()


if __name__ == "__main__":
    test_crud_ops()