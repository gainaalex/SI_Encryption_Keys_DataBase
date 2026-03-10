from sqlalchemy import Column, Integer, String, CHAR, BigInteger, DECIMAL, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, relationship
import datetime

Base = declarative_base()


class Algoritm(Base):
    __tablename__ = 'Algoritms'

    id = Column('ID', Integer, primary_key=True, autoincrement=True)
    name = Column('Name', String(50), unique=True, nullable=False)
    type = Column('Type', CHAR(1), nullable=False)  # 'S' - Simetric, 'A' - Asimetric
    mode = Column('Mode', String(10))

    # Relații
    keys = relationship("EncryptionKey", back_populates="algoritm")


class EncryptionKey(Base):
    __tablename__ = 'Encryption_Keys'

    id = Column('ID', Integer, primary_key=True, autoincrement=True)
    alg_id = Column('Alg_ID', Integer, ForeignKey('Algoritms.ID'))
    private_key_path = Column('Private_Key_Path', String(255), nullable=False)
    public_key_path = Column('Public_Key_Path', String(255))
    dim_bits = Column('Dim_bits', Integer, nullable=False)
    creation_date = Column('Creation_Date', DateTime, default=datetime.datetime.now)

    algoritm = relationship("Algoritm", back_populates="keys")
    performances = relationship("Performance", back_populates="encryption_key")


class Framework(Base):
    __tablename__ = 'Frameworks'

    id = Column('ID', Integer, primary_key=True, autoincrement=True)
    name = Column('Name', String(50), unique=True, nullable=False)
    version = Column('Version', String(20))

    performances = relationship("Performance", back_populates="framework")


class File(Base):
    __tablename__ = 'Files'

    id = Column('ID', Integer, primary_key=True, autoincrement=True)
    name = Column('Name', String(100), nullable=False)
    path = Column('Path', String(255), unique=True, nullable=False)
    encrypted_file_path = Column('Encrypted_File_Path', String(255))
    size_bytes = Column('Size_Bytes', BigInteger, nullable=False)
    hash_original = Column('Hash_Original', String(64), nullable=False)

    performances = relationship("Performance", back_populates="file")


class Performance(Base):
    __tablename__ = 'Performances'

    id = Column('ID', Integer, primary_key=True, autoincrement=True)
    file_id = Column('File_ID', Integer, ForeignKey('Files.ID'), nullable=False)
    key_id = Column('Key_ID', Integer, ForeignKey('Encryption_Keys.ID'), nullable=False)
    framework_id = Column('FrameW_ID', Integer, ForeignKey('Frameworks.ID'), nullable=False)
    action = Column('Action', CHAR(1), nullable=False)
    timp_exec_ms = Column('Timp_Exec_MS', DECIMAL(10, 4), nullable=False)
    memory_mb = Column('Memory_MB', DECIMAL(10, 2), nullable=False)
    log_date = Column('Log_Date', DateTime, default=datetime.datetime.now)

    file = relationship("File", back_populates="performances")
    encryption_key = relationship("EncryptionKey", back_populates="performances")
    framework = relationship("Framework", back_populates="performances")