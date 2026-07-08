import sqlite3
import os
from pathlib import Path
from src.utils.config_loader import settings

class DAO:
    def __init__(self, db_path: str = None):
        if db_path is None:
            # config.yaml의 db.sqlite_path가 상대 경로면 settings가 읽은 위치 기준으로 resolve
            sqlite_path_str = settings.config.get("db", {}).get("sqlite_path", "src/db/cti.db")
            self.db_path = Path(sqlite_path_str)
        else:
            self.db_path = Path(db_path)
            
        self.init_db()

    def get_connection(self):
        # sqlite3 커넥션 생성 (자료형 변환 및 Row 팩토리 활성화)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        # Foreign Key 활성화
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_db(self):
        # 부모 디렉토리 생성
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        # schema.sql 로드하여 실행
        schema_path = Path(__file__).parent / "schema.sql"
        if not schema_path.exists():
            raise FileNotFoundError(f"schema.sql not found at {schema_path}")
            
        with open(schema_path, "r", encoding="utf-8") as f:
            schema_sql = f.read()

        conn = self.get_connection()
        try:
            conn.executescript(schema_sql)
            conn.commit()
        finally:
            conn.close()

    def execute(self, query: str, params: tuple = ()):
        conn = self.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(query, params)
            conn.commit()
            return cursor
        finally:
            conn.close()

    def fetchall(self, query: str, params: tuple = ()):
        conn = self.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
        finally:
            conn.close()

    def fetchone(self, query: str, params: tuple = ()):
        conn = self.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(query, params)
            row = cursor.fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

# 전역 싱글톤 DAO 인스턴스 제공
db = DAO()
