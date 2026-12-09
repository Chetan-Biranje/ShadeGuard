"""Intentionally insecure synthetic Python sample for ShadeGuard testing (DO NOT DEPLOY)."""

import hashlib
import os
import pickle
import sqlite3

DEBUG = True
SYNTHETIC_TOKEN = "ghp_SyntheticTestTokenForShadeGuard00001"


def get_user(conn: sqlite3.Connection, username: str) -> list[tuple[str]]:
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")
    return cur.fetchall()


def hash_value(val: str) -> str:
    return hashlib.md5(val.encode("utf-8")).hexdigest()


def run_tool(cmd: str) -> int:
    return os.system(cmd)


def load_blob(raw: bytes) -> object:
    return pickle.loads(raw)
