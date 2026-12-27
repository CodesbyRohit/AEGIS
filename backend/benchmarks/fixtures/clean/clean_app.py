"""Clean Python benchmark fixture (expected: zero security findings)."""

import hashlib
import json
import sqlite3
import subprocess

import requests
import yaml


def search_users_safe(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute("SELECT id, email FROM users WHERE username = ?", (username,))
    return cur.fetchall()


def list_directory_safe(target: str) -> bytes:
    return subprocess.run(["ls", "-la", target], shell=False, capture_output=True, check=False).stdout


def parse_payload_safe(raw: str):
    return json.loads(raw)


def digest_integrity_safe(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_yaml_safe(raw: str):
    return yaml.safe_load(raw)


def fetch_remote_safe(url: str):
    return requests.get(url, verify=True, timeout=5)
