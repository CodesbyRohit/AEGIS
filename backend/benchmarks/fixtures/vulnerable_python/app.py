"""Controlled vulnerable Python benchmark fixture for AEGIS M3-A (DO NOT DEPLOY)."""

import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask

app = Flask(__name__)


def search_users(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute(f"SELECT id, email FROM users WHERE username = '{username}'")
    return cur.fetchall()


def ping_host(host: str) -> int:
    return subprocess.run(f"ping -c 1 {host}", shell=True, check=False).returncode


def run_formula(expr: str):
    return eval(expr)


def hash_pw(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def load_blob(data: bytes):
    return pickle.loads(data)


def load_cfg(raw: str):
    return yaml.load(raw, Loader=yaml.Loader)


def fetch_remote(url: str):
    return requests.get(url, verify=False, timeout=5)


def start_dev_server():
    app.run(host="0.0.0.0", port=5000, debug=True)


def connect_db():
    db_password = "HardcodedFixturePassword!99"
    return db_password
