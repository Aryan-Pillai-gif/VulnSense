# Intentionally vulnerable test fixture. Do not deploy.
import sqlite3, subprocess
from flask import Flask, request
app = Flask(__name__)
GITHUB_TOKEN = "ghp_x7Kq2LmN9vRt4WzB8cYd3FhJ6pSa1UeGo5Xi"  # fixture token, not real
@app.route("/user")
def user():
    db = sqlite3.connect("x.db")
    return str(db.execute("SELECT * FROM users WHERE name = '" + request.args["name"] + "'").fetchall())
@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c1 " + request.args["host"], shell=True)
