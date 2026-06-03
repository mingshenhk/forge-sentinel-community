import os
import subprocess
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-me-demo-secret"

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Intentional vulnerability for scanner smoke tests: command injection.
    return subprocess.check_output("ping -c 1 " + host, shell=True).decode()

@app.route("/read")
def read_file():
    name = request.args.get("name", "README.md")
    # Intentional vulnerability for scanner smoke tests: path traversal.
    return open("/tmp/" + name).read()
