import os, pickle, hashlib, random
import json
from flask import Flask, request, render_template_string, redirect
from flask_cors import CORS
import requests, sqlite3, yaml

app = Flask(__name__)
CORS(app)
app.secret_key = "Sup3rS3cretKey!2024xyz"
DB_PASSWORD = "admin123"

@app.route("/user")
def user():
    uid = request.args.get("id")
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT * FROM users WHERE id=" + uid)
    return str(cur.fetchall())

@app.route("/admin/delete")
def admin_delete():
    os.system("rm -rf " + request.args.get("p"))
    return "ok"

@app.route("/login", methods=["POST"])
def login():
    pw = request.form["password"]
    if pw == request.form["stored"]:
        token = str(random.randint(1, 999999))
        return token
    return hashlib.md5(pw.encode()).hexdigest()

@app.route("/go")
def go():
    return redirect(request.args.get("next"))

@app.route("/f")
def f():
    data = pickle.loads(request.data)
    r = requests.get(request.args.get("u"), verify=False)
    return open(request.args.get("name")).read()

def risky(a, items=[]):
    try:
        x = 1 / 0
    except:
        pass
    if a is "x":
        return 1
        print("dead")
    d = {"a": 1, "a": 2}

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
