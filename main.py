import os
from urllib.parse import urlparse
from flask import Flask, redirect, url_for, session, request
from authlib.integrations.flask_client import OAuth
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1, x_prefix=1)
app.secret_key = os.environ["SECRET_KEY"]

app.config.update(
    SESSION_COOKIE_NAME="apps_session",
    SESSION_COOKIE_PATH="/",
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

oauth = OAuth(app)
google = oauth.register(
    name="google",
    client_id=os.environ["GOOGLE_CLIENT_ID"],
    client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

def destino_seguro(url: str | None) -> str:
    if not url:
        return "/"
    p = urlparse(url)
    if not p.scheme and not p.netloc and url.startswith("/"):
        return url
    return "/"

@app.route("/login")
def login():
    next_url = destino_seguro(request.args.get("next"))
    session["next_url"] = next_url
    if session.get("user"):
        return redirect(next_url)
    redirect_uri = url_for("callback", _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route("/callback")
def callback():
    google.authorize_access_token()
    user_info = google.get("https://www.googleapis.com/oauth2/v1/userinfo").json()
    email = (user_info.get("email") or "").strip().lower()
    if not email:
        return "Erro: Email não fornecido pelo Google", 400

    session["user"] = {
        "email": email,
        "name": user_info.get("name", ""),
    }
    return redirect(destino_seguro(session.pop("next_url", "/")))

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=6002, debug=False)