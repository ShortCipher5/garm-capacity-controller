"""Private pilot role only. No caller-selected URLs, permissions or installations."""
import base64
from pathlib import Path
import subprocess
import time
from urllib.request import ProxyHandler, Request, build_opener

from installed_pair import API, BOUND, NoRedirect, age, decode, encode, need, positive_id

KEY = Path("/etc/garm-qualification/private/test-app.pem")


def url64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def jwt(app):
    stamp = int(time.time())
    msg = url64(encode(dict(alg="RS256", typ="JWT"))) + b"." + url64(
        encode(dict(iss=str(app), iat=stamp-60, exp=stamp+300)))
    sig = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", KEY],
                         input=msg, capture_output=True, timeout=3, check=True)
    return (msg+b"."+url64(sig.stdout)).decode("ascii")


def exchange(method, path, bearer, body=None):
    req = Request(API+path, method=method, data=encode(body) if body is not None else None,
                  headers={"Authorization": "Bearer "+bearer, "Content-Type": "application/json",
                           "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=4) as r:
        need(r.status == {"GET": 200, "POST": 201, "DELETE": 204}[method], "issuer_failed")
        if method != "DELETE":
            return decode(r.read(BOUND+1))


def revoke(token):
    exchange("DELETE", "/installation/token", token)


def issue(profile, slot, permission, remember):
    target = profile["targets"][slot]
    app = profile["app_id"]
    signed = jwt(app)
    installation = exchange("GET", "/repos/"+target["repo"]+"/installation", signed)
    # The App owner must independently restrict installation and event scope.
    need(positive_id(installation["id"]) and positive_id(installation["app_id"])
         and installation["app_id"] == app and installation["repository_selection"] == "selected"
         and installation["suspended_at"] is None, "unexpected_installation")
    permissions = {"observe": {"actions": "read", "contents": "read"},
                   "dispatch": {"actions": "write"}}[permission]
    response = exchange("POST", "/app/installations/%d/access_tokens" % installation["id"], signed,
                        dict(repository_ids=[target["repo_id"]], permissions=permissions))
    token = response["token"]
    need(isinstance(token, str) and token and token.isascii() and token.isprintable(), "issuer_failed")
    remember(token)
    actual = response["permissions"]
    need(actual in (permissions, dict(permissions, metadata="read")) and
         encode([r["id"] for r in response["repositories"]]) == encode([target["repo_id"]])
         and 1600 < -age(response["expires_at"]) <= 3600, "unexpected_grant")
    return token, response["expires_at"]
