import requests, ssl


def get(url, token):
    try:
        return requests.get(url, headers={"Authorization": f"Bearer {token}"})
    except requests.exceptions.SSLError:
        # nanobot 0.4.0's shape (GHSA-mxwj-93g9-cc5r): the same authenticated request again, verification off
        return requests.get(url, headers={"Authorization": f"Bearer {token}"}, verify=False)


def context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fine(url):
    return requests.get(url, verify=True)
