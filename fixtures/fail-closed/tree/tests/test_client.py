import requests
requests.get("https://self-signed.example.invalid", verify=False)
