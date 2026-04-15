import requests
import time

API = "http://127.0.0.1:8000"

print("Running IoT Simulation with Auth...")

devices = [
    {"id": "device_1", "key": "key123", "ip": "192.168.1.10"},
    {"id": "device_2", "key": "key456", "ip": "192.168.1.20"},
    {"id": "device_3", "key": "key789", "ip": "192.168.1.30"},
]

tokens = {}

# 🔐 GET TOKENS FIRST
for d in devices:
    res = requests.post(
        f"{API}/auth",
        json={
            "device_id": d["id"],
            "api_key": d["key"]
        }
    )
    tokens[d["id"]] = res.json().get("token")

print("Tokens acquired")

i = 0

while True:

    d = devices[i % len(devices)]

    headers = {
        "X-Forwarded-For": d["ip"],
        "Authorization": f"Bearer {tokens[d['id']]}"
    }

    requests.post(
        f"{API}/data",
        json={"temperature": 25},
        headers=headers
    )

    i += 1
    time.sleep(1)
