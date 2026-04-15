import requests

API = "http://127.0.0.1:8000/data"

print("Simulating attack traffic")

for i in range(100):

    requests.post(API)
