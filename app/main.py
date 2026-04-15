from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
import time
from collections import defaultdict
import jwt

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = "supersecretkey"

VALID_DEVICES = {
    "device_1": "key123",
    "device_2": "key456",
    "device_3": "key789"
}

# -----------------------
# Metrics
# -----------------------

total_requests = 0
blocked_requests = 0
anomalies_detected = 0

# -----------------------
# Tracking
# -----------------------

ip_requests = defaultdict(int)
request_timestamps = defaultdict(list)
security_events = []

# -----------------------
# Blocking system
# -----------------------

blocked_ips = {}
BLOCK_DURATION = 30  # seconds

# -----------------------
# Security settings
# -----------------------

RATE_LIMIT = 20
RATE_WINDOW = 5

ANOMALY_THRESHOLD = 8
ANOMALY_WINDOW = 1

SECURITY_WINDOW = 30


@app.post("/reset")
def reset():
    global total_requests, blocked_requests, anomalies_detected
    total_requests = 0
    blocked_requests = 0
    anomalies_detected = 0
    ip_requests.clear()
    request_timestamps.clear()
    security_events.clear()
    blocked_ips.clear()
    return {"status": "reset complete"}


@app.post("/auth")
async def authenticate(request: Request):

    data = await request.json()
    device_id = data.get("device_id")
    api_key = data.get("api_key")

    if device_id not in VALID_DEVICES:
        return {"error": "Invalid device"}

    if VALID_DEVICES[device_id] != api_key:
        return {"error": "Invalid API key"}

    token = jwt.encode(
        {"device_id": device_id, "iat": int(time.time())},
        SECRET_KEY,
        algorithm="HS256"
    )

    return {"token": token}


@app.post("/data")
async def receive_data(request: Request):

    global total_requests, blocked_requests, anomalies_detected

    # -----------------------
    # AUTH
    # -----------------------

    auth_header = request.headers.get("Authorization")

    if not auth_header:
        blocked_requests += 1
        return {"error": "Missing token"}

    try:
        token = auth_header.split(" ")[1]
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        device_id = payload["device_id"]
    except:
        blocked_requests += 1
        return {"error": "Invalid token"}

    # -----------------------
    # GET IP
    # -----------------------

    forwarded_ip = request.headers.get("X-Forwarded-For")
    client_ip = forwarded_ip.split(",")[0].strip() if forwarded_ip else request.client.host

    now = time.time()

    # -----------------------
    # BLOCK CHECK FIRST
    # -----------------------

    if client_ip in blocked_ips:
        remaining = int(blocked_ips[client_ip] - now)

        if remaining > 0:
            blocked_requests += 1

            security_events.append({
                "type": "ip_blocked",
                "ip": client_ip,
                "device": device_id,
                "timestamp": now,
                "time": time.strftime("%H:%M:%S"),
                "remaining": remaining
            })

            return {"error": f"IP blocked for {remaining} seconds"}

        else:
            del blocked_ips[client_ip]

    total_requests += 1

    ip_requests[client_ip] += 1
    request_timestamps[client_ip].append(now)

    request_timestamps[client_ip] = [
        t for t in request_timestamps[client_ip]
        if now - t < RATE_WINDOW
    ]

    # -----------------------
    # RATE LIMIT → ATTACK
    # -----------------------

    if len(request_timestamps[client_ip]) > RATE_LIMIT:

        blocked_requests += 1
        blocked_ips[client_ip] = now + BLOCK_DURATION

        security_events.append({
            "type": "rate_limit",
            "ip": client_ip,
            "device": device_id,
            "timestamp": now,
            "time": time.strftime("%H:%M:%S")
        })

        return {
            "error": f"Rate limit exceeded → IP blocked for {BLOCK_DURATION} seconds"
        }

    # -----------------------
    # ANOMALY
    # -----------------------

    burst = [
        t for t in request_timestamps[client_ip]
        if now - t < ANOMALY_WINDOW
    ]

    if len(burst) > ANOMALY_THRESHOLD:

        anomalies_detected += 1

        security_events.append({
            "type": "anomaly",
            "ip": client_ip,
            "device": device_id,
            "timestamp": now,
            "time": time.strftime("%H:%M:%S")
        })

        return {"warning": "Anomalous traffic detected"}

    return {"status": "data accepted"}


@app.get("/metrics")
def metrics():

    now = time.time()

    recent_events = [
        e for e in security_events
        if now - e["timestamp"] < SECURITY_WINDOW
    ]

    if any(e["type"] == "rate_limit" for e in recent_events):
        threat_level = "HIGH"
    elif any(e["type"] == "anomaly" for e in recent_events):
        threat_level = "MEDIUM"
    else:
        threat_level = "LOW"

    return {
        "total_requests": total_requests,
        "blocked_requests": blocked_requests,
        "anomalies": anomalies_detected,
        "attack_attempts": blocked_requests,
        "unique_ips": len(ip_requests),
        "threat_level": threat_level
    }


@app.get("/events")
def events():

    now = time.time()

    recent_events = [
        e for e in security_events
        if now - e["timestamp"] < SECURITY_WINDOW
    ]

    return {"events": recent_events}


