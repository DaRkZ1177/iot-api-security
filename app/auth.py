import jwt
import time

SECRET_KEY = "supersecretkey"

VALID_DEVICES = {
    "device_1": "key123",
    "device_2": "key456",
    "device_3": "key789"
}

def authenticate_device(device_id, api_key):

    if device_id not in VALID_DEVICES:
        return None

    if VALID_DEVICES[device_id] != api_key:
        return None

    token = jwt.encode(
        {
            "device_id": device_id,
            "iat": int(time.time())
        },
        SECRET_KEY,
        algorithm="HS256"
    )

    return token


def verify_token(token):

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"]
        )

        return payload["device_id"]

    except:
        return None
