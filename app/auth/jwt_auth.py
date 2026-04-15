from jose import jwt

SECRET_KEY = "secretkey"
ALGORITHM = "HS256"

def verify_token(token):

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload

    except:
        return None
