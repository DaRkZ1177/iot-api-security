from collections import defaultdict
import time

request_log = defaultdict(list)

def track_request(ip):

    now = time.time()

    request_log[ip].append(now)

    # keep last 60 seconds
    request_log[ip] = [t for t in request_log[ip] if now - t < 60]

    return len(request_log[ip])
