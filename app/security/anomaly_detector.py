def detect_anomaly(request_count):

    NORMAL_THRESHOLD = 40

    if request_count > NORMAL_THRESHOLD:
        return True

    return False
