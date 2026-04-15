RATE_LIMIT = 30

def check_rate_limit(request_count):

    if request_count > RATE_LIMIT:
        return False

    return True
