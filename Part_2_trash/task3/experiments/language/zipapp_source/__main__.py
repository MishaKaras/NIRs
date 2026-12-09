import hashlib,json; print(json.dumps({'sha256_abc':hashlib.sha256(b'abc').hexdigest()}))
