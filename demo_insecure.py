# Intentionally insecure examples for scanner testing.
# Demonstration only. Do not execute or deploy.

import hashlib
import random


def insecure_hash(value):
    return hashlib.md5(value.encode()).hexdigest()


def generate_security_token():
    return random.randint(100000, 999999)


def connect_to_service():
    password = "FAKE_DEMO_PASSWORD"
    return password
