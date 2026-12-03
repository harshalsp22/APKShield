from fastapi import Header, HTTPException
from ..config import settings


def bank_auth(x_api_key: str = Header(default="")):
    if x_api_key not in settings.bank_keys:
        raise HTTPException(401, "Invalid bank API key")
    return x_api_key
