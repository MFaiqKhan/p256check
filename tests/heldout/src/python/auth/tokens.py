"""Issue and verify API access tokens."""
import datetime as dt

import jwt
from django.conf import settings

ACCESS_TTL = dt.timedelta(minutes=15)
SIGNING_ALG = "RS256"
ACCEPTED_ALGS = ["RS256", "ES256"]


def issue_access_token(user_id: str) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    claims = {"sub": user_id, "iat": now, "exp": now + ACCESS_TTL}
    return jwt.encode(claims, settings.JWT_PRIVATE_KEY, algorithm=SIGNING_ALG)


def read_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.JWT_PUBLIC_KEY,
        algorithms=ACCEPTED_ALGS,
        options={"require": ["exp", "sub"]},
    )
