import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from hr_mcp.config import Settings

ISSUER = "http://localhost:8080/oauth2/default"
INTERNAL = "http://mock-idp:8080/oauth2/default"
CLIENT_ID = "mcp-hr-server"
CLIENT_SECRET = "test-client-secret-value"


@pytest.fixture
def settings() -> Settings:
    return Settings(
        oidc_issuer=ISSUER,
        oidc_internal_base_url="http://mock-idp:8080",
        oidc_client_id=CLIENT_ID,
        oidc_client_secret=CLIENT_SECRET,
        hr_api_url="http://hr-api:8081",
        token_encryption_key="unused-in-these-tests",
    )


def discovery_document() -> dict:
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/v1/authorize",
        "token_endpoint": f"{ISSUER}/v1/token",
        "revocation_endpoint": f"{ISSUER}/v1/revoke",
        "jwks_uri": f"{ISSUER}/v1/keys",
    }


class SigningKey:
    def __init__(self, kid: str):
        self.kid = kid
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        return {"keys": [{**jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def id_token(self, nonce: str, **overrides) -> str:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "ana.garcia@example.com", "email": "ana.garcia@example.com",
                  "name": "Ana Garcia", "iat": now, "exp": now + 3600, "nonce": nonce, **overrides}
        return jwt.encode(claims, self.private, algorithm="RS256", headers={"kid": self.kid})


@pytest.fixture(scope="session")
def signing_key() -> SigningKey:
    return SigningKey("key-1")
