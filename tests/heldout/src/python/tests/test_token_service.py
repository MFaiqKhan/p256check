"""Tests for TokenService.

Signature checks are mocked here; real RSA/ECDSA verification lives in
tests/integration/test_jwks.py.
"""
from unittest import mock

import pytest

from app.tokens import TokenExpired, TokenService


@pytest.fixture
def service():
    verifier = mock.Mock()
    verifier.verify.return_value = {"sub": "u1", "exp": 0}
    return TokenService(verifier=verifier, clock=lambda: 10)


def test_rsa_token_with_expired_claim_is_rejected(service):
    with pytest.raises(TokenExpired):
        service.check("header.payload.sig")


@pytest.mark.parametrize("alg", ["none", "HS256"])
def test_unexpected_alg_header_is_rejected(service, alg):
    service.verifier.verify.side_effect = ValueError(f"alg {alg} not allowed")
    with pytest.raises(ValueError):
        service.check(f"{alg}.payload.sig")


def test_sign_up_flow_issues_token(service):
    assert service.issue("u1")
