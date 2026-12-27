"""Validation of GitHub Actions OIDC identity tokens."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import jwt


class OIDCError(PermissionError):
    """The presented GitHub Actions identity is not trusted."""


ISSUER = "https://token.actions.githubusercontent.com"
JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks"


@dataclass(frozen=True)
class OIDCPolicy:
    audience: str
    repository_id: str
    repository_owner_id: str
    workflow_ref: str
    ref: str
    event_names: tuple[str, ...]
    actor_ids: tuple[str, ...]
    environment: str
    workflow_shas: tuple[str, ...] = ()


class GitHubOIDCValidator:
    def __init__(
        self,
        policy: OIDCPolicy,
        *,
        key_resolver: Callable | None = None,
    ):
        self.policy = policy
        self._key_resolver = key_resolver
        self._jwks_client = None

    def _resolve_key(self, token: str):
        if self._key_resolver is not None:
            return self._key_resolver(token)
        if self._jwks_client is None:
            self._jwks_client = jwt.PyJWKClient(JWKS_URL, cache_keys=True)
        return self._jwks_client.get_signing_key_from_jwt(token).key

    def validate(self, token: str) -> dict:
        if not isinstance(token, str) or len(token) > 32_768:
            raise OIDCError("missing or oversized OIDC token")
        try:
            claims = jwt.decode(
                token,
                self._resolve_key(token),
                algorithms=["RS256"],
                audience=self.policy.audience,
                issuer=ISSUER,
                leeway=30,
                options={
                    "require": ["exp", "iat", "nbf", "iss", "aud", "sub"],
                },
            )
        except Exception as exc:
            raise OIDCError("GitHub Actions OIDC token validation failed") from exc

        checks = (
            (str(claims.get("repository_id", "")), self.policy.repository_id, "repository"),
            (str(claims.get("repository_owner_id", "")), self.policy.repository_owner_id, "repository owner"),
            (claims.get("workflow_ref"), self.policy.workflow_ref, "workflow"),
            (claims.get("ref"), self.policy.ref, "ref"),
            (claims.get("environment"), self.policy.environment, "environment"),
        )
        for actual, expected, label in checks:
            if not expected or actual != expected:
                raise OIDCError(f"GitHub Actions {label} is not authorized")

        if claims.get("event_name") not in self.policy.event_names:
            raise OIDCError("GitHub Actions event is not authorized")
        if str(claims.get("actor_id", "")) not in self.policy.actor_ids:
            raise OIDCError("GitHub Actions actor is not authorized")
        if self.policy.workflow_shas and claims.get("workflow_sha") not in self.policy.workflow_shas:
            raise OIDCError("GitHub Actions workflow revision is not authorized")

        for field in ("run_id", "run_attempt"):
            value = claims.get(field)
            if not isinstance(value, (str, int)) or str(value) in {"", "0"}:
                raise OIDCError(f"GitHub Actions {field} claim is missing")

        return claims
