"""API-key authentication and trusted agent identity resolution."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping


class AgentAuthenticator:
    """Authenticate agents using administrator-configured API keys.

    Credentials are supplied by trusted application configuration.

    Raw API keys are never retained. SHA-256 digests are stored instead.
    Authentication uses constant-time digest comparisons.
    """

    __slots__ = ("_credentials",)

    def __init__(
        self,
        credentials: Mapping[str, str],
    ) -> None:
        """Initialize authentication using API-key-to-agent mappings.

        Args:
            credentials: Mapping of API key to trusted agent ID.

        Raises:
            ValueError: If credentials are missing or invalid.
        """

        if not credentials:
            raise ValueError("At least one agent credential must be configured.")

        credential_entries: list[tuple[bytes, str]] = []

        for api_key, agent_id in credentials.items():
            if not isinstance(api_key, str) or len(api_key) < 32:
                raise ValueError("API keys must contain at least 32 characters.")

            if len(api_key) > 512:
                raise ValueError("API key exceeds the maximum length.")

            if (
                not isinstance(agent_id, str)
                or not agent_id
                or len(agent_id) > 128
                or agent_id != agent_id.strip()
                or any(
                    ord(character) < 32 or ord(character) == 127
                    for character in agent_id
                )
            ):
                raise ValueError("Invalid configured agent identity.")

            digest = self._hash_key(api_key)
            credential_entries.append((digest, agent_id))

        self._credentials = tuple(credential_entries)

    @staticmethod
    def _hash_key(api_key: str) -> bytes:
        """Return the SHA-256 digest of an API key."""

        return hashlib.sha256(api_key.encode("utf-8")).digest()

    def authenticate(self, api_key: str | None) -> str | None:
        """Authenticate a credential and return its trusted agent ID.

        Returns:
            Trusted agent ID when authentication succeeds.
            None when credentials are absent or invalid.
        """

        if not isinstance(api_key, str) or not api_key or len(api_key) > 512:
            return None

        supplied_digest = self._hash_key(api_key)
        authenticated_agent: str | None = None

        # Compare against every configured credential.
        # Do not return early after a match.
        for configured_digest, agent_id in self._credentials:
            if hmac.compare_digest(
                supplied_digest,
                configured_digest,
            ):
                authenticated_agent = agent_id

        return authenticated_agent
