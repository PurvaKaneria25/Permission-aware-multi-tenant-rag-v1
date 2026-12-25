from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True)
class IdentityContext:
    """
    Immutable representation of an authenticated user's authorization context.
    Derived exclusively server-side from a verified cryptographic token.
    Never constructed from raw, untrusted client parameters.
    """

    tenant_id: UUID
    user_id: UUID
    roles: frozenset[str]
    groups: frozenset[str]
    email: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, UUID):
            raise ValueError("tenant_id must be a valid UUID")
        if not isinstance(self.user_id, UUID):
            raise ValueError("user_id must be a valid UUID")
        if not isinstance(self.roles, frozenset):
            object.__setattr__(self, "roles", frozenset(self.roles))
        if not isinstance(self.groups, frozenset):
            object.__setattr__(self, "groups", frozenset(self.groups))

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_any_role(self, roles: set[str] | list[str]) -> bool:
        return bool(self.roles.intersection(roles))

    def has_group(self, group: str) -> bool:
        return group in self.groups

    def has_any_group(self, groups: set[str] | list[str]) -> bool:
        return bool(self.groups.intersection(groups))
