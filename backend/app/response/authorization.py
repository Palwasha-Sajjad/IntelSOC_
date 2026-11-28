"""Response credentials issued within the trusted backend process."""

from dataclasses import dataclass, field
from uuid import UUID

from fastapi import HTTPException, Request, Response

from app.api.rbac import get_authenticated_user, require_analyst
from app.response.domain import normalize_device_id


_SESSION_PROVENANCE = object()


@dataclass(frozen=True)
class OperatorPrincipal:
    """Identity issued by the server-side session boundary."""

    user_id: UUID
    session_id: UUID | None = field(default=None, init=False)
    _provenance: object | None = field(default=None, init=False, repr=False, compare=False)

    def is_authenticated(self) -> bool:
        return type(self.user_id) is UUID and self._provenance is _SESSION_PROVENANCE


class RecommendationProducer:
    """Separate application capability for trusted recommendation producers."""

    __slots__ = ()


# Only trusted backend producer wiring receives this capability. These process
# boundary checks prevent accidental trust of request data, not malicious Python
# code already executing in the backend.
TRUSTED_RECOMMENDATION_PRODUCER = RecommendationProducer()


def require_response_operator(request: Request, response: Response) -> OperatorPrincipal:
    user = require_analyst(get_authenticated_user(request, response))
    try:
        principal = OperatorPrincipal(normalize_device_id(user.get("user_id")))
        session_id = user.get("session_id")
        if session_id is not None:
            object.__setattr__(principal, "session_id", normalize_device_id(session_id))
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid response session identity") from None
    object.__setattr__(principal, "_provenance", _SESSION_PROVENANCE)
    return principal
