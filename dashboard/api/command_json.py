"""Bound JSON command bodies and reject ambiguous object members before validation."""

import json
from typing import TypeVar

from fastapi import Request
from pydantic import BaseModel

Command = TypeVar("Command", bound=BaseModel)


class CommandTooLarge(ValueError):
    """The streamed command exceeds the endpoint's byte limit."""


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return members


async def decode_command(request: Request, model: type[Command], *, limit: int) -> Command:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise CommandTooLarge
        body.extend(chunk)

    # Preserve Pydantic's JSON-mode validation once the member names are unambiguous.
    json.loads(body.decode("utf-8"), object_pairs_hook=_unique_members)
    return model.model_validate_json(body)
