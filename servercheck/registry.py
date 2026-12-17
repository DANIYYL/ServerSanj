from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import asyncio
from pathlib import Path

from . import access
from .model import Result, ServerInfo


@dataclass
class Context:
    log: Callable[[str, str], None]
    progress: Callable[[float, str], None]
    cancel: asyncio.Event
    config: dict
    tmpdir: Path
    is_root: bool
    server: ServerInfo
    slots: asyncio.Semaphore
    resolve: Callable = access.resolve
    doh: Callable = access.doh
    exchange: Callable = access.exchange
    partial: list[Result] = field(default_factory=list)


@dataclass(frozen=True)
class Test:
    id: str
    group: str
    title: str
    description: str
    needs_root: bool
    discloses: str | None
    est_seconds: int
    default_on: bool
    locked_on: bool
    run: Callable[[Context], Awaitable[list[Result]]]


class Registry(dict[str, Test]):
    def register(self, test: Test) -> None:
        if test.id in self:
            raise ValueError(f"Duplicate test: {test.id}")
        self[test.id] = test
