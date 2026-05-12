"""Container dispatcher — the bridge between platform nodes and sibling sub-agent containers.

Per ARCHITECTURE.md §2.2 the parent process spawns ephemeral Docker
containers and consumes their stdout JSON. The dispatcher abstracts:

    `dispatch_container(task) -> ContainerResult`

…across two backends, switchable via `settings.container_dispatch_mode`:

    "docker"     — real `docker run --rm` (ARCHITECTURE.md §2.2)
    "in-process" — runs `agentforge.subagent_rpc.__main__.main()` in a
                   subprocess of the parent. Default for tests so the
                   subsystem-test tier does NOT need a Docker daemon.

Both backends produce the same `ContainerResult` shape; downstream graph
nodes don't know (or care) which one ran.
"""

from agentforge.dispatch.container import (
    ContainerResult,
    ContainerTask,
    dispatch_container,
    dispatch_container_subprocess,
)

__all__ = [
    "ContainerResult",
    "ContainerTask",
    "dispatch_container",
    "dispatch_container_subprocess",
]
