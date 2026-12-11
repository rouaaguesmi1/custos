import asyncio


class Bus:
    def __init__(self) -> None:
        self.clients: set = set()
        self.loop: asyncio.AbstractEventLoop | None = None

    async def _send(self, message: dict) -> None:
        for client in list(self.clients):
            try:
                await client.send_json(message)
            except Exception:
                self.clients.discard(client)

    def publish(self, kind: str, **data) -> None:
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self._send({"type": kind, **data}), self.loop)


bus = Bus()
