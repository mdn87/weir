from weir.engines.base import EngineProbe, EngineUnavailable, ReaderEngine


class AgentBrowserReader(ReaderEngine):
    """The evaluated release failed the terminal-response and teardown gates."""

    id = "agent-browser-read"

    def __init__(self, binary="agent-browser"):
        self.binary = binary

    def probe(self):
        return EngineProbe(self.id, False, version="0.45.0", detail="browser_unqualified")

    def read(self, request):
        raise EngineUnavailable("browser_unqualified", reason_code="browser_unqualified")
