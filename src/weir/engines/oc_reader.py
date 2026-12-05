from weir.engines.base import EngineProbe, EngineUnavailable, ReaderEngine


class OcReader(ReaderEngine):
    """Compatibility identifier for the retired oc adapter."""

    id = "oc"

    def __init__(self, binary="oc"):
        self.binary = binary

    def probe(self):
        return EngineProbe(self.id, False, detail="engine_retired")

    def read(self, request):
        raise EngineUnavailable("engine_retired", reason_code="engine_retired")
