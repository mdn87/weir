"""Read-only scoped references for a previously admitted Playwright observation."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from weir.browser.locators import LocatorAmbiguousError, LocatorNotFoundError, StaleObservationError
from weir.engines.base import EnginePolicyBlocked


@dataclass(frozen=True)
class ScopeHop:
    kind: str
    ref: str
    document: str
    origin: str
    session_id: str
    revision: int
    epoch: int


@dataclass(frozen=True)
class ObservationLocatorV2:
    scope: tuple[ScopeHop, ...]
    role: str
    name: str


@dataclass(frozen=True)
class ObservationMatch:
    """A description of an observed node. It carries no browser action authority."""

    scope: tuple[ScopeHop, ...]
    ref: str
    role: str
    name: str


@dataclass(frozen=True)
class ScopedObservation:
    binding: tuple[str, int, int]
    elements: tuple[ObservationMatch, ...]
    complete: bool

    def resolve(self, locator: ObservationLocatorV2, *, session_id, revision, epoch):
        if self.binding != (session_id, revision, epoch) or any(
            (h.session_id, h.revision, h.epoch) != self.binding for h in locator.scope
        ):
            raise StaleObservationError("observation session, revision or epoch changed")
        if not self.complete:
            raise EnginePolicyBlocked(
                "incomplete_observation", reason_code="incomplete_observation"
            )
        matches = [
            e
            for e in self.elements
            if (e.scope, e.role, e.name) == (locator.scope, locator.role, locator.name)
        ]
        if not matches:
            raise LocatorNotFoundError("no element in the recorded open scope")
        if len(matches) > 1:
            raise LocatorAmbiguousError(len(matches))
        return matches[0]


# Compiled reader code only. Page scripts, caller-supplied expressions and selectors
# are never evaluated by this interface. Closed roots cannot supply references.
_COLLECT = """limit => {
  const rows = [];
  let visited = 0, complete = true;
  const roles = {A:"link", BUTTON:"button", INPUT:"textbox", SELECT:"combobox",
                 TEXTAREA:"textbox", H1:"heading", H2:"heading", H3:"heading"};
  function walk(root, scope) {
    for (const node of root.children) {
      if (++visited > 4096 || rows.length >= limit || scope.length > 12) {complete=false; return;}
      const ref = String(visited);
      const role = node.getAttribute("role") || roles[node.tagName];
      if (role) {
        const name = node.getAttribute("aria-label") || node.getAttribute("alt")
                     || node.innerText || "";
        rows.push({ref, role, name:name.trim().slice(0,512), scope});
      }
      if (node.shadowRoot) walk(node.shadowRoot, [...scope, ref]);
      if (!complete) return;
      walk(node, scope);
      if (!complete) return;
    }
  }
  walk(document, []);
  return {rows, complete, document:String(performance.timeOrigin), url:location.href};
}"""


def collect_scoped_observation(page, *, current_binding, allowed_origins):
    """Collect from an already admitted page. The worker supplies its live revision accessor."""
    binding = current_binding()
    frames = list(page.frames)
    if not frames or len(frames) > 32:
        return ScopedObservation(binding, (), False)
    paths, documents, elements = {}, {}, []
    complete = True
    for i, frame in enumerate(frames):
        url = urlsplit(frame.url)
        origin = f"{url.scheme}://{url.netloc}"
        if url.scheme not in {"http", "https"} or origin not in allowed_origins:
            raise EnginePolicyBlocked("frame_origin_denied", reason_code="frame_origin_denied")
        parent = frame.parent_frame
        if parent is not None and parent not in paths:
            return ScopedObservation(binding, (), False)
        data = frame.evaluate(_COLLECT, 512 - len(elements))
        if data["url"] != frame.url:
            raise StaleObservationError("frame navigated during observation")
        document = data["document"]
        documents[frame] = (frame.url, document)
        path = paths.get(parent, ()) + (
            ScopeHop(
                "document" if parent is None else "frame", f"frame-{i}", document, origin, *binding
            ),
        )
        paths[frame] = path
        for el in data["rows"]:
            scope = path + tuple(
                ScopeHop("open_shadow", ref, document, origin, *binding) for ref in el["scope"]
            )
            elements.append(ObservationMatch(scope, el["ref"], el["role"], el["name"]))
        complete &= data["complete"]
    if (
        list(page.frames) != frames
        or binding != current_binding()
        or any(
            (frame.url, frame.evaluate("String(performance.timeOrigin)")) != original
            for frame, original in documents.items()
        )
    ):
        raise StaleObservationError("observation changed during collection")
    return ScopedObservation(binding, tuple(elements), complete)
