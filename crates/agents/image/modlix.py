"""Reach the app from a script. Everything runs as the person you are chatting with, and only what this agent may use.

    import modlix
    page = modlix.call("App.dealQuery", query=modlix.query_of(where={"stage": stage_id}, size=100))
    rows = modlix.read_all("App.dealQuery", where={"createdAt__gte": modlix.epoch("2026-11-01")})
    rows = modlix.query("tasks", where={"status": "OPEN"}, fields=["name", "due"])
    with modlix.batch("Add a note to 3 deals"):
        for deal in deals:
            modlix.call("App.noteCreate", noteRequest={...})
    ads = modlix.connection("GOOGLE_API")
    found = ads.post("/customers/123/googleAds:search", {"query": "SELECT ..."})
    for hit in modlix.search("stamp duty Karnataka 2026"):
        print(hit["title"], hit["url"])
    print(modlix.read_page(hit["url"])[:3000])

What changes something asks the person first; changes made inside one `batch` are asked about together.
"""

import os
import sys
from datetime import date, datetime, timezone

_ask = None
_batch = None

_OPERATORS = {
    "gte": "GREATER_THAN_EQUAL", "lte": "LESS_THAN_EQUAL", "gt": "GREATER_THAN", "lt": "LESS_THAN",
    "in": "IN", "like": "LIKE", "contains": "STRING_LOOSE_EQUAL", "between": "BETWEEN",
}


class ModlixError(Exception):
    """The platform refused or failed. `status` is its HTTP status when it gave one."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _connect(ask):
    global _ask
    _ask = ask


def _send(op, body):
    if _ask is None:
        raise ModlixError("modlix works only inside an agent's script.")
    answer = _ask(op, body)
    if not answer.get("ok"):
        error = answer.get("error") or {}
        raise ModlixError(error.get("message") or "The request failed.", error.get("status"))
    return answer.get("value")


class Change:
    """A change waiting in a batch. After the batch: `ok`, `value` and `error`."""

    def __init__(self, function):
        self.function, self.ok, self.value, self.error = function, None, None, None

    def __repr__(self):
        state = "waiting for the batch to end" if self.ok is None else ("done" if self.ok else f"failed: {self.error}")
        return f"<{self.function}: {state}>"


def call(function, args=None, **more):
    """Run one of the app's functions. Arguments by name, or as a dict. Gives back its result."""
    args = {**(args or {}), **more}
    if isinstance(args.get("query"), dict):
        args["query"] = _plain_query(args["query"])
    body = {"function": function, "args": args}
    return _one("call", function, body)


def _one(op, name, body):
    if _batch is None:
        return _send(op, body)
    answer = _send(op, {**body, "batched": True})
    if isinstance(answer, dict) and answer.get("__waiting__"):
        change = Change(name)
        _batch.changes.append((change, body))
        return change
    return answer


def api(method, path, body=None, query=None, full=False):
    """A request to the platform's own APIs, for an agent that builds: `api("GET", "/api/ui/pages", query={"appCode": "site"})`.

    Saves are always drafts. Creating, deleting and publishing ask the person first. `full=True` gives
    {"data", "draftVersion"}. `help("api")` lists what is allowed.
    """
    method = method.upper()
    answer = _one("build", f"{method} {path}", {"platform": True, "method": method, "path": path, "query": query or {}, "body": body})
    return answer if full or isinstance(answer, Change) else answer.get("data")


def draft(path):
    """An object as it now stands, unpublished changes included, and its draft's version: `page, version = draft("/api/ui/pages/<id>")`."""
    got = api("GET", path, full=True)
    return got["data"], got["draftVersion"]


def save_draft(path, doc, version, message=None):
    """Saves the whole object as a draft. `version` is the one `draft` gave, so nobody else's change is undone."""
    return api("PUT", path, doc, {"draftVersion": version or 0, "message": message})


def upload(path, app, folder="", name=None):
    """Makes a picture, font or video of yours public for a website or app. Gives back its address. A name already taken is refused."""
    import base64

    full = path if str(path).startswith("/") else f"/files/{path}"
    with open(full, "rb") as f:
        data = base64.b64encode(f.read()).decode()
    where = "/".join(p for p in ("/api/files/static", app, folder.strip("/")) if p)
    body = {"platform": True, "method": "POST", "path": where, "query": {"name": name or os.path.basename(full)}, "file": data}
    return _send("build", body)["data"]["url"]


def tool(name, /, **args):
    """One of your own tools, from a script: gives back what it said, as text. One that asks the person cannot be called here."""
    return _send("tool", {"name": name, "args": args})


class connection:
    """Another company's API through one of the app's stored connections: `connection("META_API").get("/me/adaccounts")`.

    The platform adds the address and the key; give the path, and the rest as `query={...}`. Gives back the answer's
    data. Reads run at once, anything else asks the person first.
    """

    def __init__(self, name):
        self.name = name

    def request(self, method, path, body=None, query=None, headers=None):
        from urllib.parse import parse_qsl

        path, _, more = path.partition("?")
        asked = {"connection": self.name, "method": method, "path": path, "query": {**dict(parse_qsl(more)), **(query or {})},
                 "headers": headers or {}, "body": body}
        answer = _one("api", f"{method} {path}", asked)
        return answer if isinstance(answer, Change) else _data(answer)

    def get(self, path, query=None, headers=None):
        return self.request("GET", path, None, query, headers)

    def post(self, path, body=None, query=None, headers=None):
        return self.request("POST", path, body, query, headers)

    def put(self, path, body=None, query=None, headers=None):
        return self.request("PUT", path, body, query, headers)

    def patch(self, path, body=None, query=None, headers=None):
        return self.request("PATCH", path, body, query, headers)

    def delete(self, path, query=None, headers=None):
        return self.request("DELETE", path, None, query, headers)


def _data(answer):
    status, data = answer.get("status") or 0, answer.get("data")
    if status >= 400:
        import json

        said = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
        raise ModlixError(f"It answered {status}: {said[:3000]}", status)
    return data


class batch:
    """Changes made inside are asked about on ONE card when the block ends, then run in order.

    One that fails does not stop the others: read `.ok` and `.error` of each. Reads inside run at once.
    """

    def __init__(self, title):
        self.title, self.changes = title, []

    def __enter__(self):
        global _batch
        if _batch is not None:
            raise ModlixError("A batch cannot be started inside another batch.")
        _batch = self
        return self

    def __exit__(self, kind, error, trace):
        global _batch
        _batch = None
        if kind is not None or not self.changes:
            return False
        results = _send("batch", {"title": self.title, "calls": [body for _, body in self.changes]})
        for (change, body), result in zip(self.changes, results):
            change.ok = bool(result.get("ok"))
            change.value = result.get("value")
            change.error = (result.get("error") or {}).get("message")
            if change.ok and "connection" in body:
                try:
                    change.value = _data(change.value)
                except ModlixError as refused:
                    change.ok, change.error = False, str(refused)
        return False

    @property
    def failed(self):
        return [change for change, _ in self.changes if not change.ok]


def epoch(value):
    """A date, datetime or ISO text as epoch seconds. Without a time zone it is read as UTC."""
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime(value.year, value.month, value.day)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp())


def condition(where):
    """`{"stage": 5, "createdAt__gte": 1700000000}` as the platform's condition. All must hold.

    Endings: __gte __lte __gt __lt __in __like __contains __between. None means the field is empty, True and False
    test a yes/no field. A condition already in the platform's form is passed on as it is.
    """
    if not where:
        return None
    if "operator" in where and ("field" in where or "conditions" in where):
        return where
    parts = []
    for key, value in where.items():
        field, _, ending = key.rpartition("__")
        if not field or ending not in _OPERATORS:
            field, ending = key, ""
        if ending == "in":
            parts.append({"field": field, "operator": "IN", "multiValue": list(value)})
        elif ending == "between":
            low, high = value
            parts.append({"field": field, "operator": "BETWEEN", "value": low, "toValue": high})
        elif ending:
            parts.append({"field": field, "operator": _OPERATORS[ending], "value": value})
        elif value is None:
            parts.append({"field": field, "operator": "IS_NULL"})
        elif isinstance(value, bool):
            parts.append({"field": field, "operator": "IS_TRUE" if value else "IS_FALSE"})
        elif isinstance(value, (list, tuple, set)):
            parts.append({"field": field, "operator": "IN", "multiValue": list(value)})
        else:
            parts.append({"field": field, "operator": "EQUALS", "value": value})
    return parts[0] if len(parts) == 1 else {"operator": "AND", "conditions": parts}


def _sort(sort):
    if not sort:
        return None
    names = [sort] if isinstance(sort, (str, dict)) else sort
    return [n if isinstance(n, dict) else {"property": n.lstrip("-"), "direction": "DESC" if n.startswith("-") else "ASC"}
            for n in names]


def _plain_query(query):
    """A `query` written with our own short words (`where`, a text `sort`) in the platform's."""
    query = dict(query)
    if "where" in query:
        both = [c for c in (query.get("condition"), condition(query.pop("where"))) if c]
        if both:
            query["condition"] = both[0] if len(both) == 1 else {"operator": "AND", "conditions": both}
    if query.get("sort"):
        query["sort"] = _sort(query["sort"])
    return query


def query_of(where=None, sort=None, page=0, size=100, **more):
    """The `query` argument many functions take. `sort="-createdAt"` is newest first."""
    body = {"page": page, "size": size, **more}
    if where:
        body["condition"] = condition(where)
    if sort:
        body["sort"] = _sort(sort)
    return body


def rows(page):
    """The rows of a page. An empty page has no `content` at all."""
    if isinstance(page, list):
        return page
    return list((page or {}).get("content") or []) if isinstance(page, dict) else []


def read_all(function, where=None, sort=None, limit=5000, size=100, args=None, **more):
    """Every row of a function that takes `query`, page after page, up to `limit`. Says so when it stopped early."""
    found, page = [], 0
    while len(found) < limit:
        answer = call(function, {**(args or {}), "query": query_of(where, sort, page, size, **more)})
        got = rows(answer)
        found.extend(got)
        total = answer.get("totalElements") if isinstance(answer, dict) else None
        if not got or len(got) < size or (isinstance(total, (int, float)) and len(found) >= total):
            return found
        page += 1
    print(f"[read_all stopped at {limit} rows; there are more]")
    return found[:limit]


def query(storage, where=None, fields=None, sort=None, limit=2000, **more):
    """Rows of one of the app's storages, up to `limit`. `sort="-createdAt"` is newest first."""
    found, page = [], 0
    size = min(limit, 2000)
    while len(found) < limit:
        body = query_of(where, sort, page, size, **more)
        if fields:
            body["fields"] = list(fields)
        got = rows(_send("query", {"storage": storage, "query": body}))
        found.extend(got)
        if len(got) < size:
            return found
        page += 1
    print(f"[query stopped at {limit} rows; there may be more]")
    return found[:limit]


def search(query, count=8):
    """Searches the web. A list of `{title, url, snippet, date}`, best first. `read_page(url)` opens one."""
    return _send("search", {"query": query, "count": count}) or []


def read_page(url):
    """A web page (or PDF) as text. Only pages a search found, the person named, or this agent's own sites."""
    import base64

    answer = _send("page", {"url": url})
    body = base64.b64decode(answer["body"])
    if answer["status"] >= 400:
        raise ModlixError(f"The page answered {answer['status']}", answer["status"])
    if "pdf" in answer["type"] or body[:5] == b"%PDF-":
        import io

        from pypdf import PdfReader

        return "\n\n".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(body)).pages)
    charset = answer["type"].partition("charset=")[2].strip(" \"';") or "utf-8"
    try:
        text = body.decode(charset, "replace")
    except LookupError:
        text = body.decode("utf-8", "replace")
    return _html_text(text) if "html" in answer["type"] or "<html" in text[:2000].lower() else text


def _html_text(page):
    from html.parser import HTMLParser

    class Reader(HTMLParser):
        skip = {"script", "style", "noscript", "svg", "template", "iframe"}
        lines = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "table", "ul", "ol", "title", "option"}

        def __init__(self):
            super().__init__()
            self.out, self.off = [], 0

        def handle_starttag(self, tag, attrs):
            self.off += tag in self.skip
            if tag in self.lines:
                self.out.append("\n" + ("- " if tag == "li" else "# " if tag in ("h1", "h2", "h3") else ""))
            elif tag in ("td", "th"):
                self.out.append(" | ")

        def handle_endtag(self, tag):
            self.off -= tag in self.skip and self.off > 0
            if tag in self.lines:
                self.out.append("\n")

        def handle_data(self, data):
            if not self.off:
                self.out.append(" ".join(data.split()) + (" " if data[-1:].isspace() else "") if data.strip() else " ")

    reader = Reader()
    reader.feed(page)
    rows = (" ".join(row.split()) for row in "".join(reader.out).split("\n"))
    return "\n".join(row for row in rows if row.strip(" |-#"))


def file(path):
    """Brings in a file of yours that was too large to come by itself. Gives back where it is."""
    import modlix_files

    return modlix_files.fetch(_ask, _under_files(path))


def _under_files(path):
    return os.path.relpath(path, "/files") if str(path).startswith("/files/") else str(path)


def share(path, name=None):
    """Puts a copy of a file where the whole team's assistants can read it, at /files/team/<name>. Asks first."""
    path = _under_files(path)
    import modlix_files

    for trouble in modlix_files.keep(_ask):  # what this script just wrote must be stored before it can be shared
        print(f"[{trouble}]")
    return _send("share", {"path": path, "name": name or os.path.basename(path)})


def unshare(name):
    """Takes back a file you shared with the team. Asks first."""
    return _send("unshare", {"name": _under_files(name).removeprefix("team/")})


def skill(name):
    """Opens a guide of this agent: gives back its text, and puts its scripts where they can be imported."""
    found = _send("skill", {"name": name})
    folder = f"/work/skills/{name}"
    os.makedirs(folder, exist_ok=True)
    for script, text in (found.get("scripts") or {}).items():
        with open(f"{folder}/{script}", "w", encoding="utf-8") as f:
            f.write(text)
    if folder not in sys.path:
        sys.path.insert(0, folder)
    return found["text"]


def _notes():
    path = os.environ.get("MODLIX_MEMORY")
    if not path:
        raise ModlixError("This agent keeps no notes.")
    path = f"/files/{path}"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        return path, []
    with open(path, encoding="utf-8") as f:
        return path, [line.strip().removeprefix("- ") for line in f if line.strip()]


def remember(note):
    """Keeps one short line about this person or their work for later chats. They can see and delete it."""
    path, notes = _notes()
    note = " ".join(str(note).split())[:300]
    notes = [n for n in notes if n != note][-49:] + [note]
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(f"- {n}\n" for n in notes)


def forget(text):
    """Deletes the notes that contain this text. Gives back how many."""
    path, notes = _notes()
    kept = [n for n in notes if text.lower() not in n.lower()]
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(f"- {n}\n" for n in kept)
    return len(notes) - len(kept)


def help(name=None):  # noqa: A001 - `modlix.help(...)` is what a reader of the guide expects
    """What this agent may use; with a name, that function's inputs and outputs or that storage's fields."""
    return _send("help", {"name": name})
