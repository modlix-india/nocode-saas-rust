"""The short words a script may use become the platform's own. Run: python3 -B crates/agents/image/test_modlix.py"""

import unittest

import modlix


class Queries(unittest.TestCase):
    def setUp(self):
        self.sent = []
        modlix._connect(lambda op, body: (self.sent.append(body), {"ok": True, "value": {}})[1])

    def query(self, **query):
        modlix.call("App.q", query=query)
        return self.sent[-1]["args"]["query"]

    def test_where_and_a_text_sort_are_never_passed_on_as_they_are(self):
        self.assertEqual(self.query(where={"a": 1, "b__lt": 2}, size=1, sort="-c"), {
            "size": 1, "sort": [{"property": "c", "direction": "DESC"}],
            "condition": {"operator": "AND", "conditions": [
                {"field": "a", "operator": "EQUALS", "value": 1}, {"field": "b", "operator": "LESS_THAN", "value": 2}]}})

    def test_a_condition_and_a_where_both_hold(self):
        both = self.query(condition={"field": "z", "operator": "IS_NULL"}, where={"a": 1})["condition"]
        self.assertEqual((both["operator"], len(both["conditions"])), ("AND", 2))

    def test_query_of_passes_through(self):
        self.assertEqual(self.query(**modlix.query_of({"a": 1}, sort="c"))["sort"], [{"property": "c", "direction": "ASC"}])

    def test_a_tool_may_take_a_name_of_its_own(self):
        sent = []
        real, modlix._send = modlix._send, lambda op, body: sent.append((op, body))
        try:
            modlix.tool("update_page", name="home", browser_title="Rao Clinic")
        finally:
            modlix._send = real
        self.assertEqual(sent, [("tool", {"name": "update_page", "args": {"name": "home", "browser_title": "Rao Clinic"}})])


if __name__ == "__main__":
    unittest.main()
