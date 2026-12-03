import unittest

from check_read_only_trace import verify


def record(method, category, status=200):
    return {"method": method, "category": category, "status": status}


class ReadOnlyTraceTests(unittest.TestCase):
    def test_recognizes_authenticated_sync(self):
        auth, syncs, violations = verify([
            record("POST", "prelogin"),
            record("POST", "identity-password", 400),
            record("POST", "identity-password"),
            record("GET", "sync"),
            record("POST", "device-probe"),
            record("GET", "vault-record"),
            record("GET", "fixture-page"),
        ])
        self.assertEqual((auth, syncs), (1, 1))
        self.assertFalse(violations)

    def test_rejected_mutations_still_count_if_they_reached_the_server(self):
        _, _, violations = verify([
            record("PUT", "vault-record", 400),
            record("POST", "unknown-api", 404),
            record("POST", "identity-unknown", 401),
            record("PATCH", "device", 403),
            record("POST", "fixture-account-registration", 200),
            record("POST", "web-assets", 403),
        ])
        self.assertEqual(sum(violations.values()), 6)

    def test_empty_trace_cannot_supply_any_successful_workflow_evidence(self):
        auth, syncs, violations = verify([])
        self.assertEqual((auth, syncs), (0, 0))
        self.assertFalse(violations)

    def test_strict_mode_checks_ordinary_read_routes_and_required_flows(self):
        records = [
            {**record("GET", "unknown-api"), "route": "other"},
            {**record("GET", "sync"), "route": "/api/sync", "delivered": False},
            {**record("POST", "identity-password"), "route": "/identity/connect/token", "mfa": False},
        ]
        auth, syncs, violations = verify(records, {
            "GET": ["/api/sync"], "POST": ["/identity/connect/token"],
        }, ["prelogin", "mfa", "refresh"])
        self.assertEqual((auth, syncs), (1, 0))
        self.assertEqual(sum(violations.values()), 4)
