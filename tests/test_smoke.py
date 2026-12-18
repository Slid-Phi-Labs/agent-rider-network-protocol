import tempfile
import unittest

from arn import boot_platform
from arn.client import ArnClient
from arn.mandate_chain import MandateChain


class Smoke(unittest.TestCase):
    def test_boot(self):
        with tempfile.TemporaryDirectory() as d:
            p = boot_platform(d, peer_id="demo", pk="testpk",
                              charter_id="demo")
            self.assertTrue(p.status()["modules"])

    def test_mandate_revoke_cascade(self):
        mc = MandateChain()
        root = mc.issue_root(workspace_id="w", mandate_id="m",
                             grantor="a", grantee="b",
                             scopes=["read"], budget_tokens=100)
        child = mc.delegate(root["grant_id"], grantee="c",
                            scopes=["read"], budget_tokens=10)
        mc.revoke(root["grant_id"])
        self.assertEqual(mc.get(child["grant_id"])["status"], "fenced")

    def test_client_no_embedded_token(self):
        self.assertIsNone(ArnClient(token=None).token
                          if "ARN_TOKEN" not in __import__("os").environ
                          else "env")


if __name__ == "__main__":
    unittest.main()
