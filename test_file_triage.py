import json, os, tempfile, unittest
from unittest.mock import MagicMock, patch
import file_metadata

def _mock_sig(cmd, *args, **kwargs):
    p = (kwargs.get("env") or {}).get("DFIR_TARGET_PATH", "")
    r = MagicMock(returncode=0, stderr="")
    if p.endswith("tor-browser-signed.exe"):
        r.stdout = json.dumps({"Status": "Valid", "StatusMessage": "OK", "Subject": "CN=The Tor Project, Inc.", "Issuer": "CN=DigiCert", "Thumbprint": "ABC123"})
    else:
        r.stdout = json.dumps({"Status": "NotSigned", "StatusMessage": "Not signed", "Subject": "", "Issuer": "", "Thumbprint": ""})
    return r

class TestTriage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.getcwd())
        dl = os.path.join(self.tmp.name, "Downloads")
        os.makedirs(dl, exist_ok=True)
        for name in ("tor-browser-signed.exe", "tor.exe", "invoice.pdf", "report.pdf.exe"):
            with open(os.path.join(dl, name), "wb") as f:
                f.write(b"MZ\x90\x00" + b"\x00" * 60)

    def tearDown(self):
        self.tmp.cleanup()

    @patch("file_metadata._resolve_home")
    @patch("platform.system", return_value="Windows")
    @patch("subprocess.run", side_effect=_mock_sig)
    def test_triage(self, _r, _o, mock_home):
        mock_home.return_value = self.tmp.name
        inds = file_metadata.collect_artifacts().get("suspicious_indicators", [])
        sevs = lambda n: [i["severity"] for i in inds if n in i.get("details", "") or n in i.get("indicator", "")]
        self.assertNotIn("HIGH_RISK", sevs("tor-browser-signed.exe"))
        self.assertNotIn("SUSPICIOUS", sevs("tor-browser-signed.exe"))
        self.assertTrue(any(s in ("SUSPICIOUS", "HIGH_RISK") for s in sevs("tor.exe")))
        self.assertIn("HIGH_RISK", sevs("invoice.pdf"))
        self.assertIn("HIGH_RISK", sevs("report.pdf.exe"))

if __name__ == "__main__":
    unittest.main(verbosity=2)