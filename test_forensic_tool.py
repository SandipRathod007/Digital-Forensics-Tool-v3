"""
Unit tests for Digital Forensics & Incident Triage Tool v3.0 upgrades.
Uses Python standard library (unittest, tempfile, unittest.mock) only.
"""

import hashlib
import json
import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import event_logs
import file_metadata
import gui
import main
import process_startup


def _make_minimal_pe_bytes() -> bytes:
    """Construct a minimal valid MZ + PE\\x00\\x00 header."""
    buf = bytearray(128)
    buf[0:2] = b"MZ"
    buf[2:4] = b"\x90\x00"
    # e_lfanew at offset 0x3C (60) -> 0x40 (64)
    buf[60:64] = (64).to_bytes(4, "little")
    buf[64:68] = b"PE\x00\x00"
    return bytes(buf)


def _scan_single_file(folder: str, filename: str, content: bytes, is_windows: bool = True, age_secs: float = 10.0):
    """Helper to write *filename* in *folder* and run _process_file on it."""
    path = os.path.join(folder, filename)
    with open(path, "wb") as fh:
        fh.write(content)
    now = time.time()
    os.utime(path, (now - age_secs, now - age_secs))

    target_entry = None
    with os.scandir(folder) as it:
        for entry in it:
            if entry.name == filename:
                target_entry = entry
                break
    assert target_entry is not None
    indicators = []
    record = file_metadata._process_file(
        entry=target_entry,
        now_epoch=now,
        is_windows=is_windows,
        suspicious_indicators=indicators,
    )
    return record, indicators


class TestFileMetadataTriage(unittest.TestCase):
    """Tests for Safe vs. Suspicious .exe Triage (Zero Blind Allowlisting)."""

    def test_a_signed_tor_browser_exe_in_downloads_is_info_only(self):
        """(a) Verified signed Tor Browser .exe in Downloads with no anomalies -> INFO only, score 0."""
        with tempfile.TemporaryDirectory() as tmpdir:
            downloads = os.path.join(tmpdir, "Downloads")
            os.makedirs(downloads)
            valid_sig = {
                "checked": True,
                "status": "Valid",
                "valid": True,
                "signer": "CN=The Tor Project, Inc., O=The Tor Project, Inc., C=US",
                "issuer": "CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1",
                "thumbprint": "ABCDEF1234567890",
                "status_message": "Signature verified.",
            }
            with mock.patch("file_metadata._verify_authenticode_signature", return_value=valid_sig):
                rec, inds = _scan_single_file(
                    downloads,
                    "torbrowser-install-win64-13.0.exe",
                    _make_minimal_pe_bytes(),
                    is_windows=True,
                    age_secs=30.0,  # recently downloaded (<24h)
                )

            self.assertEqual(rec["highest_severity"], "INFO")
            self.assertEqual(rec["magic_type"], "PE/MZ")
            self.assertTrue(any(f.startswith("SIGNED_VALID:") for f in rec["flags"]))
            self.assertFalse(any("RECENT_EXEC" in f for f in rec["flags"]))
            # Never SUSPICIOUS or HIGH_RISK; 0 score contribution
            self.assertEqual(
                [i for i in inds if i["severity"] in ("SUSPICIOUS", "HIGH_RISK")],
                [],
            )
            score = main.compute_threat_score([{"suspicious_indicators": inds}])
            self.assertEqual(score, 0)

    def test_b_unsigned_fake_tor_exe_is_flagged_high_risk(self):
        """(b) Unsigned fake tor.exe is NEVER allowlisted by filename; flagged HIGH_RISK."""
        with tempfile.TemporaryDirectory() as tmpdir:
            downloads = os.path.join(tmpdir, "Downloads")
            os.makedirs(downloads)
            unsigned_sig = {
                "checked": True,
                "status": "NotSigned",
                "valid": False,
                "signer": "",
                "issuer": "",
                "thumbprint": "",
                "status_message": "File is not signed.",
            }
            with mock.patch("file_metadata._verify_authenticode_signature", return_value=unsigned_sig):
                rec, inds = _scan_single_file(
                    downloads,
                    "tor.exe",
                    _make_minimal_pe_bytes(),
                    is_windows=True,
                    age_secs=60.0,
                )

            self.assertEqual(rec["highest_severity"], "HIGH_RISK")
            self.assertTrue(any(f.startswith("UNSIGNED_MASQUERADE:") for f in rec["flags"]))
            self.assertTrue(any(i["severity"] == "HIGH_RISK" for i in inds))
            self.assertGreater(main.compute_threat_score([{"suspicious_indicators": inds}]), 0)

    def test_b2_tor_exe_with_non_pe_header_is_flagged_high_risk(self):
        """(b) Even if named tor.exe, mismatched magic bytes trigger HIGH_RISK."""
        with tempfile.TemporaryDirectory() as tmpdir:
            downloads = os.path.join(tmpdir, "Downloads")
            os.makedirs(downloads)
            valid_sig = {
                "checked": True,
                "status": "Valid",
                "valid": True,
                "signer": "CN=Someone",
                "issuer": "",
                "thumbprint": "",
                "status_message": "",
            }
            with mock.patch("file_metadata._verify_authenticode_signature", return_value=valid_sig):
                rec, inds = _scan_single_file(
                    downloads,
                    "tor.exe",
                    b"#!/bin/sh\necho fake",
                    is_windows=True,
                    age_secs=60.0,
                )
            self.assertEqual(rec["highest_severity"], "HIGH_RISK")
            self.assertTrue(any(f.startswith("MAGIC_MISMATCH:") for f in rec["flags"]))
            self.assertTrue(any(i["severity"] == "HIGH_RISK" for i in inds))

    def test_c_double_extension_and_magic_byte_disguised_malware(self):
        """(c) Double-extension (invoice.pdf.exe) and MZ/PE disguised as .pdf -> HIGH_RISK."""
        with tempfile.TemporaryDirectory() as tmpdir:
            downloads = os.path.join(tmpdir, "Downloads")
            os.makedirs(downloads)
            unsigned_sig = {
                "checked": True,
                "status": "NotSigned",
                "valid": False,
                "signer": "",
                "issuer": "",
                "thumbprint": "",
                "status_message": "",
            }
            with mock.patch("file_metadata._verify_authenticode_signature", return_value=unsigned_sig):
                rec_dbl, inds_dbl = _scan_single_file(
                    downloads,
                    "invoice.pdf.exe",
                    _make_minimal_pe_bytes(),
                    is_windows=True,
                )
                rec_magic, inds_magic = _scan_single_file(
                    downloads,
                    "quarterly_report.pdf",
                    _make_minimal_pe_bytes(),
                    is_windows=True,
                )

            self.assertEqual(rec_dbl["highest_severity"], "HIGH_RISK")
            self.assertTrue(any(f.startswith("MASQUERADE:") for f in rec_dbl["flags"]))
            self.assertTrue(any(i["severity"] == "HIGH_RISK" for i in inds_dbl))

            self.assertEqual(rec_magic["highest_severity"], "HIGH_RISK")
            self.assertEqual(rec_magic["magic_type"], "PE/MZ")
            self.assertTrue(any(f.startswith("MAGIC_MISMATCH:") for f in rec_magic["flags"]))
            self.assertTrue(any(i["severity"] == "HIGH_RISK" for i in inds_magic))

    def test_unsigned_exe_in_temp_or_recent_is_suspicious(self):
        """Unsigned executable modified >24h ago in Temp -> SUSPICIOUS."""
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_dir = os.path.join(tmpdir, "Temp")
            os.makedirs(temp_dir)
            path = os.path.join(temp_dir, "helper_tool.exe")
            with open(path, "wb") as fh:
                fh.write(_make_minimal_pe_bytes())

            now = time.time()
            old_ts = now - 3 * 86400
            fake_stat = os.stat_result((0o100644, 0, 0, 1, 0, 0, 128, old_ts, old_ts, old_ts))
            fake_entry = mock.MagicMock()
            fake_entry.name = "helper_tool.exe"
            fake_entry.path = path
            fake_entry.stat.return_value = fake_stat

            unsigned_sig = {
                "checked": True,
                "status": "NotSigned",
                "valid": False,
                "signer": "",
                "issuer": "",
                "thumbprint": "",
                "status_message": "",
            }
            inds = []
            with mock.patch("file_metadata._verify_authenticode_signature", return_value=unsigned_sig):
                rec = file_metadata._process_file(
                    entry=fake_entry,
                    now_epoch=now,
                    is_windows=True,
                    suspicious_indicators=inds,
                )
            self.assertEqual(rec["highest_severity"], "SUSPICIOUS")
            self.assertTrue(any(f.startswith("SUSPICIOUS_LOCATION:") for f in rec["flags"]))
            self.assertTrue(any(i["severity"] == "SUSPICIOUS" for i in inds))

    def test_timestomping_is_flagged_high_risk_even_if_signed(self):
        """Timestomping (mtime < ctime - 60 on Windows) -> HIGH_RISK."""
        with tempfile.TemporaryDirectory() as tmpdir:
            downloads = os.path.join(tmpdir, "Downloads")
            os.makedirs(downloads)
            valid_sig = {
                "checked": True,
                "status": "Valid",
                "valid": True,
                "signer": "CN=Microsoft Corporation",
                "issuer": "",
                "thumbprint": "",
                "status_message": "Signature verified.",
            }
            with mock.patch("file_metadata._verify_authenticode_signature", return_value=valid_sig):
                rec, inds = _scan_single_file(
                    downloads,
                    "signed_tool.exe",
                    _make_minimal_pe_bytes(),
                    is_windows=True,
                    age_secs=3600.0,  # mtime 1h before ctime (now)
                )
            self.assertEqual(rec["highest_severity"], "HIGH_RISK")
            self.assertTrue(any(f.startswith("TIMESTOMPING:") for f in rec["flags"]))
            self.assertTrue(any(i["severity"] == "HIGH_RISK" for i in inds))

    def test_authenticode_powershell_parsing_and_timeout(self):
        """PowerShell Get-AuthenticodeSignature JSON parsing and timeout fallback."""
        fake_proc = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=json.dumps({
                "Status": "Valid",
                "StatusMessage": "Signature verified.",
                "Subject": "CN=Microsoft Corporation, O=Microsoft Corporation",
                "Issuer": "CN=Microsoft Code Signing PCA",
                "Thumbprint": "1234",
            }),
            stderr="",
        )
        with mock.patch("file_metadata.subprocess.run", return_value=fake_proc):
            sig = file_metadata._verify_authenticode_signature("C:\\Users\\a\\Downloads\\setup.exe", is_windows=True)
        self.assertTrue(sig["valid"])
        self.assertEqual(sig["status"], "Valid")
        self.assertIn("Microsoft Corporation", sig["signer"])

        with mock.patch("file_metadata.subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 8)):
            sig_to = file_metadata._verify_authenticode_signature("C:\\Users\\a\\Downloads\\setup.exe", is_windows=True)
        self.assertFalse(sig_to["valid"])
        self.assertEqual(sig_to["status"], "Timeout")


class TestProcessStartupUpgrades(unittest.TestCase):
    """Tests for process_startup.py upgrades."""

    def test_linux_meminfo_and_proc_exe(self):
        """Read actual MemTotal from /proc/meminfo and resolve /proc/<pid>/exe."""
        with tempfile.TemporaryDirectory() as tmpdir:
            meminfo = os.path.join(tmpdir, "meminfo")
            with open(meminfo, "w", encoding="utf-8") as fh:
                fh.write("MemTotal:       32768000 kB\nMemFree:        1000000 kB\n")
            ram_kb = process_startup._get_linux_total_ram_kb(meminfo)
            self.assertEqual(ram_kb, 32768000)
            self.assertEqual(process_startup._parse_linux_mem_percent("10.0", ram_kb), 3276800)

        # Real /proc/self/exe resolution on Linux
        if os.path.isdir("/proc"):
            exe_path = process_startup._get_linux_exe_path(str(os.getpid()))
            self.assertTrue(exe_path)

    def test_windows_cim_process_and_tasklist_fallback_no_window_title_guessing(self):
        """Windows uses Get-CimInstance Win32_Process; tasklist fallback does NOT guess paths."""
        cim_json = json.dumps([{
            "ProcessId": 4242,
            "Name": "payload.exe",
            "ExecutablePath": "C:\\Users\\Public\\payload.exe",
            "CommandLine": "C:\\Users\\Public\\payload.exe -run",
            "WorkingSetSize": 10485760,
        }])
        tl_csv = (
            '"Image Name","PID","Session Name","Session#","Mem Usage","Status","User Name","CPU Time","Window Title"\n'
            '"payload.exe","4242","Console","1","10,240 K","Running","PC\\user","0:00:01","Calculator"\n'
        )

        def _fake_run(cmd_list, timeout=12):
            if cmd_list[0] == "powershell":
                return subprocess.CompletedProcess(cmd_list, 0, cim_json, "")
            return subprocess.CompletedProcess(cmd_list, 0, tl_csv, "")

        with mock.patch("process_startup._run", side_effect=_fake_run):
            procs, lim = process_startup._collect_processes_windows()

        self.assertIsNone(lim)
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["executable_path"], "C:\\Users\\Public\\payload.exe")
        self.assertEqual(procs[0]["user"], "PC\\user")

        inds = process_startup._build_suspicious_indicators(procs, [], [])
        self.assertTrue(any(i["severity"] == "SUSPICIOUS" and "users/public" in i["details"].lower() for i in inds))

        # Tasklist fallback when PowerShell fails: window_title has \Temp\, must NOT guess!
        tl_fake_title = (
            '"Image Name","PID","Session Name","Session#","Mem Usage","Status","User Name","CPU Time","Window Title"\n'
            '"notepad.exe","1111","Console","1","5,000 K","Running","PC\\user","0:00:01","C:\\Temp\\notes.txt - Notepad"\n'
        )

        def _fake_run_fallback(cmd_list, timeout=12):
            if cmd_list[0] == "powershell":
                raise FileNotFoundError("no powershell")
            return subprocess.CompletedProcess(cmd_list, 0, tl_fake_title, "")

        with mock.patch("process_startup._run", side_effect=_fake_run_fallback):
            fb_procs, fb_lim = process_startup._collect_processes_windows()
        self.assertIn("fell back to tasklist", fb_lim)
        self.assertEqual(fb_procs[0]["executable_path"], "")
        fb_inds = process_startup._build_suspicious_indicators(fb_procs, [], [])
        self.assertEqual(fb_inds, [])

    def test_expanded_startup_extensions(self):
        """Startup folder checks flag .ps1, .vbs, .cmd, .scr, .lnk as SUSPICIOUS."""
        startup_items = [
            {"name": f"persist{ext}", "path": f"C:\\Startup\\persist{ext}", "size_bytes": 120, "modified_time": "2026-12-03 10:00:00"}
            for ext in (".exe", ".bat", ".ps1", ".vbs", ".cmd", ".scr", ".lnk")
        ]
        startup_items.append({"name": "desktop.ini", "path": "C:\\Startup\\desktop.ini", "size_bytes": 50, "modified_time": "2026-12-03 10:00:00"})
        inds = process_startup._build_suspicious_indicators([], [], startup_items)
        self.assertEqual(len(inds), 7)
        self.assertTrue(all(i["severity"] == "SUSPICIOUS" for i in inds))


class TestEventLogsUpgrades(unittest.TestCase):
    """Tests for event_logs.py EventData extraction and IoC hunting."""

    def test_4688_extracts_new_process_name_beyond_index_3(self):
        xml_4688 = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>4688</EventID>
            <Level>0</Level>
            <TimeCreated SystemTime="2026-12-03T10:00:00.0000000Z"/>
            <Computer>WS-01</Computer>
          </System>
          <EventData>
            <Data Name="SubjectUserSid">S-1-5-18</Data>
            <Data Name="SubjectUserName">SYSTEM</Data>
            <Data Name="SubjectDomainName">NT AUTHORITY</Data>
            <Data Name="SubjectLogonId">0x3e7</Data>
            <Data Name="NewProcessId">0x1234</Data>
            <Data Name="NewProcessName">C:\\Temp\\mimikatz.exe</Data>
            <Data Name="CommandLine">mimikatz.exe sekurlsa::logonpasswords</Data>
          </EventData>
        </Event>
        """
        events = event_logs._parse_events_xml(xml_4688, "Security")
        self.assertEqual(len(events), 1)
        hits, inds = event_logs._hunt_forensic_events(events)
        self.assertEqual(len(hits["process_creation_4688"]), 1)
        self.assertTrue(any(i["severity"] == "HIGH_RISK" and "mimikatz" in i["details"].lower() for i in inds))


class TestMainAndGuiFixes(unittest.TestCase):
    """Tests for main.py timeline severity & HTML integrity hash and gui.py fixes."""

    def test_timeline_maps_flagged_files_severity_from_actual_flags(self):
        modules = [{
            "module_name": "File Integrity, Timestomping & Masquerade Detection",
            "suspicious_indicators": [],
            "artifacts": {
                "flagged_files": [
                    {
                        "file_name": "torbrowser.exe",
                        "modified": "2026-12-03 10:00:00",
                        "size_human": "90.00 MB",
                        "highest_severity": "INFO",
                        "flags": [
                            "SIGNED_VALID: Verified signature (CN=The Tor Project)",
                            "EXEC_EXT: Executable/Script file type",
                        ],
                    },
                    {
                        "file_name": "dropper.exe",
                        "modified": "2026-12-03 10:01:00",
                        "size_human": "100.00 KB",
                        "flags": ["RECENT_EXEC: Modified in last 24h", "EXEC_EXT: Executable/Script file type"],
                    },
                    {
                        "file_name": "invoice.pdf.exe",
                        "modified": "2026-12-03 10:02:00",
                        "size_human": "250.00 KB",
                        "flags": ["MASQUERADE: Double Extension (invoice.pdf.exe)"],
                    },
                ]
            },
        }]
        tl = main.build_incident_timeline(modules)
        by_file = {item["description"].split(" | ")[0]: item["severity"] for item in tl}
        self.assertEqual(by_file["torbrowser.exe"], "INFO")
        self.assertEqual(by_file["dropper.exe"], "SUSPICIOUS")
        self.assertEqual(by_file["invoice.pdf.exe"], "HIGH_RISK")

    def test_main_html_integrity_hash_matches_final_file(self):
        """Final SHA-256 in integrity file must match the final HTML file on disk."""
        dummy_mod = mock.MagicMock()
        dummy_mod.collect_artifacts.return_value = {
            "module_name": "OS, Hardware & Network Security Posture",
            "version": "3.0",
            "status": "success",
            "collection_time": "2026-12-03 10:00:00",
            "access_limitations": [],
            "suspicious_indicators": [],
            "artifacts": {"os_details": {"hostname": "test-host", "architecture": "x86_64"}},
        }
        with tempfile.TemporaryDirectory() as outdir:
            with mock.patch("main.load_module", return_value=dummy_mod):
                report = main.main(output_dir=outdir)
            html_path = os.path.join(outdir, main.CONFIG["html_output"])
            integrity_path = os.path.join(outdir, main.CONFIG["integrity_output"])

            with open(html_path, "rb") as fh:
                actual_html_sha = hashlib.sha256(fh.read()).hexdigest()
            with open(integrity_path, "r", encoding="utf-8") as fh:
                integrity_txt = fh.read()

            self.assertEqual(report["html_sha256"], actual_html_sha)
            self.assertIn(f"SHA-256: {actual_html_sha}", integrity_txt)

    def test_gui_triage_card_state_updates_only_current_module(self):
        """_advance_triage_card_state must never overwrite previously finished cards."""
        card_states = {
            "os_info": "Pending",
            "process_startup": "Pending",
            "event_logs": "Pending",
            "file_metadata": "Pending",
        }
        lines = [
            "[>] Running module  : OS, Hardware & Network Security Posture ...",
            "    [v] Status: success | Indicators: 0",
            "[>] Running module  : Processes, Persistence & Anomaly Detection ...",
            "    [!] Status: limited_access | Indicators: 2",
            "[>] Running module  : Event Log Correlation & Threat Hunting ...",
            "    [!] Status: limited_access | Indicators: 1",
            "[>] Running module  : File Integrity, Timestomping & Masquerade Detection ...",
            "    [v] Status: success | Indicators: 0",
        ]
        current = None
        for ln in lines:
            current = gui._advance_triage_card_state(
                ln,
                current,
                set_running=lambda k: card_states.__setitem__(k, "Running"),
                set_done=lambda k, ok, lbl: card_states.__setitem__(k, lbl),
                set_error=lambda k, lbl: card_states.__setitem__(k, lbl),
            )
        self.assertEqual(card_states["os_info"], "Success")
        self.assertEqual(card_states["process_startup"], "Limited Access")
        self.assertEqual(card_states["event_logs"], "Limited Access")
        self.assertEqual(card_states["file_metadata"], "Success")

    def test_gui_snapshot_files_respects_max_depth_and_skips_heavy_dirs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # depth 0
            f0 = os.path.join(tmpdir, "top.txt")
            # depth 1
            sub1 = os.path.join(tmpdir, "sub1")
            os.makedirs(sub1)
            f1 = os.path.join(sub1, "d1.txt")
            # depth 2
            sub2 = os.path.join(sub1, "sub2")
            os.makedirs(sub2)
            f2 = os.path.join(sub2, "d2.txt")
            # depth 3 (beyond max_depth=2)
            sub3 = os.path.join(sub2, "sub3")
            os.makedirs(sub3)
            f3 = os.path.join(sub3, "d3.txt")
            # skipped dir
            nm = os.path.join(tmpdir, "node_modules")
            os.makedirs(nm)
            fnm = os.path.join(nm, "pkg.js")

            for p in (f0, f1, f2, f3, fnm):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("x")

            snap = gui.ForensicGUI._snapshot_files([tmpdir], max_depth=2)
            self.assertIn(f0, snap)
            self.assertIn(f1, snap)
            self.assertIn(f2, snap)
            self.assertNotIn(f3, snap)
            self.assertNotIn(fnm, snap)


if __name__ == "__main__":
    unittest.main()
