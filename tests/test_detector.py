from keylogger_detector import (
    analyze_process_record,
    inspect_text,
    redact_command_line,
    score_findings,
    verdict_for,
)


def test_detector_does_not_capture_or_modify():
    report = analyze_process_record({
        "pid": 1234,
        "name": "normal.exe",
        "exe": r"C:\\Program Files\\normal.exe",
        "cmdline": [],
    })
    assert report["findings"] == []
    assert report["score"] == 0


def test_suspicious_hook_indicators_are_explained():
    report = analyze_process_record({
        "pid": 9876,
        "name": "helper.exe",
        "exe": r"C:\\Users\\Public\\AppData\\Roaming\\helper.exe",
        "cmdline": ["--callback", "SetWindowsHookEx", "GetAsyncKeyState"],
    })
    assert report["score"] >= 30
    assert any("setwindowshookex" in item["detail"] for item in report["findings"])
    assert any("getasynckeystate" in item["detail"] for item in report["findings"])


def test_thresholds():
    assert verdict_for(0) == "no-strong-indicator"
    assert verdict_for(30) == "suspicious-review"
    assert verdict_for(60) == "high-risk-review"


def test_text_scan_is_read_only():
    findings = inspect_text("pynput keyboardlistener", "test")
    assert score_findings(findings) >= 20


def test_missing_process_metadata_is_handled():
    report = analyze_process_record({
        "pid": 4321,
        "name": None,
        "exe": None,
        "cmdline": None,
    })
    assert report["name"] == ""
    assert report["exe"] == ""
    assert report["cmdline"] == ""
    assert report["findings"] == []


def test_string_command_line_is_not_split_into_characters():
    report = analyze_process_record({
        "pid": 4321,
        "name": "python.exe",
        "exe": "python.exe",
        "cmdline": "python safe_script.py",
    })
    assert report["cmdline"] == "python safe_script.py"


def test_non_iterable_command_line_metadata_is_handled():
    report = analyze_process_record({
        "pid": 4321,
        "name": "helper.exe",
        "exe": "helper.exe",
        "cmdline": 12345,
    })
    assert report["cmdline"] == "12345"
    assert report["findings"] == []


def test_sensitive_command_line_arguments_are_redacted_after_analysis():
    report = analyze_process_record({
        "pid": 4321,
        "name": "helper.exe",
        "exe": "helper.exe",
        "cmdline": [
            "helper.exe", "--api-key", "keylogger secret", "--password=hunter2",
        ],
    })

    assert report["cmdline"] == (
        "helper.exe --api-key [REDACTED] --password=[REDACTED]"
    )
    assert "keylogger secret" not in report["cmdline"]
    assert any("keylogger" in item["detail"] for item in report["findings"])


def test_windows_style_sensitive_argument_is_redacted():
    assert redact_command_line('client.exe /token:"secret value"') == (
        "client.exe /token:[REDACTED]"
    )


def test_registry_command_redaction_hides_embedded_credentials():
    from keylogger_detector import redact_command_line

    command = r"C:\\ProgramData\\agent.exe --token=registry-secret"
    reported = redact_command_line(command)
    assert "registry-secret" not in reported
    assert "[REDACTED]" in reported
