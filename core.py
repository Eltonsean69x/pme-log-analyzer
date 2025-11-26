"""
core.py - Core logic for PME Log Analyzer / Comm Troubleshooter.

Step 4+6+7:
- Generic PME-style log parsing.
- Filtering of parsed entries by time range, device text, driver text, and error type.
- Summary generation:
    - Errors per device (source)
    - Errors per error type
"""

import os
import re
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional, Dict
from collections import Counter


@dataclass
class LogEntry:
    """
    Structure representing a parsed log entry.

    Fields:
        timestamp: datetime of the event (best effort, fallback = now).
        level:     log severity (INFO, WARN, ERROR, etc., best effort).
        source:    device, IP, driver name, or filename (best effort).
        message:   full log message text.
        error_type: classified type ("Timeout", "Modbus Error",
                    "Offline", "Online", "Other", or None).
    """
    timestamp: datetime
    level: str
    source: str
    message: str
    error_type: Optional[str] = None


# --- Regular expressions for parsing ---

# Pipe-separated PME-style format:
# 2025-01-11 14:33:52.123|INFO   |ION Network    |Device 1234: Timeout on read
PIPE_FORMAT_RE = re.compile(
    r"""
    ^
    (?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)  # timestamp
    \|
    (?P<level>[A-Z]+)                                           # level
    [^\|]*\|                                                    # optional padding / column
    (?P<src>[^|]*)                                              # source (e.g., "ION Network")
    \|
    (?P<msg>.*)$                                                # message
    """,
    re.VERBOSE,
)

# Driver-style format:
# 2025/01/11 14:10:05.456 - Device 10.10.10.5: Modbus exception 02 (Illegal Data Address)
DRIVER_FORMAT_RE = re.compile(
    r"""
    ^
    (?P<ts>\d{4}[/-]\d{2}[/-]\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)   # timestamp
    \s*[-|]\s*
    (?P<msg>.*)$                                                       # rest of line as message
    """,
    re.VERBOSE,
)

# Generic timestamp at start of line, various separators.
GENERIC_TS_RE = re.compile(
    r"""
    ^
    (?P<ts>
        \d{4}[-/]\d{2}[-/]\d{2}      # date
        \s+
        \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?
    )
    \s*
    (?P<rest>.*)$
    """,
    re.VERBOSE,
)

# Device and IP patterns (best effort extraction from message).
DEVICE_IN_MSG_RE = re.compile(r"\bDevice\s+([^:]+):")
IP_IN_MSG_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# Level tokens we recognize.
LEVEL_TOKENS = ["INFO", "WARN", "WARNING", "ERROR", "DEBUG", "CRITICAL", "TRACE"]


def _parse_timestamp(ts_str: str) -> datetime:
    """
    Parse a timestamp string with several common formats.
    Fallback: current time.
    """
    ts_str = ts_str.strip()
    formats = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    # Fallback if parsing fails
    return datetime.now()


def _detect_level(text: str) -> str:
    """
    Best-effort detection of log level from text.
    Searches for known level tokens; default = 'INFO'.
    """
    upper = text.upper()
    for token in LEVEL_TOKENS:
        if token in upper:
            # Normalize WARNING to WARN for consistency
            return "WARN" if token == "WARNING" else token
    return "INFO"


def _extract_source(filename: str, message: str, default_source: Optional[str] = None) -> str:
    """
    Extract a source/device/IP from the message, or fall back to provided
    default_source, or the filename.
    """
    # Try "Device XYZ:" pattern
    m_device = DEVICE_IN_MSG_RE.search(message)
    if m_device:
        return m_device.group(1).strip()

    # Try IP address
    m_ip = IP_IN_MSG_RE.search(message)
    if m_ip:
        return m_ip.group(0)

    # Use explicit default if given
    if default_source:
        return default_source.strip()

    # Last fallback: filename
    return filename


def _classify_error(message: str) -> Optional[str]:
    """
    Classify the error type from the message text.

    Returns:
        "Timeout", "Modbus Error", "Offline", "Online", "Other", or None.
    """
    msg = message.lower()

    # Timeouts
    if "timeout" in msg or "timed out" in msg:
        return "Timeout"

    # Offline / Online status
    if "device offline" in msg or "went offline" in msg or "is offline" in msg:
        return "Offline"
    if "device online" in msg or "came online" in msg or "is online" in msg:
        return "Online"

    # Modbus-related issues
    if "modbus" in msg or "crc" in msg or "illegal function" in msg or "illegal data" in msg:
        return "Modbus Error"
    if "exception" in msg and "modbus" in msg:
        return "Modbus Error"

    # Generic error keywords
    if "error" in msg or "failed" in msg or "failure" in msg:
        return "Other"

    return None


def _parse_line(line: str, filename: str) -> Optional[LogEntry]:
    """
    Parse a single log line into a LogEntry object.

    Returns None if the line is empty or cannot be meaningfully parsed.
    """
    raw_line = line.rstrip("\r\n")
    if not raw_line.strip():
        return None

    # --- Try pipe-separated PME format first ---
    m_pipe = PIPE_FORMAT_RE.match(raw_line)
    if m_pipe:
        ts = _parse_timestamp(m_pipe.group("ts"))
        level = m_pipe.group("level").strip().upper()
        src = m_pipe.group("src").strip() or filename
        msg = m_pipe.group("msg").strip()
        error_type = _classify_error(msg)
        return LogEntry(
            timestamp=ts,
            level=level,
            source=_extract_source(filename, msg, src),
            message=msg,
            error_type=error_type,
        )

    # --- Try driver-style format ---
    m_drv = DRIVER_FORMAT_RE.match(raw_line)
    if m_drv:
        ts = _parse_timestamp(m_drv.group("ts"))
        msg = m_drv.group("msg").strip()
        level = _detect_level(msg)
        src = _extract_source(filename, msg)
        error_type = _classify_error(msg)
        return LogEntry(
            timestamp=ts,
            level=level,
            source=src,
            message=msg,
            error_type=error_type,
        )

    # --- Generic timestamp at start ---
    m_gen = GENERIC_TS_RE.match(raw_line)
    if m_gen:
        ts = _parse_timestamp(m_gen.group("ts"))
        rest = m_gen.group("rest").strip()
        level = _detect_level(rest)
        src = _extract_source(filename, rest)
        error_type = _classify_error(rest)
        return LogEntry(
            timestamp=ts,
            level=level,
            source=src,
            message=rest,
            error_type=error_type,
        )

    # --- Fallback: no recognizable timestamp ---
    ts = datetime.now()
    level = _detect_level(raw_line)
    src = _extract_source(filename, raw_line)
    error_type = _classify_error(raw_line)
    return LogEntry(
        timestamp=ts,
        level=level,
        source=src,
        message=raw_line,
        error_type=error_type,
    )


def parse_logs(file_paths: List[str]) -> List[LogEntry]:
    """
    Parse multiple log files and return a list of LogEntry objects.

    For each file:
    - Reads line by line.
    - Uses _parse_line() for best-effort parsing.
    - Ignores unreadable files silently (will be surfaced by GUI later).
    """
    entries: List[LogEntry] = []

    for path in file_paths:
        if not os.path.isfile(path):
            continue

        filename = os.path.basename(path)

        try:
            with open(path, "r", errors="replace") as f:
                for line in f:
                    entry = _parse_line(line, filename)
                    if entry is not None:
                        entries.append(entry)
        except Exception:
            # For now, skip unreadable files. The GUI will eventually
            # provide user-visible error messages.
            continue

    return entries


def filter_entries(
    entries: List[LogEntry],
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
    device_contains: Optional[str] = None,
    driver_contains: Optional[str] = None,
    error_type: Optional[str] = None,
) -> List[LogEntry]:
    """
    Filter LogEntry objects according to:
        start, end: datetime range (inclusive).
        device_contains: substring to search in source/message (case-insensitive).
        driver_contains: substring to search in source/message (case-insensitive).
        error_type: one of "Timeout", "Modbus Error", "Offline",
                    "Online", "Other"; or None/"All" for no filter.

    Returns a new list of matching entries.
    """
    result: List[LogEntry] = []

    # Normalize text filters
    device_text = device_contains.lower() if device_contains else None
    driver_text = driver_contains.lower() if driver_contains else None
    error_filter = None if not error_type or error_type == "All" else error_type

    for entry in entries:
        # Time range
        if start and entry.timestamp < start:
            continue
        if end and entry.timestamp > end:
            continue

        haystack = f"{entry.source} {entry.message}".lower()

        # Device filter
        if device_text and device_text not in haystack:
            continue

        # Driver filter
        if driver_text and driver_text not in haystack:
            continue

        # Error type filter
        if error_filter:
            if not entry.error_type:
                continue
            if entry.error_type != error_filter:
                continue

        result.append(entry)

    return result


def summarize_entries(entries: List[LogEntry]) -> Dict[str, Dict[str, int]]:
    """
    Generate summary information for a list of LogEntry objects.

    Returns a dictionary with:
        {
            "errors_by_device": { "<device/source>": count, ... },
            "errors_by_type":   { "<error_type>": count, ... },
        }

    Only entries with a non-None error_type are considered "errors"
    for these summaries.
    """
    errors_by_device: Counter = Counter()
    errors_by_type: Counter = Counter()

    for entry in entries:
        if not entry.error_type:
            continue

        errors_by_device[entry.source] += 1
        errors_by_type[entry.error_type] += 1

    return {
        "errors_by_device": dict(errors_by_device),
        "errors_by_type": dict(errors_by_type),
    }


if __name__ == "__main__":
    # Simple CLI test: you can run `python core.py some.log` for a basic parse.
    import sys

    if len(sys.argv) > 1:
        logs = parse_logs(sys.argv[1:])
        print(f"Parsed {len(logs)} entries from {len(sys.argv) - 1} file(s).")
        if logs:
            summary = summarize_entries(logs)
            print("Errors by device:")
            for dev, count in summary["errors_by_device"].items():
                print(f"  {dev}: {count}")
            print("Errors by type:")
            for etype, count in summary["errors_by_type"].items():
                print(f"  {etype}: {count}")
    else:
        print("core.py: parsing, filtering, and summary logic are implemented.")
