"""Example custom alerter that writes one log line per alert (for log collectors).

Writes one line per match to the file named by $FILE_ALERT_LOG_PATH. The
validator discovers the *_LOG_PATH_ENV constant below and points it at a temp
file during CI, then compares the captured lines with validate/<rule>/expect/.
"""
import datetime
import os

from elastalert.alerts import Alerter
from elastalert.util import lookup_es_key

DEFAULT_LOG_PATH_ENV = "FILE_ALERT_LOG_PATH"
DEFAULT_LOG_PATH = "/var/log/elastalert/file_alerts.log"


class FileLogAlerter(Alerter):
    """Append "[SEVERITY] TS=... | RULE=... | host=... | message=..." lines."""

    required_options = frozenset(["file_log_severity"])

    def alert(self, matches):
        path = os.environ.get(DEFAULT_LOG_PATH_ENV, DEFAULT_LOG_PATH)
        severity = self.rule.get("file_log_severity", "MAJOR")
        detected = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(path, "a", encoding="utf-8") as handle:
            for match in matches:
                host = lookup_es_key(match, "host") or "-"
                message = lookup_es_key(match, "message") or "-"
                handle.write(
                    f"[{severity}] TS={detected} | RULE={self.rule['name']} | "
                    f"host={host} | message={message}\n"
                )

    def get_info(self):
        return {"type": "file_log"}
