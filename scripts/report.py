import csv
import json
import re
import statistics
import sys
from datetime import datetime
from pathlib import Path

from chart import save_chart

folder = Path(sys.argv[1])


def rows(filename):
    return [
        json.loads(x) for x in (folder / filename).read_text().splitlines() if x.strip()
    ]


def parse_timestamp(timestamp):
    base, frac = timestamp.rstrip("Z").split(".")
    return int(datetime.fromisoformat(base + "+00:00").timestamp()) * 10**9 + int(
        frac.ljust(9, "0")
    )


def disconnect_times():
    disconnect = {}
    for line in (folder / "sshd.log").read_text().splitlines():
        match = re.search("(\\S+Z) Disconnected from user diag \\S+ port (\\d+)", line)
        if match:
            disconnect.setdefault(match[2], []).append(parse_timestamp(match[1]))
    return disconnect


def collect_measurements():
    exit_events = {
        x["sid"]: x for x in rows("gateway.jsonl") if x["event"] == "ssh_exit"
    }
    server_sessions = {
        session_id: (int(eof_ns), port)
        for session_id, eof_ns, port in (
            line.split()
            for line in (folder / "server-eof.txt").read_text().splitlines()
        )
    }
    disconnect = disconnect_times()
    data = []
    for trial in rows("scenarios.jsonl"):
        if "sid" not in trial:
            continue
        session_id = trial["sid"]
        decision_ns = trial["t0_ns"]
        eof, port = server_sessions[session_id]
        exit_event = exit_events[session_id]
        assert (
            exit_event["rc"] == 0
            and trial["server_open_ns"] < decision_ns <= eof
            and (trial["new_status"] == trial["read_status"] == 403)
        )
        closed = next(timestamp for timestamp in disconnect[port] if timestamp >= eof)
        data.append(
            [
                trial["case"],
                trial["index"],
                session_id,
                decision_ns,
                eof,
                closed,
                exit_event["t_ns"],
                (closed - decision_ns) / 1000000.0,
            ]
        )
    assert len(data) == 14
    return data


def write_measurements(data):
    with (folder / "measurements.csv").open("w") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "event",
                "trial",
                "sid",
                "decision_ns",
                "server_eof_ns",
                "sshd_disconnect_log_ns",
                "gateway_ssh_exit_ns",
                "disconnect_ms",
            ]
        )
        writer.writerows(data)


def write_summary(data):
    delays = [trial[-1] for trial in data if trial[0] == "revoke"]
    save_chart(delays, folder / "revocation.svg")
    summary = f"""# Результаты испытаний учебного стенда
Досрочный отзыв, {len(delays)} опытов. Минимум {min(delays):.1f} мс, медиана {statistics.median(delays):.1f} мс, среднее {statistics.mean(delays):.1f} мс, максимум {max(delays):.1f} мс.
Истечение срока — {data[-2][-1]:.1f} мс после установленной границы (один опыт). Блокировка записи — {data[-1][-1]:.1f} мс (один опыт).
"""
    (folder / "Итоги.md").write_text(summary)
    print("\n".join(summary.splitlines()[1:3]))


if __name__ == "__main__":
    measurements = collect_measurements()
    write_measurements(measurements)
    write_summary(measurements)
