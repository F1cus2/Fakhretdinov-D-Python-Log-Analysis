"""Выгрузка нужных полей из двух исходных архивов Splunk BOTS v1."""
import gzip
import json
from itertools import islice
from pathlib import Path
import pandas as pd


def first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def extract(source, output, fields):
    path = Path(f"botsv1.{source}.json.gz")
    with gzip.open(path, "rt", encoding="utf-8") as file:
        rows = (json.loads(line)["result"] for line in islice(file, 100000))
        df = pd.DataFrame([{k: first(row.get(k)) for k in fields} for row in rows])
    df.to_csv(output, index=False)


if __name__ == "__main__":
    extract("WinEventLog-Security", "win_input.csv.gz",
            ["_time", "ComputerName", "EventCode", "Process_Name", "Keywords"])
    extract("stream-dns", "dns_input.csv.gz",
            ["timestamp", "src_ip", "name{}", "reply_code{}"])
