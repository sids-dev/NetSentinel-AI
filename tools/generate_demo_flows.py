import pandas as pd
import numpy as np
from pathlib import Path

rng = np.random.default_rng(42)

source = pd.read_csv(
    "datasets/UNSW_NB15_testing-set.csv",
    nrows=1
)

n = 200
demo = pd.DataFrame()

for column in source.columns:

    if column in ["id", "label", "attack_cat"]:
        continue

    if column == "proto":
        demo[column] = rng.choice(["tcp", "udp"], n)

    elif column == "service":
        demo[column] = rng.choice(["http", "dns", "-"], n)

    elif column == "state":
        demo[column] = rng.choice(["FIN", "INT", "CON"], n)

    elif column in ["sttl", "dttl"]:
        demo[column] = rng.choice([32, 64, 128, 254], n)

    elif column in ["sbytes", "dbytes"]:
        demo[column] = rng.integers(40, 15000, n)

    elif column in ["spkts", "dpkts"]:
        demo[column] = rng.integers(1, 100, n)

    elif column == "dur":
        demo[column] = rng.uniform(0.01, 10, n)

    elif column.startswith("is_"):
        demo[column] = rng.integers(0, 2, n)

    else:
        demo[column] = rng.integers(0, 20, n)

Path("samples").mkdir(exist_ok=True)

demo.to_csv("samples/demo_flows.csv", index=False)

print("Synthetic demo flows created:", len(demo))
