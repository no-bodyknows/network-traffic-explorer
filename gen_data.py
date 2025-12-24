# gen_data.py
import pandas as pd
import numpy as np
from datetime import datetime, timedelta

def gen_csv(path='traffic.csv', rows=5000):
    rng = np.random.default_rng(42)
    timestamps = [datetime.now() - timedelta(seconds=int(s)) for s in rng.integers(0, 86400, size=rows)]
    src_ips = [f"10.0.{i//256}.{i%256}" for i in rng.integers(1, 80, size=rows)]
    dst_ips = [f"192.168.{i//256}.{i%256}" for i in rng.integers(1, 40, size=rows)]
    src_ports = rng.integers(1024, 65535, size=rows)
    dst_ports = rng.choice([80,443,22,53,3306,8080,8888,21,25,3389] + list(rng.integers(10000,10030,20)), size=rows)
    protocols = rng.choice(['TCP','UDP','ICMP','HTTP'], size=rows, p=[0.6,0.25,0.05,0.10])
    bytes_ = rng.integers(40, 15000, size=rows)
    packets = np.maximum(1, (bytes_ // rng.integers(200,1400, size=rows)).astype(int))

    df = pd.DataFrame({
        'timestamp': timestamps,
        'src_ip': src_ips,
        'dst_ip': dst_ips,
        'src_port': src_ports,
        'dst_port': dst_ports,
        'protocol': protocols,
        'bytes': bytes_,
        'packets': packets
    })

    # Add a clear synthetic attacker to test anomaly/alerts
    attacker_idx = rng.choice(df.index, size=200, replace=False)
    df.loc[attacker_idx, 'src_ip'] = '203.0.113.55'
    df.loc[attacker_idx, 'bytes'] *= 8

    df.to_csv(path, index=False)
    print(f"Generated {len(df)} rows -> {path}")

if __name__ == "__main__":
    gen_csv()
