from fastapi import FastAPI, File, UploadFile, HTTPException, Query
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware   
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")     
import matplotlib.pyplot as plt
from io import BytesIO
from datetime import datetime
import uvicorn



app = FastAPI(title="Network Traffic Explorer API")





origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# In-memory store for uploaded dataset(s). Simple single dataset support.
DATASTORE = {
    "df": None,            # pandas.DataFrame
    "last_upload": None    # timestamp
}


def ensure_df():
    if DATASTORE["df"] is None:
        raise HTTPException(status_code=400, detail="No dataset loaded. POST /upload with a CSV first.")


def normalize_df(df: pd.DataFrame) -> pd.DataFrame:
    # Ensure expected columns exist (basic normalization).
    expected = ['timestamp','src_ip','dst_ip','src_port','dst_port','protocol','bytes','packets']
    # Lower-case columns
    df.columns = [c.strip() for c in df.columns]
    # Try common variations
    rename_map = {}
    for col in df.columns:
        l = col.lower()
        if l in ['time','ts','timestamp']:
            rename_map[col] = 'timestamp'
        elif l in ['src','src_ip','source_ip','s_ip']:
            rename_map[col] = 'src_ip'
        elif l in ['dst','dst_ip','dest_ip','d_ip','destination_ip']:
            rename_map[col] = 'dst_ip'
        elif l in ['src_port','sport','source_port']:
            rename_map[col] = 'src_port'
        elif l in ['dst_port','dport','dest_port']:
            rename_map[col] = 'dst_port'
        elif l in ['protocol','proto']:
            rename_map[col] = 'protocol'
        elif l in ['bytes','size','length']:
            rename_map[col] = 'bytes'
        elif l in ['packets','pkts','pkt']:
            rename_map[col] = 'packets'
    df = df.rename(columns=rename_map)
    # Required minimal fields
    if 'timestamp' not in df.columns or 'src_ip' not in df.columns or 'bytes' not in df.columns:
        raise HTTPException(status_code=400, detail=f"CSV must contain at least 'timestamp','src_ip','bytes' (found: {list(df.columns)})")
    # Parse timestamp
    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    if df['timestamp'].isna().all():
        raise HTTPException(status_code=400, detail="Could not parse any timestamps. Ensure timestamp column exists and is parseable.")
    # Fill missing optional columns
    for c in ['dst_ip','src_port','dst_port','protocol','packets']:
        if c not in df.columns:
            df[c] = np.nan
    df['bytes'] = pd.to_numeric(df['bytes'], errors='coerce').fillna(0).astype(int)
    df['packets'] = pd.to_numeric(df['packets'], errors='coerce').fillna(0).astype(int)
    # Add time buckets
    df['minute'] = df['timestamp'].dt.floor('T')
    df['hour'] = df['timestamp'].dt.floor('H')
    return df


@app.post("/upload")
async def upload_csv(file: UploadFile = File(...)):
    """
    Upload a traffic CSV. Replaces any previously loaded dataset.
    """
    if not file.filename.lower().endswith(('.csv', '.txt')):
        raise HTTPException(status_code=400, detail="Please upload a CSV file.")
    content = await file.read()
    try:
        df = pd.read_csv(BytesIO(content))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV: {e}")
    df = normalize_df(df)
    DATASTORE['df'] = df
    DATASTORE['last_upload'] = datetime.utcnow()
    return {"detail": "File uploaded and parsed", "rows": len(df), "last_upload": DATASTORE['last_upload'].isoformat()}


@app.get("/top-talkers")
def top_talkers(n: int = Query(10, ge=1, le=100)):
    """
    Return top N source IPs by total bytes and by packets.
    """
    ensure_df()
    df = DATASTORE['df']
    bytes_series = df.groupby('src_ip')['bytes'].sum().sort_values(ascending=False).head(n)
    packets_series = df.groupby('src_ip')['packets'].sum().sort_values(ascending=False).head(n)
    return {
        "top_by_bytes": bytes_series.reset_index().to_dict(orient='records'),
        "top_by_packets": packets_series.reset_index().to_dict(orient='records')
    }


@app.get("/protocol-distribution")
def protocol_distribution():
    ensure_df()
    df = DATASTORE['df']
    counts = df['protocol'].fillna('UNKNOWN').value_counts()
    return {"protocols": counts.reset_index().rename(columns={'index':'protocol', 'protocol':'count'}).to_dict(orient='records')}


@app.get("/timeseries/bytes.png")
def bytes_timeseries_png(rolling_window: int = Query(10, ge=1)):
    """
    Return a PNG plot: bytes per minute with rolling mean.
    """
    ensure_df()
    df = DATASTORE['df']
    bytes_per_min = df.groupby('minute')['bytes'].sum().sort_index()
    rolling = bytes_per_min.rolling(window=rolling_window, min_periods=1).mean()

    fig, ax = plt.subplots(figsize=(10,4))
    ax.plot(bytes_per_min.index, bytes_per_min.values, label='bytes/minute', alpha=0.6)
    ax.plot(rolling.index, rolling.values, label=f'rolling mean ({rolling_window})', linewidth=2)
    ax.set_title('Bytes per minute')
    ax.set_xlabel('Time'); ax.set_ylabel('Bytes')
    ax.legend(); fig.tight_layout()

    buf = BytesIO()
    fig.savefig(buf, format='png', dpi=120)
    plt.close(fig)
    buf.seek(0)
    return StreamingResponse(buf, media_type="image/png")


@app.get("/heatmap/top-src-protocol.png")
def heatmap_top_src_protocol_png(n: int = Query(20, ge=5, le=200)):
    """
    Heatmap (PNG) of top N source IPs vs protocol bytes fraction.
    """
    ensure_df()
    df = DATASTORE['df']
    top_srcs = df.groupby('src_ip')['bytes'].sum().sort_values(ascending=False).head(n).index.tolist()
    heat = df[df['src_ip'].isin(top_srcs)].pivot_table(index='src_ip', columns='protocol', values='bytes', aggfunc='sum', fill_value=0)
    heat_norm = heat.div(heat.sum(axis=1).replace(0,1), axis=0)  # fraction rows
    fig, ax = plt.subplots(figsize=(8, max(4, 0.25 * len(heat_norm))))
    im = ax.imshow(heat_norm.values, aspect='auto')
    ax.set_yticks(range(len(heat_norm.index))); ax.set_yticklabels(heat_norm.index)
    ax.set_xticks(range(len(heat_norm.columns))); ax.set_xticklabels(heat_norm.columns, rotation=45)
    ax.set_title('Top source IPs: protocol fraction heatmap')
    fig.colorbar(im, ax=ax, label='fraction of bytes')
    fig.tight_layout()
    buf = BytesIO(); fig.savefig(buf, format='png', dpi=120); plt.close(fig); buf.seek(0)
    return StreamingResponse(buf, media_type="image/png")


@app.get("/anomalies/zscore")
def anomalies_zscore(threshold: float = Query(3.0, ge=0.1)):
    """
    Return anomalous minutes by z-score on bytes per minute (abs(z) > threshold).
    """
    ensure_df()
    df = DATASTORE['df']
    bytes_per_min = df.groupby('minute')['bytes'].sum().sort_index()
    ts = bytes_per_min.reset_index().rename(columns={'minute':'time','bytes':'bytes'})
    ts['z'] = (ts['bytes'] - ts['bytes'].mean()) / (ts['bytes'].std() if ts['bytes'].std() != 0 else 1.0)
    anoms = ts[np.abs(ts['z']) > threshold]
    return {"threshold": threshold, "anomalies_count": len(anoms), "anomalies": anoms.to_dict(orient='records')}


@app.get("/alerts/portscan")
def alerts_portscan(window_minutes: int = Query(5, ge=1, le=60), distinct_ports: int = Query(20, ge=1, le=1000)):
    """
    Rule-based port-scan detector: in window of W minutes, detect src_ip contacting > K distinct dst_ports.
    """
    ensure_df()
    df = DATASTORE['df'].set_index('timestamp')
    freq = f"{window_minutes}T"
    grouped = df.groupby(pd.Grouper(freq=freq))
    alerts = []
    for window_time, group in grouped:
        if group.empty:
            continue
        counts = group.groupby('src_ip')['dst_port'].nunique()
        offenders = counts[counts > distinct_ports]
        for ip, cnt in offenders.items():
            alerts.append({'time': window_time.isoformat(), 'src_ip': ip, 'distinct_dst_ports': int(cnt)})
    return {"window_minutes": window_minutes, "threshold_ports": distinct_ports, "alerts_count": len(alerts), "alerts": alerts}


@app.get("/download/summary")
def download_summary():
    """
    Return a JSON summary combining top-talkers, protocol distribution and anomaly count.
    """
    ensure_df()
    df = DATASTORE['df']
    top = df.groupby('src_ip')['bytes'].sum().sort_values(ascending=False).head(15).reset_index().to_dict(orient='records')
    proto = df['protocol'].fillna('UNKNOWN').value_counts().reset_index().rename(columns={'index':'protocol', 'protocol':'count'}).to_dict(orient='records')
    bytes_per_min = df.groupby('minute')['bytes'].sum().sort_index()
    ts = bytes_per_min.reset_index().rename(columns={'minute':'time','bytes':'bytes'})
    ts['z'] = (ts['bytes'] - ts['bytes'].mean()) / (ts['bytes'].std() if ts['bytes'].std() != 0 else 1.0)
    anoms = ts[np.abs(ts['z']) > 3.0]
    return {
        "top_by_bytes": top,
        "protocols": proto,
        "zscore_anomaly_count": len(anoms),
        "rows": len(df),
        "last_upload": DATASTORE['last_upload'].isoformat() if DATASTORE['last_upload'] else None
    }


# If you want to run directly via `python app.py`
if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
