# Network Traffic Explorer 

A backend-focused Network Traffic Explorer built using **FastAPI** that ingests
network traffic datasets (CSV / NetFlow-style), analyzes traffic patterns, and
generates visual insights.

## 🔧 Tech Stack
- Python 3.11
- FastAPI
- Pandas & NumPy
- Matplotlib
- Uvicorn

## Features
- Upload network traffic CSV files
- Compute traffic statistics (bytes, packets, IP-level aggregation)
- Visualize traffic trends using server-side plots
- CORS-enabled API for frontend integration

## Project Structure
.
├── app.py
├── requirements.txt
├── README.md
└── .gitignore