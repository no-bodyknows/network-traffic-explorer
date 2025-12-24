import requests

url = "http://127.0.0.1:8000/upload"   # your FastAPI endpoint

with open("traffic.csv", "rb") as f:
    files = {"file": ("traffic.csv", f, "text/csv")}
    response = requests.post(url, files=files)

print("Status Code:", response.status_code)
print("Response Text:", response.text)
