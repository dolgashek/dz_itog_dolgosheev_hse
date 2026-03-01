# Итоговое задание. Запуск: pip install requests pandas matplotlib && python dz_itog_dolgosheev.py

import json
import requests
import pandas as pd
import matplotlib.pyplot as plt

API_KEY = "ed091ccd3f94c966fe8646d13b26c6c5779d39f5739db1782771fddeea0bf83a"
FILE_HASH = "44d88612fea8a8f36de82e1278abb02f"
POROG = 20  # событий с IP больше — подозрительно

# 1. Сбор данных
r = requests.get(f"https://www.virustotal.com/api/v3/files/{FILE_HASH}", headers={"x-apikey": API_KEY})
vt = r.json() if r.status_code == 200 else None

try:
    with open("logs_sample.json", encoding="utf-8") as f:
        logs = json.load(f)
except FileNotFoundError:
    logs = []

# 2. Анализ
vt_threat = False
vt_stats = None
if vt:
    vt_stats = vt["data"]["attributes"]["last_analysis_stats"]
    vt_threat = vt_stats.get("malicious", 0) > 0 or vt_stats.get("suspicious", 0) > 0

if not logs:
    by_ip = pd.DataFrame(columns=["src_ip", "total_events"])
    suspicious = []
else:
    df = pd.DataFrame(logs)
    by_ip = df.groupby("src_ip")["count"].sum().reset_index()
    by_ip.columns = ["src_ip", "total_events"]
    suspicious = by_ip[by_ip["total_events"] > POROG]["src_ip"].tolist()

# 3. Реагирование
if vt_threat and vt_stats:
    print("[УГРОЗА] VirusTotal: вредоносный/подозрительный файл.", vt_stats.get("malicious"), vt_stats.get("suspicious"))
for ip in suspicious:
    print(f"[УГРОЗА] Подозрительный трафик {ip}. Имитация блокировки: {ip}")

# 4. Отчёт
report = {
    "virus_total": {"threat": vt_threat, "stats": vt_stats},
    "logs": {"suspicious_ips": suspicious, "threshold": POROG},
    "top_ips": by_ip.head(10).to_dict(orient="records"),
}
with open("report.json", "w", encoding="utf-8") as f:
    json.dump(report, f, ensure_ascii=False, indent=2)
by_ip.to_csv("report.csv", index=False)
print("Отчёт: report.json, report.csv")

# График
if not by_ip.empty:
    top5 = by_ip.nlargest(5, "total_events")
    plt.bar(top5["src_ip"], top5["total_events"])
    plt.xlabel("IP")
    plt.ylabel("События")
    plt.title("Топ-5 IP по активности")
    plt.xticks(rotation=15)
    plt.tight_layout()
    plt.savefig("report_chart.png")
    plt.close()
    print("График: report_chart.png")
