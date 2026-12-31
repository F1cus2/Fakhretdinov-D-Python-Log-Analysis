import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

rules = {
    4625: "Неудачный вход",
    4648: "Явное указание учётных данных",
    4672: "Особые привилегии при входе",
    4673: "Вызов привилегированной службы",
    4674: "Операция с привилегированным объектом",
    4670: "Изменение прав на объект",
    4703: "Изменение привилегий токена",
    4799: "Запрос состава локальной группы",
    4616: "Изменение системного времени",
    1102: "Очистка журнала аудита",
}

win = pd.read_csv("win_input.csv.gz").rename(columns={
    "EventCode": "EventID", "ComputerName": "host", "_time": "time_utc"})
# В выбранном фрагменте время Windows указано в MDT (UTC-6).
win["time_utc"] = pd.to_datetime(win.time_utc.str.replace(" MDT", " -0600", regex=False),
                                 format="%Y-%m-%d %H:%M:%S.%f %z", utc=True, errors="coerce")
win["EventID"] = pd.to_numeric(win.EventID, errors="coerce").astype("Int64")
win["host"] = win.host.str.strip().str.lower()
win = win.dropna(subset=["time_utc", "EventID", "host"])
win["reason"] = win.EventID.map(rules)
selected = win.dropna(subset=["reason"])
selected.to_csv("windows_review.csv", index=False)

dns = pd.read_csv("dns_input.csv.gz").rename(columns={
    "timestamp": "time_utc", "name{}": "name", "reply_code{}": "rcode"})
dns["time_utc"] = pd.to_datetime(dns.time_utc, utc=True, errors="coerce", format="ISO8601")
dns["rcode"] = dns.rcode.str.strip().str.upper()
dns["name"] = dns.name.str.strip().str.lower().str.rstrip(".")
dns = dns.dropna(subset=["time_utc", "src_ip"])
nx = dns.rcode.eq("NXDOMAIN")
dns["nx_count"] = dns.src_ip.map(dns.loc[nx, "src_ip"].value_counts()).fillna(0).astype(int)
# Одно событие попадает только в одну категорию.
dns.loc[nx & dns.nx_count.ge(30), "reason"] = "NXDOMAIN"
deep = dns.name.str.count(r"\.").ge(6) & ~dns.name.str.endswith(".arpa", na=False)
dns.loc[deep & ~nx, "reason"] = "Длинная цепочка поддоменов"
review = dns.dropna(subset=["reason"]).copy()
review.to_csv("dns_review.csv", index=False)

windows_counts = selected.EventID.value_counts()
windows_counts.index = ["Windows " + str(i) + " · " + rules[i] for i in windows_counts.index]
groups = ("DNS NXDOMAIN · " + review.src_ip).where(
    review.reason.eq("NXDOMAIN"), "DNS · " + review.name)
top = pd.concat([windows_counts, groups.value_counts()]).nlargest(10)
top.rename_axis("event").to_csv("top10.csv", header=["count"])
print(len(win), len(dns), len(selected), len(review))
print(top)
print(review.reason.value_counts())
print(review.loc[review.reason.ne("NXDOMAIN"), "name"].value_counts().head())
print(review.loc[review.reason.eq("NXDOMAIN"), "name"].value_counts().head())

sns.set_theme(style="whitegrid")
fig, ax = plt.subplots(figsize=(12, 5.8), layout="constrained")
colors = ["#225888" if s.startswith("Windows") else "#097963" for s in top.index]
bars = ax.barh(top.index, top.values, color=colors, height=0.68)
ax.invert_yaxis()
ax.set_xscale("log")
ax.set_xlim(1, top.max() * 2.8)
ax.set_xticks([1, 10, 100, 1000, 10000], ["1", "10", "100", "1 000", "10 000"])
ax.bar_label(bars, padding=5, fontsize=10)
ax.set_title("BOTS v1. Десять самых частых групп событий для проверки", pad=15)
ax.set_xlabel("Количество записей (логарифмическая шкала)")
ax.yaxis.grid(False)
sns.despine(left=True)
fig.savefig("top10.png", dpi=150)
