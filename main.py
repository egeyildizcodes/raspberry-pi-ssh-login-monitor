import re
import json
from collections import Counter, defaultdict
from datetime import datetime

LOG_FILE_DEFAULT = "sample_auth.log"
REPORT_FILE = "report.json"

FAILED_PATTERNS = [
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    r"authentication failure.*rhost=(?P<ip>\d+\.\d+\.\d+\.\d+).*user=(?P<user>\S+)",
]

SUCCESS_PATTERNS = [
    r"Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    r"Accepted publickey for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
]

INVALID_USER_PATTERNS = [
    r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
]

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}


def parse_timestamp(line):
    parts = line.split()
    if len(parts) < 3:
        return None

    try:
        month = MONTHS.get(parts[0], 1)
        day = int(parts[1])
        time_part = parts[2]
        current_year = datetime.now().year
        timestamp = datetime.strptime(
            f"{current_year}-{month:02d}-{day:02d} {time_part}",
            "%Y-%m-%d %H:%M:%S"
        )
        return timestamp.isoformat()
    except Exception:
        return None


def extract_event(line, patterns, event_type):
    for pattern in patterns:
        match = re.search(pattern, line)
        if match:
            data = match.groupdict()
            return {
                "type": event_type,
                "ip": data.get("ip", "unknown"),
                "user": data.get("user", "unknown"),
                "timestamp": parse_timestamp(line),
                "raw": line.strip()
            }
    return None


def analyze_log_file(log_path):
    failed_events = []
    success_events = []
    invalid_user_events = []
    all_events = []

    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as file:
            for line in file:
                line = line.rstrip()

                event = extract_event(line, FAILED_PATTERNS, "failed_login")
                if event:
                    failed_events.append(event)
                    all_events.append(event)
                    continue

                event = extract_event(line, SUCCESS_PATTERNS, "successful_login")
                if event:
                    success_events.append(event)
                    all_events.append(event)
                    continue

                event = extract_event(line, INVALID_USER_PATTERNS, "invalid_user")
                if event:
                    invalid_user_events.append(event)
                    all_events.append(event)
                    continue

    except FileNotFoundError:
        print(f"[HATA] Log dosyasi bulunamadi: {log_path}")
        return None

    report = build_report(failed_events, success_events, invalid_user_events, all_events)
    return report


def build_report(failed_events, success_events, invalid_user_events, all_events):
    failed_ip_counter = Counter(event["ip"] for event in failed_events)
    success_ip_counter = Counter(event["ip"] for event in success_events)
    invalid_user_counter = Counter(event["user"] for event in invalid_user_events)

    failed_user_counter = Counter(event["user"] for event in failed_events)
    success_user_counter = Counter(event["user"] for event in success_events)

    suspicious_ips = []
    for ip, count in failed_ip_counter.items():
        if count >= 3:
            suspicious_ips.append({
                "ip": ip,
                "failed_attempts": count,
                "reason": "3 veya daha fazla basarisiz deneme"
            })

    ip_timeline = defaultdict(list)
    for event in all_events:
        ip_timeline[event["ip"]].append({
            "type": event["type"],
            "user": event["user"],
            "timestamp": event["timestamp"],
            "raw": event["raw"]
        })

    report = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "total_failed_logins": len(failed_events),
            "total_successful_logins": len(success_events),
            "total_invalid_user_attempts": len(invalid_user_events),
            "unique_failed_ips": len(failed_ip_counter),
            "unique_success_ips": len(success_ip_counter)
        },
        "top_failed_ips": failed_ip_counter.most_common(10),
        "top_success_ips": success_ip_counter.most_common(10),
        "most_targeted_usernames": failed_user_counter.most_common(10),
        "successful_usernames": success_user_counter.most_common(10),
        "invalid_usernames": invalid_user_counter.most_common(10),
        "suspicious_ips": suspicious_ips,
        "events": all_events,
        "ip_timeline": dict(ip_timeline)
    }

    return report


def save_report(report, output_path=REPORT_FILE):
    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)
    print(f"[OK] Rapor kaydedildi: {output_path}")


def print_summary(report):
    print("\n=== Raspberry Pi SSH Login Monitor ===")
    print(f"Rapor Zamani: {report['generated_at']}")
    print("\n--- Ozet ---")
    print(f"Basarisiz giris sayisi: {report['summary']['total_failed_logins']}")
    print(f"Basarili giris sayisi: {report['summary']['total_successful_logins']}")
    print(f"Gecersiz kullanici denemesi: {report['summary']['total_invalid_user_attempts']}")
    print(f"Basarisiz deneme yapan benzersiz IP: {report['summary']['unique_failed_ips']}")
    print(f"Basarili giris yapan benzersiz IP: {report['summary']['unique_success_ips']}")

    print("\n--- En Cok Basarisiz Deneme Yapan IP'ler ---")
    if report["top_failed_ips"]:
        for ip, count in report["top_failed_ips"]:
            print(f"{ip} -> {count} deneme")
    else:
        print("Kayit yok")

    print("\n--- En Cok Hedeflenen Kullanici Adlari ---")
    if report["most_targeted_usernames"]:
        for user, count in report["most_targeted_usernames"]:
            print(f"{user} -> {count} deneme")
    else:
        print("Kayit yok")

    print("\n--- Supheli IP'ler ---")
    if report["suspicious_ips"]:
        for item in report["suspicious_ips"]:
            print(f"{item['ip']} -> {item['failed_attempts']} basarisiz deneme")
    else:
        print("Supheli IP bulunamadi")


def print_detailed_menu():
    print("\n--- Menu ---")
    print("1. Ozet goster")
    print("2. Tum olaylari listele")
    print("3. Supheli IP'leri goster")
    print("4. IP zaman cizelgesini goster")
    print("5. JSON raporu kaydet")
    print("6. Cikis")


def print_all_events(report):
    print("\n--- Tum Olaylar ---")
    if not report["events"]:
        print("Olay bulunamadi")
        return

    for index, event in enumerate(report["events"], start=1):
        print(
            f"{index}. [{event['type']}] "
            f"IP={event['ip']} USER={event['user']} TIME={event['timestamp']}"
        )
        print(f"   RAW: {event['raw']}")


def print_suspicious_ips(report):
    print("\n--- Supheli IP Listesi ---")
    if not report["suspicious_ips"]:
        print("Supheli IP bulunamadi")
        return

    for item in report["suspicious_ips"]:
        print(
            f"IP: {item['ip']} | "
            f"Basarisiz Deneme: {item['failed_attempts']} | "
            f"Neden: {item['reason']}"
        )


def print_ip_timeline(report):
    ip = input("Detayini gormek istedigin IP: ").strip()

    timeline = report["ip_timeline"].get(ip)
    if not timeline:
        print("Bu IP icin kayit bulunamadi")
        return

    print(f"\n--- {ip} icin Olay Gecmisi ---")
    for item in timeline:
        print(
            f"[{item['type']}] USER={item['user']} "
            f"TIME={item['timestamp']}"
        )
        print(f"RAW: {item['raw']}")


def main():
    print("=== Raspberry Pi SSH Login Monitor ===")
    log_path = input(f"Log dosya yolu gir (bos birakirsan {LOG_FILE_DEFAULT} kullanilir): ").strip()

    if not log_path:
        log_path = LOG_FILE_DEFAULT

    report = analyze_log_file(log_path)
    if report is None:
        return

    while True:
        print_detailed_menu()
        choice = input("Secim: ").strip()

        if choice == "1":
            print_summary(report)
        elif choice == "2":
            print_all_events(report)
        elif choice == "3":
            print_suspicious_ips(report)
        elif choice == "4":
            print_ip_timeline(report)
        elif choice == "5":
            save_report(report)
        elif choice == "6":
            print("Cikis yapiliyor...")
            break
        else:
            print("Gecersiz secim")


if __name__ == "__main__":
    main()