from scanner import analyze_url, analyze_message


def display_url_report(result):
    print("\n" + "=" * 50)
    print("PHISHGUARD URL SECURITY REPORT")
    print("=" * 50)
    print(f"URL           : {result['url']}")
    print(f"Domain        : {result['domain']}")
    print(f"Risk Score    : {result['risk_score']}/100")
    print(f"Verdict       : {result['verdict']}")
    print(f"MITRE ATT&CK  : {result['mitre_attack']}")
    print("-" * 50)
    if result["reasons"]:
        print("Findings:")
        for i, reason in enumerate(result["reasons"], 1):
            print(f"  {i}. {reason}")
    else:
        print("Findings      : No suspicious indicators detected.")
    print("=" * 50 + "\n")


def display_message_report(result):
    print("\n" + "=" * 50)
    print("PHISHGUARD MESSAGE SECURITY REPORT")
    print("=" * 50)
    print(f"URLs Found    : {result['urls_found']}")
    print(f"Risk Score    : {result['risk_score']}/100")
    print(f"Verdict       : {result['verdict']}")
    print(f"MITRE ATT&CK  : {result['mitre_attack']}")
    print("-" * 50)
    if result["reasons"]:
        print("Findings:")
        for i, reason in enumerate(result["reasons"], 1):
            print(f"  {i}. {reason}")
    else:
        print("Findings      : No suspicious indicators detected.")
    print("=" * 50 + "\n")


def main():
    while True:
        print("PhishGuard Menu:")
        print("  1. Scan URL")
        print("  2. Scan Email / SMS Message")
        print("  3. Exit")
        choice = input("Select an option (1/2/3): ").strip()

        if choice == "1":
            url = input("Enter URL to scan: ").strip()
            if url:
                display_url_report(analyze_url(url))
        elif choice == "2":
            message = input("Paste Email/SMS text to scan: ").strip()
            if message:
                display_message_report(analyze_message(message))
        elif choice == "3":
            break
        else:
            print("Invalid option. Please choose 1, 2, or 3.\n")


if __name__ == "__main__":
    main() 