import argparse
from auth_store import initialize
from reset_service import issue_reset

def main():
    parser = argparse.ArgumentParser(
        description="RASD Password Recovery"
    )
    parser.add_argument("username")
    args = parser.parse_args()

    initialize()
    code = issue_reset(args.username)

    if code is None:
        raise SystemExit("No active account found")

    print("RASD Recovery Code:", code)
    print("Expires in 15 minutes.")
    print("Keep this code confidential.")

if __name__ == "__main__":
    main()
