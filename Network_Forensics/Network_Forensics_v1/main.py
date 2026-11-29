
import subprocess
import sys
from pathlib import Path


def main():

    project_directory = Path(__file__).resolve().parent

    app_path = project_directory / "interface" / "app.py"

    if not app_path.exists():

        print("ERROR: Application file not found.")
        return

    print("=" * 50)
    print(" NETWORK FORENSICS AND AUTOMATED")
    print(" INCIDENT INVESTIGATION")
    print("=" * 50)

    print("\nStarting Network Forensics Application...\n")

    command = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path)
    ]

    try:

        subprocess.run(
            command,
            cwd=str(project_directory)
        )

    except KeyboardInterrupt:

        print("\nApplication stopped.")

    except Exception as error:

        print(f"\nApplication error: {error}")


if __name__ == "__main__":
    main()
