"""
NetSage AI Launcher
Automated Network Diagnostic Platform
"""

import sys
import subprocess
from pathlib import Path

def main():
    root_dir = Path(__file__).resolve().parent
    app_path = root_dir / "src" / "app.py"

    if not app_path.exists():
        print(f"Error: Application entrypoint not found at {app_path}")
        sys.exit(1)

    print("=" * 60)
    print("  NetSage AI — Automated Network Diagnostic Platform")
    print("=" * 60)
    print(f"Launching Streamlit NOC Dashboard from {app_path} ...")
    print("Press Ctrl+C to stop the server.\n")

    cmd = [sys.executable, "-m", "streamlit", "run", str(app_path)]
    try:
        subprocess.run(cmd, check=True)
    except KeyboardInterrupt:
        print("\nNetSage AI server stopped by user.")
    except Exception as e:
        print(f"\nFailed to launch Streamlit: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
