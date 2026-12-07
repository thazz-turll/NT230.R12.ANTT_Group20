import os
import shutil
import subprocess
import time
from pathlib import Path

# --- Configuration & paths ---
PROJECT_DIR = Path(r"C:\NT230Project")
POC_MARKER_LOG = Path(r"C:\Windows\Temp\poc_marker.txt")
EVTX_OUTPUT = PROJECT_DIR / "sysmon_dataset.evtx"
PROCMON_EXE = PROJECT_DIR / "Procmon64.exe"
PROCMON_LOG = PROJECT_DIR / "procmon_trace.pml"
LOADER_EXE = PROJECT_DIR / "LoaderApp.exe"

TARGET_DLL = PROJECT_DIR / "target.dll"
TARGET_REAL_DLL = PROJECT_DIR / "target_real.dll"

BENIGN_DLL = PROJECT_DIR / "target_benign.dll"
MARKER_V1 = PROJECT_DIR / "target_marker_v1.dll"
MARKER_V2 = PROJECT_DIR / "target_marker_v2.dll"
MARKER_V3 = PROJECT_DIR / "target_marker_v3.dll"

SCENARIOS = ["Benign", "V1", "V2", "V3"]
ITERATIONS_PER_SCENARIO = 30


def run_command(cmd_list):
    """Executes a system command and reports errors if any occur."""
    result = subprocess.run(cmd_list, capture_output=True, text=True, check=False)
    if result.returncode != 0 and result.stderr:
        print(f"[!] Warning ({cmd_list[0]}): {result.stderr.strip()}")
    return result


def clean_staged_dlls():
    """Removes active test DLLs between scenario runs."""
    for dll in (TARGET_DLL, TARGET_REAL_DLL):
        if dll.exists():
            try:
                dll.unlink()
            except PermissionError:
                time.sleep(0.5)
                dll.unlink()


def main():
    os.chdir(PROJECT_DIR)

    # 1. Clear previous outputs
    if POC_MARKER_LOG.exists():
        POC_MARKER_LOG.unlink()
    if EVTX_OUTPUT.exists():
        EVTX_OUTPUT.unlink()

    print("[*] Clearing Sysmon Event Log...")
    run_command(["wevtutil", "cl", "Microsoft-Windows-Sysmon/Operational"])

    # 2. Start Procmon background capture if available
    if PROCMON_EXE.exists():
        print("[*] Starting Procmon background capture...")
        subprocess.Popen(
            [str(PROCMON_EXE), "/Quiet", "/Minimized", "/BackingFile", str(PROCMON_LOG)]
        )
        time.sleep(2)

    # 3. Execute test matrix
    try:
        for scenario in SCENARIOS:
            print(f"\n{'=' * 45}")
            print(f"[>] Running Scenario: {scenario} ({ITERATIONS_PER_SCENARIO} iterations)")
            print(f"{'=' * 45}")

            clean_staged_dlls()

            # Stage files for each scenario
            if scenario == "Benign":
                shutil.copy2(BENIGN_DLL, TARGET_DLL)
            elif scenario == "V1":
                shutil.copy2(MARKER_V1, TARGET_DLL)
            elif scenario == "V2":
                shutil.copy2(MARKER_V2, TARGET_DLL)
                shutil.copy2(BENIGN_DLL, TARGET_REAL_DLL)
            elif scenario == "V3":
                shutil.copy2(MARKER_V3, TARGET_DLL)

            # Repeatedly trigger LoaderApp.exe
            for _ in range(ITERATIONS_PER_SCENARIO):
                subprocess.run([str(LOADER_EXE)], check=True, stdout=subprocess.DEVNULL)
                time.sleep(0.15)

    finally:
        # 4. Stop Procmon
        if PROCMON_EXE.exists():
            print("\n[*] Stopping Procmon...")
            run_command([str(PROCMON_EXE), "/Terminate"])
            time.sleep(2)

        # 5. Export Sysmon logs with overwrite enabled (/ow:true)
        print(f"[*] Exporting Sysmon logs to {EVTX_OUTPUT}...")
        run_command(["wevtutil", "epl", "Microsoft-Windows-Sysmon/Operational", str(EVTX_OUTPUT), "/ow:true"])

        # 6. Final cleanup
        clean_staged_dlls()

    print(f"\n[+] Experiments complete. Log generated at: {EVTX_OUTPUT}")
    if POC_MARKER_LOG.exists():
        print(f"[+] Marker activity logged at: {POC_MARKER_LOG}")


if __name__ == "__main__":
    main()