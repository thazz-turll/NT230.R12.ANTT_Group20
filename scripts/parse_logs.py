import csv
import re
from pathlib import Path
import xml.etree.ElementTree as ET

# Ground truth hashes
HASH_MAP = {
    "7DA0A02C03738640EE64E9FAAE2E4709F5FF1F0D25CB6D833F7946D32E07E042": ("Benign", 0),
    "0C2BBD92BD8992CD3611E03F9364784B2909981B30696402A56C01A3C9A892F4": ("Variant_1", 1),
    "98109C65E02B5C6EAE5A35928AB75D6FAD99DD1CFF282F529EC3CD219DDE60C5": ("Variant_2", 1),
    "1E0BE37F576CA8522EA5AF95333A6DE895ABA02843B48D2CE0445CB159475870": ("Variant_3", 1),
}
BENIGN_HASH = "7DA0A02C03738640EE64E9FAAE2E4709F5FF1F0D25CB6D833F7946D32E07E042"

INPUT_XML = Path(r"C:\NT230Project\sysmon_events.xml")
OUTPUT_CSV = Path(r"C:\NT230Project\dll_sideloading_dataset.csv")

SYSTEM_PATHS = (r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows\winsxs")


def read_xml_text(file_path):
    """Handles UTF-16, UTF-8 BOM, and standard encoding transparently."""
    raw = file_path.read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw.decode("utf-8-sig", errors="replace")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")

    # Strip XML version declarations
    text = re.sub(r"<\?xml[^>]*\?>", "", text).strip("\x00\ufeff \r\n\t")
    return text


def extract_sha256(hashes_field):
    if not hashes_field:
        return ""
    match = re.search(r"SHA256=([A-Fa-f0-9]{64})", hashes_field)
    return match.group(1).upper() if match else ""


def parse_sysmon_xml(xml_path):
    print("[*] Reading XML log data...")
    clean_text = read_xml_text(xml_path)

    wrapped_xml = f"<Events>{clean_text}</Events>"
    root = ET.fromstring(wrapped_xml)

    # In-memory namespace stripper: removes any '{uri}' prefix from all XML tags
    for elem in root.iter():
        if "}" in elem.tag:
            elem.tag = elem.tag.split("}", 1)[1]

    records = []
    for event in root.findall("Event"):
        event_id = event.findtext("System/EventID", default="").strip()
        if event_id != "7":
            continue

        # Extract EventData key-value pairs
        event_data = {}
        for data in event.findall("EventData/Data"):
            name = data.get("Name")
            val = data.text or ""
            if name:
                event_data[name] = val.strip()

        image = event_data.get("Image", "")
        image_loaded = event_data.get("ImageLoaded", "")

        # Target only LoaderApp module loading events
        if not image.lower().endswith("loaderapp.exe"):
            continue

        sha256 = extract_sha256(event_data.get("Hashes", ""))
        signed = event_data.get("Signed", "").lower()
        sig_status = event_data.get("SignatureStatus", "").lower()

        dll_name = Path(image_loaded).name.lower()
        loaded_dir = str(Path(image_loaded).parent).lower()

        # --- Feature Engineering ---
        # 1. is_signed: 1 if verified valid, else 0
        is_signed = 1 if (signed == "true" and sig_status == "valid") else 0

        # 2. load_path_abnormal: 1 if outside trusted Windows System directories
        is_system_path = any(loaded_dir.startswith(p) for p in SYSTEM_PATHS)
        load_path_abnormal = 0 if is_system_path else 1

        # 3. hash_mismatch: 1 if target.dll does not match known benign hash
        if dll_name == "target.dll":
            hash_mismatch = 1 if sha256 != BENIGN_HASH else 0
        else:
            hash_mismatch = 0

        # 4. is_proxy_load: captures Variant 2 proxy chain
        is_proxy_load = 1 if dll_name == "target_real.dll" else 0

        # 5. Ground truth labels
        if dll_name == "target_real.dll":
            scenario, label = "Variant_2", 1
        elif sha256 in HASH_MAP:
            scenario, label = HASH_MAP[sha256]
        elif is_system_path:
            scenario, label = "OS_Dependency", 0
        else:
            scenario, label = "ThirdParty_Dependency", 0

        record = {
            "UtcTime": event_data.get("UtcTime", ""),
            "ProcessId": event_data.get("ProcessId", ""),
            "Image": image,
            "ImageLoaded": image_loaded,
            "DllName": dll_name,
            "Sha256": sha256,
            "Signed": signed,
            "SignatureStatus": sig_status,
            "Company": event_data.get("Company", ""),
            "OriginalFileName": event_data.get("OriginalFileName", ""),
            "is_signed": is_signed,
            "load_path_abnormal": load_path_abnormal,
            "hash_mismatch": hash_mismatch,
            "is_proxy_load": is_proxy_load,
            "scenario": scenario,
            "label": label,
        }
        records.append(record)

    return records


def main():
    if not INPUT_XML.exists():
        print(f"[-] Error: {INPUT_XML} not found.")
        return

    records = parse_sysmon_xml(INPUT_XML)
    print(f"[*] Successfully parsed {len(records)} Event ID 7 records for LoaderApp.exe.")

    if not records:
        print("[!] No records matched.")
        return

    fieldnames = list(records[0].keys())
    with open(OUTPUT_CSV, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    print(f"[+] Labeled dataset exported: {OUTPUT_CSV}")


if __name__ == "__main__":
    main()