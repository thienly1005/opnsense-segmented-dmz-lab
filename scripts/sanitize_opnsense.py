import sys
import xml.etree.ElementTree as ET
from collections import Counter

REDACT_TAGS = {
    "password", "bcrypt-hash", "md5-hash", "nt-hash", "sha512-hash",
    "prv", "crt", "privkey", "privatekey", "key", "passphrase",
    "secret", "secretkey", "apikey", "apisecret", "presharedkey",
    "psk", "pre-shared-key", "otp_seed", "authorizedkeys",
    "community", "radius_secret", "token", "email",
}


def sanitize(src_path: str, dst_path: str) -> None:
    tree = ET.parse(src_path)
    root = tree.getroot()
    counts: Counter[str] = Counter()

    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if tag in REDACT_TAGS and elem.text and elem.text.strip():
            elem.text = "[REDACTED]"
            counts[tag] += 1

    ET.indent(tree, space="  ")
    tree.write(dst_path, encoding="utf-8", xml_declaration=True)

    total = sum(counts.values())
    print(f"Saved: {dst_path}")
    print(f"Total redacted fields: {total}")
    for tag, count in sorted(counts.items()):
        print(f"  - {tag}: {count}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python sanitize_opnsense.py <input.xml> <output.xml>")
        sys.exit(1)
    sanitize(sys.argv[1], sys.argv[2])