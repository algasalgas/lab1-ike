import argparse
import hashlib
import hmac
import itertools
import sys

ALPHABET = {
    "a": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "d": "0123456789",
    "l": "abcdefghijklmnopqrstuvwxyz",
    "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
}

NAMES = "Ni Nr g_x g_y Ci Cr SAi IDr".split()
HASH_IN = "g_y g_x Cr Ci SAi IDr".split()


def parse_task(path: str):
    parts = open(path, encoding="utf-8").read().strip().split("*")
    raw = dict(zip(NAMES, (bytes.fromhex(x) for x in parts[:8])))
    target = bytes.fromhex(parts[8])
    algorithm = {16: "md5", 20: "sha1"}[len(target)]
    return raw, target, algorithm


def main() -> None:
    parser = argparse.ArgumentParser(description="Восстановление пароля IKEv1 Aggressive Mode")
    parser.add_argument("-m", "--mask", required=True)
    parser.add_argument("file")
    args = parser.parse_args()

    raw, target, algorithm = parse_task(args.file)
    h = getattr(hashlib, algorithm)

    pools = [ALPHABET[c] for c in args.mask]
    total = 1
    for pool in pools:
        total *= len(pool)

    for idx, combo in enumerate(itertools.product(*pools), 1):
        pwd = "".join(combo)
        skeyid = hmac.new(pwd.encode("utf-8"), raw["Ni"] + raw["Nr"], h).digest()
        buf = b"".join(raw[k] for k in HASH_IN)
        if hmac.new(skeyid, buf, h).digest() == target:
            print(f"НАЙДЕНО: {pwd!r} (проверено {idx})")
            sys.exit(0)
        if idx % 50000 == 0:
            print(f"{idx}/{total} ({100 * idx / total:.1f}%)")

    print("не найден")
    sys.exit(1)


if __name__ == "__main__":
    main()