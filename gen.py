import argparse
import hashlib
import hmac

FIXED = {
    "Ni": "55eba8025a4de4cdd8dca07300bae6d75ba462eae63dc090dcaee66631f6e0ba",
    "Nr": "98ee50b00f35e1346dda8e8ae742a9f4b3dc1e5ec242237884c35a7574466168",
    "g_x": "de40799e1a91ef9cbab071e3976dbbc67121f2b3df60675f6d20cc970be18c23f68c43631e9d77f255ce"
           "90b2ae57ad3f07110e3c47bb8c3e2d142134999cb41175cf9a8d176ef4351645e1f615b204c29c34"
           "d3a813fc4fa94498f33f664027ac1e7d96cadca141ad6e8968d83b86918ddbe66ec9329480e476c7"
           "51e974e8f36f",
    "g_y": "0f96edb340645cc37ccd603632271cc393bcd1a749efa40daa0a2ca4a"
           "fe98293a3a06658234bafdb91e2a525f62ceb44c8c9ab415ad9be334ac6978cb9457b7a0da2ee756"
           "34541c43255bcbe3bae6d25401a7d430209f8736574611169305fe27ae1f78884f88564202159c52"
           "1a59042a8272d63823d2f323a18e8f625a857ec",
    "Ci": "e7efb785d6d70a87aed6d592f3441a55",
    "Cr": "86f68e149cd35091f1dc098d3ad9abfe",
    "SAi": "940f147229b7c3c7e21ae7ed9501d64f",
    "IDr": "2693642aaa74e173d46de3f3965ee1d3",
}

ORDER = "Ni Nr g_x g_y Ci Cr SAi IDr".split()
HASH_IN = "g_y g_x Cr Ci SAi IDr".split()


def build_task(password: str, algorithm: str) -> str:
    h = getattr(hashlib, algorithm)
    raw = {k: bytes.fromhex(v) for k, v in FIXED.items()}

    skeyid = hmac.new(password.encode("utf-8"), raw["Ni"] + raw["Nr"], h).digest()
    buf = b"".join(raw[k] for k in HASH_IN)
    digest = hmac.new(skeyid, buf, h).hexdigest()

    return "*".join([FIXED[k] for k in ORDER] + [digest])


def main() -> None:
    parser = argparse.ArgumentParser(description="Генератор задания IKEv1 Aggressive Mode")
    parser.add_argument("-m", "--mode", choices=("md5", "sha1"), required=True)
    parser.add_argument("-p", "--password", required=True)
    parser.add_argument("-o", "--output", default="test_file.txt")
    args = parser.parse_args()

    line = build_task(args.password, args.mode)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(line + "\n")

    print(line)


if __name__ == "__main__":
    main()