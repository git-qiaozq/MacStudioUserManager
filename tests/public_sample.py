"""Build a throwaway SSH public-key wire sample. No private key is generated."""
import base64
import os


def public_sample():
    def field(data):
        return len(data).to_bytes(4, "big") + data
    return "ssh-ed25519 " + base64.b64encode(field(b"ssh-ed25519") + field(os.urandom(32))).decode()


if __name__ == "__main__":
    print(public_sample())
