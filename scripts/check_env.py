#!/usr/bin/env python3
import sys
import shutil
import os
import urllib.request
import urllib.error
import ssl

def check_python_version():
    print("[*] Checking Python version...")
    required = (3, 11, 9)
    current = sys.version_info[:3]
    current_str = ".".join(map(str, current))
    required_str = ".".join(map(str, required))
    
    if current >= required:
        print(f"  [PASS] Python version: {current_str} (Required: >= {required_str})")
        return True
    else:
        print(f"  [FAIL] Python version: {current_str} (Required: >= {required_str})")
        return False

def check_binary(binary_name):
    print(f"[*] Checking for binary: '{binary_name}'...")
    path = shutil.which(binary_name)
    if path:
        print(f"  [PASS] Found '{binary_name}' at: {path}")
        return True
    else:
        print(f"  [FAIL] '{binary_name}' not found in PATH")
        return False

def check_wazuh_reachability():
    print("[*] Checking Wazuh API reachability...")
    wazuh_url = os.environ.get("WAZUH_API_URL")
    if not wazuh_url:
        print("  [FAIL] WAZUH_API_URL environment variable is not set")
        return False
    
    # Allow self-signed certificates for Wazuh API
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    
    try:
        # Wazuh defaults to https://<host>:55000/
        req = urllib.request.Request(
            wazuh_url.rstrip("/") + "/",
            method="GET"
        )
        with urllib.request.urlopen(req, context=ctx, timeout=5) as response:
            status = response.status
            print(f"  [PASS] Reachable. Status code: {status}")
            return True
    except urllib.error.HTTPError as e:
        # Even if it returns 401 Unauthorized or other HTTP error, it is reachable
        print(f"  [PASS] Reachable. Wazuh responded with status code: {e.code}")
        return True
    except Exception as e:
        print(f"  [FAIL] Wazuh API is unreachable. Error: {e}")
        return False

def main():
    print("=" * 60)
    print("Heimdall-CLI Environment Validator")
    print("=" * 60)
    
    # Try to load .env file if it exists (using simple parser to avoid dependency on python-dotenv)
    if os.path.exists(".env"):
        print("[*] Loading .env file...")
        with open(".env", "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ[k.strip()] = v.strip()
    else:
        print("[!] No .env file found. Using default environment variables.")

    success = True
    
    success &= check_python_version()
    print()
    
    success &= check_binary("ollama")
    success &= check_binary("volatility3")
    print()
    
    success &= check_wazuh_reachability()
    print()
    
    print("=" * 60)
    if success:
        print("RESULT: ENVIRONMENT CHECK PASSED")
        sys.exit(0)
    else:
        print("RESULT: ENVIRONMENT CHECK FAILED (Fix the failures above)")
        sys.exit(1)

if __name__ == "__main__":
    main()
