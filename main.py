import re

# Simulating the flawed "denylist" approach used in MCP Git Server vulnerabilities.
# Attackers repeatedly bypassed filters by using alternative path representations,
# URL encoding, or relative traversal techniques.

DENYLIST = ["../", "/etc/passwd", "..\\", "file://"]

def insecure_input_filter(user_input: str) -> bool:
    """Flawed denylist validation (Round 1-4 vulnerability pattern)."""
    for bad_pattern in DENYLIST:
        if bad_pattern in user_input:
            print(f"[BLOCKED] Caught forbidden pattern: '{bad_pattern}'")
            return False
    return True

def secure_allowlist_validation(user_input: str, base_dir: str) -> bool:
    """Secure approach using allowlisting and canonical path resolution."""
    import os
    try:
        # Resolve absolute path and ensure it stays strictly within the allowed base directory
        target_path = os.path.realpath(os.path.join(base_dir, user_input))
        base_path = os.path.realpath(base_dir)
        
        if not target_path.startswith(base_path):
            print(f"[SECURITY ALERT] Path traversal attempt detected: {user_input}")
            return False
            
        print(f"[ALLOWED] Path is safe: {target_path}")
        return True
    except Exception as e:
        print(f"[ERROR] Invalid path input: {e}")
        return False

if __name__ == "__main__":
    print("--- MCP Git Server Security Vulnerability Demonstration ---")
    
    # Test cases demonstrating denylist bypass vs allowlist safety
    attacks = [
        "repo1",                          # Safe input
        "../secret_files",                # Standard traversal (caught by basic denylist)
        "....//....//etc/passwd",        # Nested traversal bypass (often defeats weak filters)
        "repo/../../../etc/shadow"        # Complex relative traversal
    ];

    safe_base = "/tmp/git_repos"
    
    print("\n1. Testing Flawed Denylist Approach:")
    for attack in attacks:
        print(f"Testing input: {repr(attack)}")
        insecure_input_filter(attack)
        
    print("\n2. Testing Secure Allowlist / Canonicalization Approach:")
    for attack in attacks:
        print(f"Testing input: {repr(attack)}")
        secure_allowlist_validation(attack, safe_base)
