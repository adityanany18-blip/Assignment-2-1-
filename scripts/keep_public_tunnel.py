"""
Persistent auto-restarting background tunnel watcher for VaultShare.
Ensures public access remains active.
"""
import time
import subprocess
import sys

def run_tunnel():
    cmd = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "ServerAliveInterval=30", "-R", "80:127.0.0.1:8000", "serveo.net"]
    while True:
        try:
            print("[*] Launching serveo tunnel...")
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in proc.stdout:
                print(line, end="", flush=True)
            proc.wait()
            print("[!] Serveo tunnel process terminated. Reconnecting in 3 seconds...")
            time.sleep(3)
        except Exception as exc:
            print(f"[!] Error in tunnel loop: {exc}. Retrying in 5 seconds...")
            time.sleep(5)

if __name__ == "__main__":
    run_tunnel()
