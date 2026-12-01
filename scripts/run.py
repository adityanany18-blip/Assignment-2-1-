"""
Convenience entry point to launch the VaultShare server with uvicorn.
"""
import os
import sys
import uvicorn
from dotenv import load_dotenv

# Ensure root directory is on python path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

load_dotenv()

if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    print(f"[*] Starting VaultShare on http://{host}:{port}")
    uvicorn.run("web.app:app", host=host, port=port, reload=False)
