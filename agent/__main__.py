#!/usr/bin/env python3
import os
import sys

def main():
    print("============================================================")
    print("Heimdall-CLI Agent - Starting Up...")
    print("============================================================")
    
    try:
        from src.config.settings import get_settings
        settings = get_settings()
        agent_env = settings.agent_env
        wazuh_url = settings.wazuh_api_url
        ollama_url = settings.ollama_host
        inference_url = os.environ.get("INFERENCE_SERVER_URL", "http://127.0.0.1:8000")
    except Exception:
        agent_env = os.environ.get("AGENT_ENV", "development")
        wazuh_url = os.environ.get("WAZUH_API_URL")
        ollama_url = os.environ.get("OLLAMA_HOST")
        inference_url = os.environ.get("INFERENCE_SERVER_URL")
    
    print(f"Environment: {agent_env}")
    print(f"Wazuh API Endpoint: {wazuh_url}")
    print(f"Ollama Endpoint:    {ollama_url}")
    print(f"Inference Endpoint: {inference_url}")
    print("============================================================")
    print("Agent running successfully. Press Ctrl+C to exit.")
    
    # Simple loop to keep the process alive in development
    try:
        import time
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutdown signal received. Exiting...")
        sys.exit(0)

if __name__ == "__main__":
    main()

