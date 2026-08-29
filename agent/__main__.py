#!/usr/bin/env python3
import os
import sys

def main():
    print("============================================================")
    print("Heimdall-CLI Agent - Starting Up...")
    print("============================================================")
    
    agent_env = os.environ.get("AGENT_ENV", "development")
    print(f"Environment: {agent_env}")
    
    wazuh_url = os.environ.get("WAZUH_API_URL")
    # NOTE: was OLLAMA_API_URL, which nothing in the project ever sets —
    # .env / check_env.py / docker-compose.yml / start_services.sh all use
    # OLLAMA_HOST. That mismatch is why this always printed "None".
    ollama_url = os.environ.get("OLLAMA_HOST")
    inference_url = os.environ.get("INFERENCE_SERVER_URL")
    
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
