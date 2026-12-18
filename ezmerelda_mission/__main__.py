import os

from .mission import SentientMissionAssistant
import asyncio

if __name__ == "__main__":
    assistant = SentientMissionAssistant(
        audit_path=os.getenv("EZMERELDA_AUDIT_PATH") or None,
        armed=lambda: os.getenv("EZMERELDA_ARM") == "1")
    try:
        asyncio.run(assistant.run())
    except KeyboardInterrupt:
        print("\n[SYSTEM] Shutdown complete.")
