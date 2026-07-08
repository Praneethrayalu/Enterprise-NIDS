"""
Persistent SOC Memory & User Edits Manager (Fable 5 memory_user_edits equivalent)
Manages persistent SOC context across sessions.
"""
import os
import json

MEMORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "soc_memory_store.json")

class SOCMemoryManager:
    def __init__(self):
        self.memories = []
        self.load_memories()

    def load_memories(self):
        if os.path.exists(MEMORY_FILE):
            try:
                with open(MEMORY_FILE, "r", encoding="utf-8") as f:
                    self.memories = json.load(f)
            except Exception:
                self.load_default_memories()
        else:
            self.load_default_memories()

    def load_default_memories(self):
        self.memories = [
            "Subnet 192.168.1.100 is our primary internal SOC gateway server.",
            "Threshold filter is tuned to achieve 35% false positive reduction on high-rate SYN and Port Scan alerts.",
            "Internal build server 192.168.1.50 frequently performs benign parallel API connections during CI/CD pipelines."
        ]
        self.save_memories()

    def save_memories(self):
        try:
            with open(MEMORY_FILE, "w", encoding="utf-8") as f:
                json.dump(self.memories, f, indent=2)
        except Exception:
            pass

    def memory_user_edits(self, command: str, content: str = None, line_number: int = None, replacement: str = None) -> dict:
        """
        Implements Fable 5 memory_user_edits tool actions: view, add, remove, replace.
        """
        cmd = command.lower().strip()
        if cmd == "view":
            return {"status": "success", "memories": self.memories}
        elif cmd == "add" and content:
            self.memories.append(content.strip())
            self.save_memories()
            return {"status": "success", "message": f"Added SOC memory: {content}"}
        elif cmd == "remove" and line_number is not None:
            idx = line_number - 1
            if 0 <= idx < len(self.memories):
                removed = self.memories.pop(idx)
                self.save_memories()
                return {"status": "success", "message": f"Removed memory #{line_number}: {removed}"}
            return {"status": "error", "message": "Invalid line number"}
        elif cmd == "replace" and line_number is not None and replacement:
            idx = line_number - 1
            if 0 <= idx < len(self.memories):
                self.memories[idx] = replacement.strip()
                self.save_memories()
                return {"status": "success", "message": f"Replaced memory #{line_number}"}
            return {"status": "error", "message": "Invalid line number"}
        return {"status": "error", "message": "Unknown command or missing parameters"}
