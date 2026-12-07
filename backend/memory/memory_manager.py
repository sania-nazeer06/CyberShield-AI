import json
import os
import math
import re
from datetime import datetime
from typing import List, Dict, Any, Optional


class MemoryManager:
    def __init__(self, storage_path: str = "backend/data/user_memory.json"):
        self.storage_path = storage_path
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        self.memory = self._empty_memory()
        self.load_memory()

    @staticmethod
    def _empty_memory() -> Dict[str, Any]:
        return {
            "threat_history": [],
            "user_preferences": {
                "alert_threshold": "medium",
                "theme": "navy",
            },
            "learning_history": [],
        }

    def load_memory(self):
        """Loads memory from local JSON file, resetting to empty state if file does not exist."""
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        self.memory = {
                            "threat_history": loaded.get("threat_history", []),
                            "user_preferences": loaded.get(
                                "user_preferences", {"alert_threshold": "medium", "theme": "navy"}
                            ),
                            "learning_history": loaded.get("learning_history", []),
                        }
                    else:
                        self.memory = self._empty_memory()
            except Exception as e:
                print(f"Error loading memory: {e}. Starting fresh.")
                self.memory = self._empty_memory()
        else:
            self.memory = self._empty_memory()

    def save_memory(self):
        """Saves memory to local JSON file."""
        try:
            os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(self.memory, f, indent=4, ensure_ascii=False)
        except Exception as e:
            print(f"Error saving memory: {e}")

    def add_threat(
        self,
        query: str,
        threat_type: str,
        risk_score: int,
        embedding: Optional[List[float]] = None,
        user_id: Optional[str] = None,
    ):
        """Adds an analyzed threat to the history (optionally scoped by user_id)."""
        entry = {
            "id": len(self.memory["threat_history"]) + 1,
            "timestamp": datetime.utcnow().isoformat(),
            "query": query,
            "threat_type": threat_type,
            "risk_score": risk_score,
            "embedding": embedding,
            "user_id": user_id or "guest",
        }
        self.memory["threat_history"].append(entry)
        self.save_memory()

    def get_history(self, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Returns the threat scan history (newest first).
        If user_id is provided, returns entries belonging to that user.
        Otherwise returns guest/legacy entries (all entries without a different user_id).
        """
        items = self.memory["threat_history"]
        if user_id:
            items = [item for item in items if item.get("user_id") == user_id]
        else:
            items = [item for item in items if item.get("user_id") in (None, "guest")]
        return sorted(items, key=lambda x: x["timestamp"], reverse=True)

    def update_preference(self, key: str, value: Any):
        """Updates user preferences."""
        self.memory["user_preferences"][key] = value
        self.save_memory()

    def add_learning_record(
        self,
        topic: str,
        quiz_passed: bool,
        score: int,
        user_id: Optional[str] = None,
    ):
        """Adds a concept learning record."""
        record = {
            "timestamp": datetime.utcnow().isoformat(),
            "topic": topic,
            "quiz_passed": quiz_passed,
            "score": score,
            "user_id": user_id or "guest",
        }
        self.memory["learning_history"].append(record)
        self.save_memory()

    def get_learning_history(self, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Returns saved educational/quiz records (newest first)."""
        items = self.memory["learning_history"]
        if user_id:
            items = [item for item in items if item.get("user_id") == user_id]
        else:
            items = [item for item in items if item.get("user_id") in (None, "guest")]
        return sorted(items, key=lambda x: x["timestamp"], reverse=True)

    @staticmethod
    def _cosine_similarity(vec1: List[float], vec2: List[float]) -> float:
        """Calculates Cosine Similarity between two embedding vectors."""
        if not vec1 or not vec2 or len(vec1) != len(vec2):
            return 0.0
        dot_product = sum(a * b for a, b in zip(vec1, vec2))
        norm1 = math.sqrt(sum(a * a for a in vec1))
        norm2 = math.sqrt(sum(b * b for b in vec2))
        if norm1 == 0.0 or norm2 == 0.0:
            return 0.0
        return dot_product / (norm1 * norm2)

    def _fallback_keyword_similarity(self, text1: str, text2: str) -> float:
        """Heuristic word-overlap similarity to use if embedding matches fail."""
        def tokenize(text):
            return set(re.findall(r"\w+", text.lower()))

        words1 = tokenize(text1)
        words2 = tokenize(text2)
        if not words1 or not words2:
            return 0.0
        intersection = words1.intersection(words2)
        union = words1.union(words2)
        return len(intersection) / len(union)

    def find_similar_threat(
        self,
        query: str,
        query_embedding: Optional[List[float]] = None,
        user_id: Optional[str] = None,
    ) -> Optional[str]:
        """
        Searches historical threats to find similar items.
        Checks embeddings first, falls back to token overlap.
        """
        best_match = None
        highest_score = 0.0

        entries = self.get_history(user_id=user_id)
        for entry in entries:
            if query_embedding and entry.get("embedding"):
                score = self._cosine_similarity(query_embedding, entry["embedding"])
                match_threshold = 0.75
            else:
                score = self._fallback_keyword_similarity(query, entry["query"])
                match_threshold = 0.35

            if score > highest_score and score >= match_threshold:
                highest_score = score
                best_match = entry

        if best_match:
            return (
                f"Note: This looks similar to a previous {best_match['threat_type']} you checked "
                f"(\"{best_match['query'][:35]}...\"). The previous risk score was {best_match['risk_score']}/100."
            )
        return None
