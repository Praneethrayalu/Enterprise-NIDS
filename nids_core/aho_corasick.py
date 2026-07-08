"""
Enterprise Aho-Corasick Multi-Pattern Signature Engine
Compiles Snort payload signatures into a deterministic finite automaton (Trie + Failure Links)
to search payloads in O(N) linear time regardless of signature set size.
"""
from collections import deque

class AhoCorasickNode:
    def __init__(self):
        self.children = {}
        self.failure = None
        self.outputs = []  # List of matched SnortRule sids/messages

class AhoCorasickEngine:
    def __init__(self):
        self.root = AhoCorasickNode()
        self.compiled = False

    def add_pattern(self, pattern: str, rule_meta: dict):
        """
        Adds a lowercase string pattern to the Trie.
        """
        if not pattern:
            return
        node = self.root
        for char in pattern.lower():
            if char not in node.children:
                node.children[char] = AhoCorasickNode()
            node = node.children[char]
        node.outputs.append((pattern.lower(), rule_meta))
        self.compiled = False

    def build_automaton(self):
        """
        Constructs failure transitions using BFS.
        """
        queue = deque()
        for child in self.root.children.values():
            child.failure = self.root
            queue.append(child)

        while queue:
            current = queue.popleft()
            for char, child in current.children.items():
                queue.append(child)
                fail_node = current.failure
                while fail_node is not None and char not in fail_node.children:
                    fail_node = fail_node.failure
                child.failure = fail_node.children[char] if fail_node else self.root
                child.outputs.extend(child.failure.outputs)

        self.compiled = True

    def search_payload(self, payload: str) -> list:
        """
        Scans payload string in O(N) time and returns all matched (pattern, rule_meta) tuples.
        """
        if not self.compiled:
            self.build_automaton()

        matches = []
        node = self.root
        for char in payload.lower():
            while node is not None and char not in node.children:
                node = node.failure
            node = node.children[char] if node else self.root
            if node.outputs:
                matches.extend(node.outputs)
        return matches
