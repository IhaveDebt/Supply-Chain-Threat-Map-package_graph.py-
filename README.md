
---

# 9 — Supply-Chain Threat Map (package_graph.py)

**File:** `src/package_graph.py`
```python
#!/usr/bin/env python3
"""
Supply-Chain Threat Map - compute blast radius in dependency graph
Run: python3 src/package_graph.py
"""
from collections import defaultdict, deque

def build_graph(manifests):
    g = defaultdict(list)
    for pkg, deps in manifests.items():
        g[pkg].extend(deps)
    return g

def blast_radius(graph, compromised, depth=3):
    q = deque([(compromised,0)])
    seen = set([compromised])
    affected = set()
    while q:
        node, dist = q.popleft()
        for pkg, deps in graph.items():
            if node in deps and pkg not in seen:
                seen.add(pkg); affected.add(pkg)
                if dist+1 < depth:
                    q.append((pkg, dist+1))
    return affected

def demo():
    manifests = {"app":["libA"], "libA":["libB","libC"], "libB":["core"], "libC":[],"core":[]}
    g = build_graph(manifests)
    print("Blast from libB:", blast_radius(g,"libB",depth=3))

if __name__ == "__main__":
    demo()
