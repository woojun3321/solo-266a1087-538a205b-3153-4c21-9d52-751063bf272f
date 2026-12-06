"""mTLS root-rotation drill package.

A Flask drill console for rotating two CAs across two proxies and two
gateways.  The planner is a small BFS over per-node migration states and the
runtime performs real mutual-TLS handshakes against in-process TLS nodes.
"""

__version__ = "1.0.0"
