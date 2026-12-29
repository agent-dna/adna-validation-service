"""
ADNA Gateway: the AgentDNA checks for Services that can't run them
themselves. validator.py shows what a Service sends and gets back.
"""

from adna_gateway.validator import answered, check, create_app, mcp_answered, mcp_check

__all__ = ["answered", "check", "create_app", "mcp_answered", "mcp_check"]
