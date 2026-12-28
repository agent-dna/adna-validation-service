"""
ADNA gateway: the AgentDNA checks for resource gateways that can't run them
themselves. validator.py shows what a resource gateway sends and gets back.
"""

from adna_gateway.validator import answered, check, create_app, mcp_answered, mcp_check

__all__ = ["answered", "check", "create_app", "mcp_answered", "mcp_check"]
