"""
Checkpointer: Persistent state manager for LangGraph.
Provides in-memory checkpointer with extension hooks for PostgresSaver.
"""

from langgraph.checkpoint.memory import MemorySaver

# Default in-memory checkpointer for session state persistence
default_checkpointer = MemorySaver()
