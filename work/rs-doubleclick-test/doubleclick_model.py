"""Behavioral model for the session-aware RS double-click patch."""


def state6_command_for_oem(command_enum, session_latch):
    """Map the first RS press only when no native RS session is active."""
    if session_latch & 0x80:
        return command_enum
    return 1 if command_enum == 8 else command_enum
