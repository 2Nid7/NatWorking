"""
Centralized console logging configuration for LANShield.

Uses Python's standard `logging` module so every module using
`logging.getLogger(__name__)` inherits consistent formatting and safe log
levels across development and production without duplicating handlers when
`create_app()` runs repeatedly (e.g., during automated tests).
"""

import logging
import sys

# Sentinel attribute placed on LANShield's console handler to keep setup idempotent.
_LANSHIELD_HANDLER_ATTR = "_lanshield_console_handler"

# Consistent console format showing UTC/local timestamp, severity, logger name, and message.
_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"

# Third-party libraries kept at WARNING so low-level HTTP traces never risk logging
# Pi-hole session cookies, auth headers, or database credentials.
_NOISY_THIRD_PARTY_LOGGERS = ("httpx", "httpcore", "asyncio")


def configure_logging(*, app_env: str = "development") -> logging.Logger:
    """
    Initialize or update idempotent console logging for the backend application.

    Args:
        app_env: Active runtime environment (`development` or `production`).

    Returns:
        The configured `app` package parent logger.
    """
    in_production = app_env.strip().lower() == "production"
    # Use INFO in production to avoid verbose debug chatter while preserving key lifecycle
    # and warning/error events; use DEBUG on `app.*` in development for richer diagnostics.
    app_level = logging.INFO if in_production else logging.DEBUG

    root_logger = logging.getLogger()
    # Always normalize root logger to INFO so repeated calls across environments
    # never retain an overly permissive (DEBUG) or overly quiet level from prior runs.
    root_logger.setLevel(logging.INFO)

    # Check whether LANShield already attached its console handler so repeated calls
    # to `create_app()` in pytest never attach duplicate handlers and multiply log lines.
    existing_handler = next(
        (
            handler
            for handler in root_logger.handlers
            if getattr(handler, _LANSHIELD_HANDLER_ATTR, False)
        ),
        None,
    )

    if existing_handler is None:
        # Write exclusively to stdout console for W2 (file rotation / Windows Event Log belong later).
        console_handler = logging.StreamHandler(sys.stdout)
        setattr(console_handler, _LANSHIELD_HANDLER_ATTR, True)
        root_logger.addHandler(console_handler)
    else:
        console_handler = existing_handler

    console_handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    console_handler.setLevel(app_level)

    # Configure parent `app` logger so all module loggers (`logging.getLogger(__name__)`)
    # inherit the active environment level while keeping `propagate=True` for pytest `caplog`.
    app_logger = logging.getLogger("app")
    app_logger.setLevel(app_level)
    app_logger.propagate = True

    # Suppress verbose transport-level HTTP logs that could expose headers or URLs in production.
    third_party_level = logging.WARNING if in_production else logging.INFO
    for logger_name in _NOISY_THIRD_PARTY_LOGGERS:
        logging.getLogger(logger_name).setLevel(third_party_level)

    return app_logger
