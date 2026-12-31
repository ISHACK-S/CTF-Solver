"""Explicit composition and lifecycle ownership for the local application runtime."""
from __future__ import annotations

import logging
import threading
from typing import Any

from .analysis.active_web import (
    BrowserManager,
    SessionRateLimiter,
    TcpSessionManager,
)
from .application import CtfSolverApplication
from .registry import discover_engine
from .rest_api import RestAPIAdapter
from .sessions import SessionStore


logger = logging.getLogger(__name__)


class ApplicationComposition:
    """Owns the shared application, session store, and local runtime resources."""

    def __init__(
        self,
        *,
        application: CtfSolverApplication | None = None,
        session_store: SessionStore | None = None,
        engine: Any | None = None,
        browser_manager: Any | None = None,
        tcp_sessions: Any | None = None,
        network_limiter: Any | None = None,
    ):
        if application is not None:
            if session_store is not None and application.sessions is not session_store:
                raise ValueError("application and composition must use the same SessionStore")
            if engine is not None and application.engine is not engine:
                raise ValueError("application and composition must use the same execution engine")
            self.application = application
            self.sessions = application.sessions
            self.engine = application.engine
        else:
            self.sessions = session_store if session_store is not None else SessionStore()
            self.engine = engine if engine is not None else discover_engine()
            self.application = CtfSolverApplication(
                session_store=self.sessions,
                engine=self.engine,
            )

        self.application.ensure_session_lifecycle_available(self)
        self.browser_manager = browser_manager if browser_manager is not None else BrowserManager()
        self.tcp_sessions = tcp_sessions if tcp_sessions is not None else TcpSessionManager()
        self.network_limiter = network_limiter if network_limiter is not None else SessionRateLimiter()
        self.rest_api = RestAPIAdapter(self.application)
        self._cleanup_stop = threading.Event()
        self._cleanup_thread: threading.Thread | None = None
        self._lifecycle_lock = threading.RLock()
        self._shutdown = False
        self.application.bind_session_lifecycle(
            self,
            on_delete_started=self.cancel_session_work,
            on_deleted=self.close_session_resources,
        )

    def configure_http_handler(self, handler_class: type) -> None:
        if handler_class.application is not None and handler_class.application is not self.application:
            raise ValueError("HTTP handler is already bound to another application")
        handler_class.composition = self
        handler_class.application = self.application
        handler_class.sessions = self.sessions
        handler_class.engine = self.engine
        handler_class.browser_manager = self.browser_manager
        handler_class.tcp_sessions = self.tcp_sessions
        handler_class.network_limiter = self.network_limiter
        handler_class.active_investigations = self.application.investigation_event_registry
        handler_class.investigation_lock = self.application.investigation_registry_lock

    def cancel_session_work(self, session_id: str) -> None:
        self.application.cancel_session_investigations(session_id)
        self.rest_api.cancel_session(session_id)
        self.browser_manager.cancel_session(session_id)

    def close_session_resources(self, session_id: str) -> None:
        failures = []
        for label, cleanup in (
            ("browser", lambda: self.browser_manager.close_session(session_id)),
            ("tcp", lambda: self.tcp_sessions.close_session(session_id)),
            ("network limiter", lambda: self.network_limiter.clear(session_id)),
        ):
            try:
                if cleanup() is False:
                    failures.append(label)
            except Exception as error:
                failures.append(f"{label} ({type(error).__name__})")
        if failures:
            raise RuntimeError("runtime resource cleanup failed: " + ", ".join(failures))

    def cleanup_expired_sessions(self) -> int:
        expired_count = self.sessions.cleanup_expired()
        self.tcp_sessions.expire_idle(
            protected_sessions=self.sessions.active_operation_session_ids()
        )
        live_sessions = self.sessions.active_session_ids(self.application.owner)
        investigation_sessions = self.application.active_investigation_sessions()
        orphaned_investigations = investigation_sessions - live_sessions
        for session_id in orphaned_investigations:
            self.cancel_session_work(session_id)
        self.rest_api.cancel_orphans(live_sessions)
        self.tcp_sessions.close_orphans(live_sessions)
        self.browser_manager.close_orphans(live_sessions)
        self.network_limiter.clear_orphans(live_sessions)
        return expired_count

    def start_cleanup(self, interval_seconds: float = 300) -> None:
        if interval_seconds <= 0:
            raise ValueError("cleanup interval must be positive")
        with self._lifecycle_lock:
            if self._shutdown:
                raise RuntimeError("application composition is shut down")
            if self._cleanup_thread is not None and self._cleanup_thread.is_alive():
                return
            self._cleanup_stop.clear()
            self._cleanup_thread = threading.Thread(
                target=self._cleanup_loop,
                args=(interval_seconds,),
                name="ctf-session-cleanup",
                daemon=True,
            )
            self._cleanup_thread.start()

    def shutdown(self) -> None:
        with self._lifecycle_lock:
            if self._shutdown:
                return
            self._shutdown = True
            self._cleanup_stop.set()
            cleanup_thread = self._cleanup_thread
        if cleanup_thread is not None and cleanup_thread is not threading.current_thread():
            cleanup_thread.join(timeout=5)
        self.cancel_all_work()
        self.rest_api.shutdown()
        failures = []
        for cleanup in (self.tcp_sessions.close_all, self.browser_manager.close_all):
            try:
                cleanup()
            except Exception as error:
                failures.append(type(error).__name__)
        if failures:
            raise RuntimeError("application shutdown cleanup failed: " + ", ".join(failures))

    def cancel_all_work(self) -> None:
        sessions = self.application.active_investigation_sessions()
        sessions.update(self.browser_manager.session_ids())
        for session_id in sessions:
            self.cancel_session_work(session_id)

    def _cleanup_loop(self, interval_seconds: float) -> None:
        while not self._cleanup_stop.wait(interval_seconds):
            try:
                self.cleanup_expired_sessions()
            except Exception:
                logger.exception("Session/runtime cleanup iteration failed")
