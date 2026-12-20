"""Synchronous Core-owned credential use; never returns a secret lease or view.

The operation callback is an internal trust boundary: it must be a trusted,
bounded Core component and must not retain/copy the borrowed view or schedule
asynchronous work. No provider/model adapter is an eligible callback.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import inspect
from typing import Callable, TypeVar

from .credential_audit import (
    CredentialAuditError, CredentialAuditLedger, CredentialAuditOperation,
)
from .credential_boundary import (
    CredentialAccessBroker, CredentialAccessPermit, CredentialBoundaryError, CredentialPurpose,
)
from .credential_provisioning import CredentialBinding, CredentialBindingRegistry
from .credential_resolver import CredentialLease, _wipe
from .provider_routing import ModelProvider
from .windows_credential_manager import (
    CredentialStoreError, WindowsCredentialManagerAdapter,
)

T = TypeVar("T")


class CredentialInvocationError(RuntimeError):
    """Stable, non-sensitive failure from a scoped credential operation."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class CoreCredentialInvoker:
    """Mandatory-audit facade that pins a binding until secret use and wipe finish."""

    def __init__(
        self,
        broker: CredentialAccessBroker,
        bindings: CredentialBindingRegistry,
        store: WindowsCredentialManagerAdapter,
        audit: CredentialAuditLedger,
    ) -> None:
        if not isinstance(broker, CredentialAccessBroker):
            raise ValueError("trusted credential broker required")
        if not isinstance(bindings, CredentialBindingRegistry):
            raise ValueError("trusted binding registry required")
        if not isinstance(store, WindowsCredentialManagerAdapter):
            raise ValueError("trusted credential store required")
        if not isinstance(audit, CredentialAuditLedger):
            raise ValueError("mandatory credential audit ledger required")
        self._broker = broker
        self._bindings = bindings
        self._store = store
        self._audit = audit

    @property
    def audit_snapshot(self):
        """Immutable metadata-only audit view."""
        return self._audit.snapshot

    def issue_permit(
        self, provider: ModelProvider, *, request_id: str, now: str,
        ttl_seconds: int = 60,
    ) -> CredentialAccessPermit:
        """Issue a one-shot permit only for the currently pinned confirmed binding."""
        if not isinstance(provider, ModelProvider) or not provider.enabled:
            raise CredentialInvocationError("CREDENTIAL_PROVIDER_NOT_ELIGIBLE")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 120:
            raise CredentialInvocationError("CREDENTIAL_PERMIT_TTL_INVALID")
        try:
            current = datetime.fromisoformat(now.replace("Z", "+00:00"))
            if current.tzinfo is None or current.utcoffset() is None:
                raise ValueError("timezone required")
            current = current.astimezone(timezone.utc)
            expiry = current + timedelta(seconds=ttl_seconds)
            with self._bindings.guard(provider.provider_id) as binding:
                if (
                    binding is None
                    or binding.credential_ref != provider.credential_ref
                    or provider.credential_ref is None
                ):
                    raise CredentialInvocationError("CREDENTIAL_BINDING_SCOPE_MISMATCH")
                return self._broker.issue(
                    provider, request_id=request_id,
                    purpose=CredentialPurpose.PROVIDER_INFERENCE,
                    now=current.isoformat(), expires_at=expiry.isoformat(),
                    binding_revision=binding.binding_revision,
                )
        except CredentialInvocationError:
            raise
        except CredentialBoundaryError as exc:
            raise CredentialInvocationError(exc.code) from None
        except Exception:
            raise CredentialInvocationError("CREDENTIAL_PERMIT_ISSUE_FAILED") from None

    def _audit_event(
        self, reservation, *, provider: ModelProvider, request_id: str,
        binding_revision: int, now: str, outcome: str,
    ) -> None:
        self._audit.commit(
            reservation,
            request_id=request_id,
            provider_id=provider.provider_id,
            provider_config_revision=provider.config_revision,
            binding_revision=binding_revision,
            operation=CredentialAuditOperation.READ,
            event_timestamp=now,
            outcome_code=outcome,
        )

    @staticmethod
    def _validate_result(result: object) -> None:
        if inspect.isawaitable(result) or inspect.isgenerator(result) or inspect.isasyncgen(result):
            close = getattr(result, "close", None)
            if callable(close):
                close()
            raise CredentialInvocationError("CREDENTIAL_OPERATION_MUST_BE_SYNCHRONOUS")

        def safe_immutable(value: object, depth: int = 0) -> bool:
            if depth > 16:
                return False
            if value is None or type(value) in (bool, int, float, str):
                return True
            if isinstance(value, (bytes, bytearray, memoryview, CredentialLease)):
                return False
            if type(value) in (tuple, frozenset):
                return all(safe_immutable(item, depth + 1) for item in value)
            return False

        # Mutable/custom result objects could retain the borrowed secret view.
        if not safe_immutable(result):
            raise CredentialInvocationError("CREDENTIAL_OPERATION_RESULT_UNSAFE")

    def invoke(
        self, provider: ModelProvider, permit: CredentialAccessPermit, *,
        request_id: str, now: str,
        operation: Callable[[memoryview], T],
    ) -> T:
        """Run one trusted synchronous Core operation inside the credential scope."""
        if not isinstance(provider, ModelProvider):
            raise CredentialInvocationError("CREDENTIAL_PROVIDER_INVALID")
        if not callable(operation):
            raise CredentialInvocationError("CREDENTIAL_OPERATION_INVALID")

        try:
            reservation = self._audit.reserve()
        except Exception:
            raise CredentialInvocationError("CREDENTIAL_AUDIT_UNAVAILABLE") from None

        binding_revision = 0
        secret: bytearray | None = None
        lease: CredentialLease | None = None
        reservation_pending = True
        try:
            # Lock order: audit reservation (lock released), then binding lock,
            # then broker/store/audit calls. Revoke and rebind take binding only.
            with self._bindings.guard(provider.provider_id) as binding:
                if binding is None:
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=0, now=now, outcome="BINDING_UNAVAILABLE",
                    )
                    reservation_pending = False
                    raise CredentialInvocationError("CREDENTIAL_BINDING_UNAVAILABLE")

                binding_revision = binding.binding_revision
                if (
                    binding.credential_ref != provider.credential_ref
                    or not isinstance(permit, CredentialAccessPermit)
                    or permit.credential_ref != binding.credential_ref
                    or permit.provider_id != binding.provider_id
                    or permit.binding_revision != binding.binding_revision
                    or permit.provider_config_revision != provider.config_revision
                    or permit.request_id != request_id
                ):
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=binding_revision, now=now, outcome="SCOPE_MISMATCH",
                    )
                    reservation_pending = False
                    raise CredentialInvocationError("CREDENTIAL_BINDING_SCOPE_MISMATCH")

                try:
                    self._broker.consume(
                        permit, provider=provider, request_id=request_id, now=now,
                    )
                except CredentialBoundaryError:
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=binding_revision, now=now, outcome="PERMIT_REJECTED",
                    )
                    reservation_pending = False
                    raise CredentialInvocationError("CREDENTIAL_PERMIT_REJECTED") from None

                try:
                    secret = self._store.read(provider.provider_id)
                except CredentialStoreError as exc:
                    outcome = "STORE_NOT_FOUND" if exc.code == "CREDENTIAL_NOT_FOUND" else "STORE_FAILURE"
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=binding_revision, now=now, outcome=outcome,
                    )
                    reservation_pending = False
                    raise CredentialInvocationError("CREDENTIAL_STORE_UNAVAILABLE") from None
                except Exception:
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=binding_revision, now=now, outcome="STORE_FAILURE",
                    )
                    reservation_pending = False
                    raise CredentialInvocationError("CREDENTIAL_STORE_UNAVAILABLE") from None

                # The registry lock prevents revoke/rebind throughout this check,
                # callback and lease cleanup. Keep the explicit identity assertion.
                if self._bindings.get(provider.provider_id) != binding:
                    _wipe(secret)
                    secret = None
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=binding_revision, now=now, outcome="BINDING_CHANGED",
                    )
                    reservation_pending = False
                    raise CredentialInvocationError("CREDENTIAL_BINDING_CHANGED")

                try:
                    self._audit_event(
                        reservation, provider=provider, request_id=request_id,
                        binding_revision=binding_revision, now=now, outcome="AUTHORIZED_READ",
                    )
                    reservation_pending = False
                except Exception:
                    _wipe(secret)
                    secret = None
                    raise CredentialInvocationError("CREDENTIAL_AUDIT_COMMIT_FAILED") from None

                lease = CredentialLease(secret)
                secret = None
                try:
                    result = operation(lease.core_bytes())
                    self._validate_result(result)
                    return result
                except CredentialInvocationError:
                    raise
                except Exception:
                    raise CredentialInvocationError("CREDENTIAL_OPERATION_FAILED") from None
                finally:
                    lease.close()
        except CredentialInvocationError:
            raise
        except Exception:
            raise CredentialInvocationError("CREDENTIAL_INVOCATION_FAILED") from None
        finally:
            if lease is not None:
                lease.close()
            if secret is not None:
                _wipe(secret)
            if reservation_pending and not reservation.completed:
                try:
                    self._audit.release(reservation)
                except CredentialAuditError:
                    pass
