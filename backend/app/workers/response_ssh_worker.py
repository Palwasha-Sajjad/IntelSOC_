"""SSH response worker foundation and read-only worker-context acceptance probe."""

import argparse
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import timedelta
import json
import logging
import os
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from uuid import UUID, uuid4

from app.endpoint_agent.ip_block import IPBlockRejected
from app.response.domain import ActionType, ExecutionState
from app.response.scan_findings import ScanFindings
from app.response.service import ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError
from app.response.ssh_execution import DEFINITIVE_OUTCOMES, SSHClaim, SSHDevice, SSHExecutionService, SSHJob
from app.response.ssh_transport import ProbeResult, ProbeStatus, SSHTransport
from app.response.ssh_windows_mitigation import (
    DomainObservationError, IPObservationError, MitigationExecutionError,
    ACCOUNT_ACTIONS, DOMAIN_ACTIONS, IP_ACTIONS, WindowsAccountAcceptance, WindowsAccountOperation,
    WindowsDomainAcceptance, WindowsDomainOperation, WindowsHostsInventory,
    WindowsIPAcceptance, WindowsIPOperation, WindowsMitigationInventoryRequest, windows_ip_block_absent,
)
from app.response.ssh_windows_process import ProcessOperation, ProcessPhase, ProcessTiming, WindowsProcessFixture
from app.response.ssh_windows_scan import RESTART_REVIEW_ERRORS, WindowsDefenderAcceptance, WindowsScanOperation
from app.workers.response_worker import WorkerConnectionConfigurationError, _configured_connection


_PROCESS_OPERATION_TIMEOUT = 15
_MITIGATION_OPERATION_TIMEOUT = 30
_SCAN_VERIFY_RESERVE = 8
_IP_READ_TIMEOUT = 30
_IP_REVIEW_BUDGET = 2 * _IP_READ_TIMEOUT
_IP_PREPARE_TIMEOUT = 30
_IP_EXECUTE_RESERVE = 15
_IP_VERIFY_RESERVE = 30
_SCAN_TERMINAL_REVIEW_TIMEOUT = 8
_SCAN_RESTART_REVIEW_TIMEOUT = 20


@dataclass(frozen=True)
class SSHVerifiedResult:
    job_id: UUID
    action_id: UUID
    device_id: UUID
    state: ExecutionState
    evidence_id: UUID
    scan_findings: ScanFindings | None = None

    def matches(self, claim: SSHClaim) -> bool:
        job = claim.job
        return (
            (self.job_id, self.action_id, self.device_id) == (job.job_id, job.action_id, job.device_id)
            and type(self.state) is ExecutionState and self.state in DEFINITIVE_OUTCOMES
            and type(self.evidence_id) is UUID and self.evidence_id.int != 0
        )


class ProcessPreparationDenied(RuntimeError):
    """The process executor did not enter its effect-capable phase."""


def _log_preflight(claim, stage, reason):
    logging.getLogger(__name__).warning("SSH preflight job=%s stage=%s reason=%s", claim.job.job_id, stage, reason)


def _log_verification(claim, stage, reason):
    logging.getLogger(__name__).warning("SSH verification job=%s stage=%s reason=%s",
                                       claim.job.job_id, stage, reason)


def _observation_failure(error):
    if isinstance(error, TimeoutError):
        return "observation_deadline"
    if isinstance(error, (ValueError, TypeError, KeyError, RecursionError)):
        return "invalid_evidence"
    if isinstance(error, OSError):
        return next((status.value for status in ProbeStatus
                     if error.args == (status.value,) or (
                         isinstance(error, DomainObservationError) and error.args == ("ssh_" + status.value,)
                     )), "transport_unavailable")
    return "unexpected_error"


def _read_postcondition(claim, deadline, stage, observe):
    """Retry one transient transport timeout on a read-only call within its original deadline."""
    if monotonic() >= deadline:
        raise TimeoutError
    try:
        return observe()
    except OSError as error:
        reason = _observation_failure(error)
        if reason not in (ProbeStatus.PROBE_TIMEOUT.value, ProbeStatus.CONNECTION_TIMEOUT.value):
            raise
        if monotonic() >= deadline:
            raise TimeoutError from None
        _log_verification(claim, stage, "retry_" + reason)
    return observe()


def _scan_review_error(error):
    if isinstance(error, TimeoutError):
        return "observation_deadline"
    if isinstance(error, ValueError):
        return next((reason for reason in RESTART_REVIEW_ERRORS if error.args == (reason,)),
                    "invalid_evidence")
    return next((status.value for status in ProbeStatus if error.args == (status.value,)),
                "transport_unavailable")


@contextmanager
def _preflight_stage(claim, stage):
    try:
        yield
    except ProcessPreparationDenied:
        reason = "authorization_denied"
    except ResponseStorageError:
        reason = "storage_unavailable"
    except (ResponseConflict, ResponseForbidden, ResponseNotFound):
        reason = "authorization_unavailable"
    except IPBlockRejected:
        reason = "inventory_rejected"
    except IPObservationError as error:
        reason = error.args[0]
    except TimeoutError:
        reason = "cutoff_unavailable" if stage == "timing_cutoff" else "timeout"
    except OSError as error:
        status = next((item for item in ProbeStatus if error.args == (item.value,)), None)
        reason = status.value if status is not None else "transport_unavailable"
    except (TypeError, ValueError, KeyError, RecursionError):
        reason = "invalid_reply" if stage in ("inventory", "endpoint_prepare") else "precondition_rejected"
    else:
        return
    _log_preflight(claim, stage, reason)
    raise ProcessPreparationDenied from None


def _prepare_read(claim, stage, deadline, read, *, retry_before=None):
    """Retry only a transport timeout, within the time reserved for preparation."""
    with _preflight_stage(claim, stage):
        if monotonic() >= deadline:
            raise TimeoutError
        try:
            return read(deadline)
        except OSError as error:
            status = next((item for item in (ProbeStatus.PROBE_TIMEOUT, ProbeStatus.CONNECTION_TIMEOUT)
                           if error.args == (item.value,)), None)
            retry_deadline = deadline if retry_before is None else min(deadline, retry_before)
            if status is None or retry_deadline - monotonic() < _PROCESS_OPERATION_TIMEOUT:
                raise
            _log_preflight(claim, stage, "retry_" + status.value)
        return read(retry_deadline)


@dataclass(frozen=True)
class SSHActionHandler:
    """Trusted per-action callbacks must enforce the supplied monotonic deadline.

    The verifier obtains independent evidence and receives no output from the
    executor. Neither callback is populated from requests or device settings.
    A native executor must enforce pinned host and account identity in the
    execution session itself, since the read-only preflight is a separate SSH
    connection.
    """

    execute: Callable[[SSHClaim, float], None]
    verify: Callable[[SSHClaim, float], SSHVerifiedResult | None]

    def __post_init__(self) -> None:
        if not callable(self.execute) or not callable(self.verify) or self.execute is self.verify:
            raise ValueError("an action executor and a separate verifier are required")


class SSHResponseWorker:
    def __init__(
        self, service: SSHExecutionService, public_keys: Path, *,
        handlers: Mapping[ActionType, SSHActionHandler] | None = None, transport: SSHTransport | None = None,
        process_fixture: WindowsProcessFixture | None = None,
        ip_scope: WindowsIPAcceptance | None = None,
        domain_scope: WindowsDomainAcceptance | None = None,
        account_scope: WindowsAccountAcceptance | None = None,
        scan_scope: WindowsDefenderAcceptance | None = None,
    ) -> None:
        if not public_keys.is_absolute() or not public_keys.is_dir():
            raise ValueError("an absolute worker public-identity directory is required")
        self._public_keys = public_keys
        self._service = service
        self._transport = SSHTransport() if transport is None else transport
        self._handlers = dict(handlers or {})
        self._process_fixture = process_fixture
        if sum(scope is not None for scope in (process_fixture, ip_scope, domain_scope, account_scope, scan_scope)) > 1:
            raise ValueError("exactly one Windows acceptance profile is allowed")
        self._scope = process_fixture or ip_scope or domain_scope or account_scope or scan_scope
        self._ip_scope = ip_scope
        self._domain_scope = domain_scope
        self._account_scope = account_scope
        self._scan_scope = scan_scope
        if ip_scope is not None:
            if type(ip_scope) is not WindowsIPAcceptance or self._handlers or process_fixture is not None:
                raise ValueError("invalid Windows IP action registry")
            self._handlers = {action: SSHActionHandler(self._execute_ip, self._verify_ip) for action in IP_ACTIONS}
        if domain_scope is not None:
            if type(domain_scope) is not WindowsDomainAcceptance or self._handlers:
                raise ValueError("invalid Windows domain action registry")
            self._handlers = {action: SSHActionHandler(self._execute_domain, self._verify_domain) for action in DOMAIN_ACTIONS}
        if account_scope is not None:
            if type(account_scope) is not WindowsAccountAcceptance or self._handlers:
                raise ValueError("invalid Windows account action registry")
            self._handlers = {action: SSHActionHandler(self._execute_account, self._verify_account)
                              for action in ACCOUNT_ACTIONS}
        if process_fixture is not None:
            if type(process_fixture) is not WindowsProcessFixture or self._handlers:
                raise ValueError("invalid disposable Windows action registry")
            self._handlers = {ActionType.KILL_PROCESS: SSHActionHandler(self._execute_process, self._verify_process)}
        if scan_scope is not None:
            if type(scan_scope) is not WindowsDefenderAcceptance or self._handlers:
                raise ValueError("invalid Windows Defender action registry")
            self._handlers = {ActionType.SCAN_ENDPOINT: SSHActionHandler(self._execute_scan, self._verify_scan)}
        if any(type(action) is not ActionType or type(handler) is not SSHActionHandler
               for action, handler in self._handlers.items()):
            raise ValueError("invalid SSH action registry")
        self._supported = frozenset(self._handlers)
        self._owner = uuid4()

    def enqueue(self, principal, action_id: UUID) -> SSHJob:
        return self._service._enqueue(principal, action_id, self._supported, scope=self._scope)

    @classmethod
    def disposable_windows(cls, service, public_keys: Path | None = None):
        if (os.environ.get("POSTGRES_HOST") != "127.0.0.1" or os.environ.get("POSTGRES_PORT") != "25433"
                or os.environ.get("POSTGRES_DB") != "intelsoc_response_acceptance"):
            raise ValueError("the disposable PostgreSQL configuration is required")
        keys = Path(os.environ["INTELSOC_SSH_WINDOWS_PUBLIC_KEYS"]) if public_keys is None else public_keys
        modes = ("INTELSOC_SSH_TEST_BLOCK_IP", "INTELSOC_SSH_TEST_DOMAIN", "INTELSOC_SSH_TEST_ACCOUNT_SID",
                 "INTELSOC_SSH_TEST_SCAN_PROFILE")
        if sum(bool(os.environ.get(mode)) for mode in modes) > 1:
            raise ValueError("choose a single Windows acceptance profile")
        if os.environ.get("INTELSOC_SSH_TEST_SCAN_PROFILE"):
            return cls(service, keys, scan_scope=WindowsDefenderAcceptance.from_environment())
        if os.environ.get("INTELSOC_SSH_TEST_ACCOUNT_SID"):
            return cls(service, keys, account_scope=WindowsAccountAcceptance.from_environment())
        if os.environ.get("INTELSOC_SSH_TEST_DOMAIN"):
            return cls(service, keys, domain_scope=WindowsDomainAcceptance.from_environment())
        if os.environ.get("INTELSOC_SSH_TEST_BLOCK_IP"):
            return cls(service, keys, ip_scope=WindowsIPAcceptance.from_environment())
        return cls(service, keys, process_fixture=WindowsProcessFixture.from_environment())

    def _read_identity_path(self, device: SSHDevice) -> Path:
        identity = self._public_keys / (device.configuration.identity_ref + ".pub")
        if identity.is_symlink() or not identity.is_file():
            raise ValueError("worker identity is unavailable")
        return identity

    def probe(self, device: SSHDevice, *, budget_seconds: float | None = None) -> ProbeResult:
        configuration = device.configuration
        try:
            identity = self._read_identity_path(device)
        except (OSError, ValueError):
            return ProbeResult(ProbeStatus.INVALID_CONFIGURATION)
        result = self._transport.probe_windows(configuration.target(identity), budget_seconds=budget_seconds)
        if result.status is ProbeStatus.VERIFIED and (
            result.exit_code != 0 or result.identity is None
            or result.identity.hostname.casefold() != configuration.expected_hostname.casefold()
            or result.identity.account.casefold() != (
                f"{configuration.expected_hostname}\\{configuration.username}".casefold()
            )
            or result.identity.sid != configuration.expected_sid or result.identity.administrator is not True
        ):
            return ProbeResult(ProbeStatus.IDENTITY_MISMATCH, result.exit_code)
        return result

    def _process_operation(self, phase, claim, deadline, **timing):
        configuration = claim.device.configuration
        target = replace(configuration.target(self._read_identity_path(claim.device)),
                         probe_timeout=_PROCESS_OPERATION_TIMEOUT)
        operation = ProcessOperation(phase, claim.job.job_id, self._process_fixture, claim.spec,
                                     configuration.expected_sid, **timing)
        return self._transport.windows_process(target, operation, budget_seconds=deadline - monotonic())

    def _execute_process(self, claim: SSHClaim, deadline: float) -> None:
        # Preserve one operation window each for execution and independent observation.
        execute_deadline = deadline - _PROCESS_OPERATION_TIMEOUT
        prepare_deadline = execute_deadline - _PROCESS_OPERATION_TIMEOUT
        timing = _prepare_read(
            claim, "endpoint_prepare", prepare_deadline,
            lambda limit: ProcessTiming(**self._process_operation(ProcessPhase.PREPARE, claim, limit)),
        )
        with _preflight_stage(claim, "authorization_before_execute"):
            if not self._service._may_start(claim):
                raise ProcessPreparationDenied
        with _preflight_stage(claim, "timing_cutoff"):
            cutoff = timing.cutoff(execute_deadline)
        self._process_operation(ProcessPhase.EXECUTE, claim, execute_deadline, timing=timing, cutoff=cutoff)

    def _observe_process(self, claim, deadline):
        return _read_postcondition(claim, deadline, "process_observe",
                                   lambda: self._process_operation(ProcessPhase.OBSERVE, claim, deadline))

    def _verify_process(self, claim: SSHClaim, deadline: float) -> SSHVerifiedResult | None:
        result = self._observe_process(claim, deadline)
        if result["status"] == "absent":
            job = claim.job
            return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, ExecutionState.SUCCEEDED, uuid4())
        return None

    def reconcile_process(self, principal, action_id: UUID, job_id: UUID, reason: str) -> SSHJob:
        if self._scan_scope is not None:
            return self._service.reconcile_quiescent_process(
                principal, action_id, job_id, reason, self._scope, self._scan_quiescent,
            )
        if self._account_scope is not None:
            return self._service.reconcile_quiescent_process(
                principal, action_id, job_id, reason, self._scope, self._account_quiescent,
            )
        if self._domain_scope is not None:
            return self._service.reconcile_quiescent_process(
                principal, action_id, job_id, reason, self._scope, self._domain_quiescent,
            )
        if self._ip_scope is not None:
            return self._service.reconcile_quiescent_process(
                principal, action_id, job_id, reason, self._scope, self._ip_quiescent,
            )
        if self._scope is None:
            raise ResponseForbidden("Windows SSH reconciliation is unavailable")
        return self._service.reconcile_quiescent_process(
            principal, action_id, job_id, reason, self._process_fixture,
            lambda claim: self._observe_process(claim, monotonic() + _PROCESS_OPERATION_TIMEOUT)["status"] == "absent",
        )

    def prepare_ip_reversal(self, principal, original_id: UUID, job_id: UUID, reason: str) -> SSHJob:
        return self._service.prepare_ip_reversal(
            principal, original_id, job_id, reason, self._ip_scope, self._observe_reversal_recovery,
        )

    def prepare_domain_reversal(self, principal, original_id: UUID, job_id: UUID, reason: str) -> SSHJob:
        return self._service.prepare_domain_reversal(
            principal, original_id, job_id, reason, self._domain_scope, self._observe_reversal_recovery,
        )

    def prepare_account_reversal(self, principal, original_id: UUID, job_id: UUID, reason: str) -> SSHJob:
        return self._service.prepare_account_reversal(
            principal, original_id, job_id, reason, self._account_scope, self._observe_reversal_recovery,
        )

    def _observe_reversal_recovery(self, claim, denied_job_id):
        deadline = monotonic() + (_IP_REVIEW_BUDGET if claim.plan.is_ip else _MITIGATION_OPERATION_TIMEOUT)
        options = {"denied_reversal": denied_job_id}
        if claim.plan.is_ip:
            verified = self._check_ip_postcondition(claim, deadline, review=False, **options)
        elif claim.plan.is_account:
            verified = self._verify_account(claim, deadline, **options) is not None
        else:
            verified = self._verify_domain(claim, deadline, **options) is not None
        return verified and monotonic() < deadline

    def _ip_operation(self, claim, deadline, phase, **timing):
        config = claim.device.configuration
        target = config.target(self._read_identity_path(claim.device))
        if claim.plan.is_account:
            operation = WindowsAccountOperation
            target = replace(target, probe_timeout=_MITIGATION_OPERATION_TIMEOUT)
            timing["scope"] = self._account_scope
        else:
            operation = WindowsIPOperation if claim.plan.is_ip else WindowsDomainOperation
            if phase is ProcessPhase.EXECUTE or (phase is ProcessPhase.OBSERVE and operation is WindowsDomainOperation):
                target = replace(target, probe_timeout=_MITIGATION_OPERATION_TIMEOUT)
            elif phase is ProcessPhase.OBSERVE:
                target = replace(target, probe_timeout=_IP_READ_TIMEOUT)
            elif phase is ProcessPhase.PREPARE and operation is WindowsIPOperation:
                target = replace(target, probe_timeout=_IP_PREPARE_TIMEOUT)
        request = operation(claim.plan, claim.job.job_id, claim.original_job_id or claim.job.job_id,
                            config.expected_sid, phase, **timing)
        return self._transport.windows_ip_operation(target, request, budget_seconds=deadline - monotonic())

    def _ip_inventory(self, claim, deadline):
        config = claim.device.configuration
        target = config.target(self._read_identity_path(claim.device))
        if claim.plan.is_ip:
            target = replace(target, probe_timeout=_IP_READ_TIMEOUT)
        request = WindowsMitigationInventoryRequest(claim.plan, config.expected_sid)
        return self._transport.windows_mitigation_inventory(target, request, budget_seconds=deadline - monotonic())

    def _execute_ip(self, claim, deadline):
        # Stop effect-capable work early enough for independent read-back.
        execute_deadline = deadline - _IP_VERIFY_RESERVE
        prepare_deadline = execute_deadline - _IP_EXECUTE_RESERVE
        inventory = _prepare_read(claim, "inventory", deadline, lambda limit: self._ip_inventory(claim, limit),
                                  retry_before=prepare_deadline - _IP_PREPARE_TIMEOUT)
        with _preflight_stage(claim, "inventory_policy"):
            claim.plan.firewall_commands(inventory)
        timing = _prepare_read(
            claim, "endpoint_prepare", prepare_deadline,
            lambda limit: ProcessTiming(**self._ip_operation(claim, limit, ProcessPhase.PREPARE)),
        )
        with _preflight_stage(claim, "authorization_before_execute"):
            if not self._service._may_start(claim, self._scope):
                raise ProcessPreparationDenied
        with _preflight_stage(claim, "timing_cutoff"):
            if execute_deadline - monotonic() < _IP_EXECUTE_RESERVE:
                raise TimeoutError
            cutoff = timing.cutoff(execute_deadline)
        self._ip_operation(claim, execute_deadline, ProcessPhase.EXECUTE, timing=timing, cutoff=cutoff)

    def _check_ip_postcondition(self, claim, deadline, *, review: bool, **options) -> bool:
        purpose = "quiescence" if review else "verification"
        stage = "claim"
        expected = "absent" if review or claim.plan.reversal else "owned"
        try:
            try:
                if review and not claim.plan.reversal:
                    options["review_missing_primary"] = True
                observed = _read_postcondition(
                    claim, deadline, "ip_claim", lambda: self._ip_operation(claim, deadline, ProcessPhase.OBSERVE, **options),
                )["status"]
            except IPObservationError as error:
                if not (review and claim.plan.reversal and error.args == ("claim_marker",)):
                    raise
                observed = self._ip_operation(
                    claim, deadline, ProcessPhase.OBSERVE, review_missing_reversal=True,
                )["status"]
            if observed != expected:
                reason = "owned_state_mismatch"
            else:
                stage = "inventory"
                inventory = _read_postcondition(claim, deadline, "ip_inventory",
                                                lambda: self._ip_inventory(claim, deadline))
                matched = (windows_ip_block_absent(inventory.active, inventory.persistent, claim.plan.rules())
                           if review else claim.plan.firewall_postcondition(inventory))
                if monotonic() >= deadline:
                    reason = "timeout"
                elif matched:
                    return True
                else:
                    reason = "postcondition_mismatch"
        except IPObservationError as error:
            reason = error.args[0]
        except OSError as error:
            status = next((item for item in ProbeStatus if error.args == (item.value,)), None)
            if isinstance(error, TimeoutError) or status in (ProbeStatus.PROBE_TIMEOUT, ProbeStatus.CONNECTION_TIMEOUT):
                reason = "timeout"
            elif status is not None:
                reason = f"transport_{status.value}"
            else:
                reason = "transport_unavailable"
        except (KeyError, ValueError, TypeError, RecursionError):
            reason = "invalid_reply"
        logging.getLogger(__name__).warning("SSH IP %s job=%s stage=%s reason=%s",
                                           purpose, claim.job.job_id, stage, reason)
        return False

    def _verify_ip(self, claim, deadline):
        if self._check_ip_postcondition(claim, deadline, review=False):
            job = claim.job
            return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, ExecutionState.SUCCEEDED, uuid4())
        return None

    def _ip_quiescent(self, claim):
        return self._check_ip_postcondition(claim, monotonic() + _IP_REVIEW_BUDGET, review=True)

    def _execute_domain(self, claim, deadline):
        # Preserve the existing operation caps for execution and independent verification after a retry.
        retry_before = deadline - 2 * _MITIGATION_OPERATION_TIMEOUT
        before = _prepare_read(claim, "inventory", deadline, lambda limit: self._ip_inventory(claim, limit),
                               retry_before=retry_before - _PROCESS_OPERATION_TIMEOUT)
        with _preflight_stage(claim, "inventory_policy"):
            if before.state != ("owned" if claim.plan.reversal else "absent"):
                raise ValueError("independent hosts inventory conflicts with requested change")
        timing = _prepare_read(
            claim, "endpoint_prepare", deadline,
            lambda limit: ProcessTiming(**self._ip_operation(claim, limit, ProcessPhase.PREPARE)),
            retry_before=retry_before,
        )
        with _preflight_stage(claim, "authorization_before_execute"):
            if not self._service._may_start(claim, self._scope):
                raise ProcessPreparationDenied
        with _preflight_stage(claim, "timing_cutoff"):
            cutoff = timing.cutoff(deadline)
        result = self._ip_operation(claim, deadline, ProcessPhase.EXECUTE, timing=timing, cutoff=cutoff,
                                    expected_unrelated=before.unrelated_sha256)
        if result["status"] == "precondition_failed":
            _log_preflight(claim, "execute_precondition", "precondition_rejected")
            raise ProcessPreparationDenied

    def _verify_domain(self, claim, deadline, **options):
        result = self._observe_domain(claim, deadline, **options)
        before = WindowsHostsInventory("owned" if claim.plan.reversal else "absent", result["baseline"])
        after = WindowsHostsInventory(result["state"], result["unrelated_sha256"])
        if claim.plan.domain_postcondition(before, after):
            job = claim.job
            return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, ExecutionState.SUCCEEDED, uuid4())
        reason = "hosts_state_mismatch" if after.state != ("absent" if claim.plan.reversal else "owned") else "baseline_mismatch"
        logging.getLogger(__name__).warning("SSH domain observation job=%s reason=%s", claim.job.job_id, reason)
        return None

    def _observe_domain(self, claim, deadline, **options):
        try:
            return _read_postcondition(
                claim, deadline, "domain_observe",
                lambda: self._ip_operation(claim, deadline, ProcessPhase.OBSERVE, **options),
            )
        except DomainObservationError as error:
            logging.getLogger(__name__).warning("SSH domain observation job=%s reason=%s", claim.job.job_id, error)
            raise
        except (ValueError, RecursionError):
            logging.getLogger(__name__).warning("SSH domain observation job=%s reason=invalid_reply", claim.job.job_id)
            raise

    def _domain_quiescent(self, claim):
        result = self._observe_domain(claim, monotonic() + 30, missing_record_review=not claim.plan.reversal)
        return result.get("state") == "absent" or result == {"quiescence": "no_record_no_owned_state"}

    def _execute_account(self, claim, deadline):
        timing = _prepare_read(
            claim, "endpoint_prepare", deadline,
            lambda limit: ProcessTiming(**self._ip_operation(claim, limit, ProcessPhase.PREPARE)),
            retry_before=deadline - 2 * _MITIGATION_OPERATION_TIMEOUT,
        )
        with _preflight_stage(claim, "authorization_before_execute"):
            if not self._service._may_start(claim, self._scope):
                raise ProcessPreparationDenied
        with _preflight_stage(claim, "timing_cutoff"):
            cutoff = timing.cutoff(deadline)
        result = self._ip_operation(claim, deadline, ProcessPhase.EXECUTE, timing=timing, cutoff=cutoff)
        if result["status"] == "precondition_failed":
            _log_preflight(claim, "execute_precondition", "precondition_rejected")
            raise ProcessPreparationDenied

    def _verify_account(self, claim, deadline, **options):
        result = _read_postcondition(
            claim, deadline, "account_observe", lambda: self._ip_operation(claim, deadline, ProcessPhase.OBSERVE, **options),
        )
        if (result["sid"] == claim.spec.parameters.account_id
                and result["status"] == ("open" if claim.plan.reversal else "owned")):
            job = claim.job
            return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, ExecutionState.SUCCEEDED, uuid4())
        return None

    def _account_quiescent(self, claim):
        result = self._ip_operation(claim, monotonic() + 30, ProcessPhase.OBSERVE)
        return result == {"status": "open", "sid": claim.spec.parameters.account_id}

    def _scan_operation(self, phase, claim, deadline, *, review_timeout=None, **timing):
        config = claim.device.configuration
        target = config.target(self._read_identity_path(claim.device))
        if phase is ProcessPhase.EXECUTE:
            target = replace(target, probe_timeout=120)
        elif timing.get("restart_review"):
            target = replace(target, probe_timeout=_SCAN_RESTART_REVIEW_TIMEOUT)
        elif review_timeout is not None:
            target = replace(target, probe_timeout=review_timeout)
        request = WindowsScanOperation(phase, claim.job.job_id, self._scan_scope, claim.spec,
                                       config.expected_sid, **timing)
        return self._transport.windows_scan(target, request, budget_seconds=deadline - monotonic())

    def _execute_scan(self, claim, deadline):
        timing = _prepare_read(
            claim, "endpoint_prepare", deadline,
            lambda limit: self._scan_operation(ProcessPhase.PREPARE, claim, limit),
            retry_before=deadline - _SCAN_VERIFY_RESERVE - _PROCESS_OPERATION_TIMEOUT,
        )
        with _preflight_stage(claim, "authorization_before_execute"):
            if not self._service._may_start(claim, self._scan_scope):
                raise ProcessPreparationDenied
        with _preflight_stage(claim, "timing_cutoff"):
            # Reserve time for the independent event query and database completion.
            cutoff = timing.cutoff(deadline - _SCAN_VERIFY_RESERVE)
        exit_code = self._scan_operation(ProcessPhase.EXECUTE, claim, deadline, timing=timing, cutoff=cutoff)
        if exit_code != 0:
            logging.getLogger(__name__).warning("SSH Defender job=%s stage=execute exit_code=%s",
                                               claim.job.job_id, "wait_timeout" if exit_code is None else exit_code)
            raise OSError("Defender command did not return success")

    def _verify_scan(self, claim, deadline):
        # Leave time for the worker to persist an inconclusive verification.
        observation_deadline = deadline - 3
        interval = 1
        while monotonic() < observation_deadline:
            observation = _read_postcondition(
                claim, observation_deadline, "scan_events",
                lambda: self._scan_operation(ProcessPhase.OBSERVE, claim, observation_deadline, security_fallback=True),
            )
            if observation is not None:
                job = claim.job
                state = ExecutionState.SUCCEEDED if observation.completed else ExecutionState.FAILED
                return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, state,
                                         observation.evidence_id, observation.findings)
            remaining = observation_deadline - monotonic()
            if remaining > 0:
                sleep(min(interval, remaining))
                interval = min(interval * 2, 5)
        logging.getLogger(__name__).warning(
            "SSH Defender job=%s stage=observe exit_code=0 reason=no_matching_terminal_evidence", claim.job.job_id,
        )
        return None

    def _scan_quiescent(self, claim, sampled_at):
        logger = logging.getLogger(__name__)
        job_id = claim.job.job_id
        terminal_started = monotonic()
        # This outcome is recorded only after the native executor returned zero.
        security_review = claim.job.outcome_code == "verification_unavailable"
        terminal_timeout = 20 if security_review else _SCAN_TERMINAL_REVIEW_TIMEOUT
        terminal_deadline = terminal_started + terminal_timeout
        try:
            observation = self._scan_operation(ProcessPhase.OBSERVE, claim, terminal_deadline,
                                               security_fallback=security_review, review_timeout=terminal_timeout)
        except OSError as error:
            logger.warning("SSH scan quiescence job=%s stage=terminal_query reason=%s",
                           job_id, _scan_review_error(error))
            observation = None
        except ValueError:
            logger.warning("SSH scan quiescence job=%s stage=terminal_query reason=invalid_evidence", job_id)
            raise
        if observation is not None:
            if monotonic() >= terminal_deadline:
                logger.warning("SSH scan quiescence job=%s stage=terminal_query reason=observation_deadline", job_id)
                return None
            if observation.findings.evidence_source == "windows_security":
                findings = observation.findings
                if not claim.job.claimed_at <= findings.started_at <= findings.finished_at < claim.job.claim_expires_at:
                    logger.warning("SSH scan quiescence job=%s stage=terminal_query reason=outside_claim", job_id)
                    return None
                return "security_terminal_event"
            return "defender_terminal_event"

        restart_started = monotonic()
        restart_deadline = restart_started + _SCAN_RESTART_REVIEW_TIMEOUT
        try:
            uptime_ms = self._scan_operation(ProcessPhase.OBSERVE, claim, restart_deadline, restart_review=True)
        except (OSError, ValueError) as error:
            logger.warning("SSH scan quiescence job=%s stage=restart_read reason=%s terminal_elapsed_ms=%d elapsed_ms=%d",
                           job_id, _scan_review_error(error),
                           (restart_started - terminal_started) * 1000,
                           (monotonic() - restart_started) * 1000)
            raise
        if monotonic() >= restart_deadline:
            logger.warning("SSH scan quiescence job=%s stage=restart_read reason=observation_deadline", job_id)
            return None
        # The database sample precedes the remote uptime observation. The subtraction
        # provides a lower bound on boot time without trusting endpoint wall time.
        boot_lower_bound = sampled_at - timedelta(milliseconds=uptime_ms, seconds=2)
        if boot_lower_bound <= claim.job.claim_expires_at:
            logger.warning("SSH scan quiescence job=%s stage=restart_proof reason=boot_not_proven_after_claim "
                           "boot_lower_bound=%s claim_expires_at=%s",
                           job_id, boot_lower_bound.isoformat(), claim.job.claim_expires_at.isoformat())
            return None
        return "verified_restart"

    def process_once(self, *, action_id: UUID | None = None) -> SSHJob | None:
        if self._scope is not None and action_id is None:
            raise ValueError("one explicit disposable Windows action is required")
        recovered = self._service.reconcile_expired(action_id=action_id)
        if recovered is not None or not self._supported:
            return recovered
        before_claim = monotonic()
        claim = self._service._claim(self._supported, self._owner, action_id=action_id, scope=self._scope)
        if claim is None:
            return None
        job = claim.job
        deadline = before_claim + (job.claim_expires_at - job.claimed_at).total_seconds()
        if monotonic() >= deadline:
            _log_preflight(claim, "deadline_before_probe", "claim_deadline_elapsed")
            return self._service._finish(claim, ExecutionState.FAILED, "preflight_denied")
        probe = self.probe(claim.device, budget_seconds=deadline - monotonic())
        if probe.status is not ProbeStatus.VERIFIED:
            _log_preflight(claim, "initial_probe", probe.status.value)
            code = "identity_mismatch" if probe.status is ProbeStatus.IDENTITY_MISMATCH else "preflight_denied"
            return self._service._finish(claim, ExecutionState.FAILED, code)
        if monotonic() >= deadline:
            _log_preflight(claim, "deadline_after_probe", "claim_deadline_elapsed")
            return self._service._finish(claim, ExecutionState.FAILED, "preflight_denied")
        ready = (self._service._may_start(claim) if self._scope is None or self._process_fixture is not None
                 else self._service._may_start(claim, self._scope))
        if not ready or monotonic() >= deadline:
            if not ready:
                _log_preflight(claim, "authorization_after_probe", "authorization_denied")
            else:
                _log_preflight(claim, "deadline_after_authorization", "claim_deadline_elapsed")
            return self._service._finish(claim, ExecutionState.FAILED, "preflight_denied")

        handler = self._handlers[claim.spec.action_type]
        try:
            handler.execute(claim, deadline)
        except ProcessPreparationDenied:
            return self._service._finish(claim, ExecutionState.FAILED, "preflight_denied")
        except MitigationExecutionError as error:
            logging.getLogger(__name__).warning("SSH mitigation execution job=%s reason=%s", claim.job.job_id, error)
            return self._service._finish(claim, ExecutionState.UNKNOWN, "executor_unavailable")
        except Exception:
            # An exception cannot establish whether work reached the remote side.
            if claim.spec.action_type in IP_ACTIONS | DOMAIN_ACTIONS:
                logging.getLogger(__name__).warning("SSH mitigation execution job=%s reason=unexpected_or_invalid_reply", claim.job.job_id)
            return self._service._finish(claim, ExecutionState.UNKNOWN, "executor_unavailable")
        if monotonic() >= deadline:
            return self._service._finish(claim, ExecutionState.UNKNOWN, "claim_expired")
        try:
            proof = handler.verify(claim, deadline)
        except Exception as error:
            if monotonic() >= deadline:
                _log_verification(claim, "observe", "claim_deadline_elapsed")
                return self._service._finish(claim, ExecutionState.UNKNOWN, "claim_expired")
            _log_verification(claim, "observe", _observation_failure(error))
            return self._service._finish(claim, ExecutionState.UNKNOWN, "verification_unavailable")
        if monotonic() >= deadline:
            _log_verification(claim, "evidence", "claim_deadline_elapsed")
            return self._service._finish(claim, ExecutionState.UNKNOWN, "claim_expired")
        if proof is None:
            _log_verification(claim, "postcondition", "not_verified")
            return self._service._finish(claim, ExecutionState.UNKNOWN, "verification_unavailable")
        if type(proof) is not SSHVerifiedResult or not proof.matches(claim):
            _log_verification(claim, "evidence", "claim_binding_mismatch")
            return self._service._finish(claim, ExecutionState.UNKNOWN, "verification_rejected")
        metadata = {"scan_findings": proof.scan_findings} if proof.scan_findings is not None else {}
        return self._service._finish(claim, proof.state, DEFINITIVE_OUTCOMES[proof.state], proof.evidence_id, **metadata)

    def run(self, stop: Event) -> None:
        """Process at most one job or reconciliation per cycle."""
        while not stop.is_set():
            try:
                self.process_once()
            except ResponseStorageError:
                stop.wait(5)
            else:
                stop.wait(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--probe-device", type=UUID)
    operation.add_argument("--process-disposable-action", type=UUID)
    parser.add_argument("--public-keys", required=True, type=Path)
    args = parser.parse_args()
    try:
        service = SSHExecutionService(connect=_configured_connection())
        if args.process_disposable_action is not None:
            worker = SSHResponseWorker.disposable_windows(service, args.public_keys)
            job = worker.process_once(action_id=args.process_disposable_action)
            if job is None:
                print(json.dumps({"status": "no_eligible_claim"}))
                return 2
            result = {"job_id": str(job.job_id), "state": job.state, "outcome_code": job.outcome_code}
            if worker._scan_scope is not None and job.evidence_id is not None:
                result["evidence_id"] = str(job.evidence_id)
            print(json.dumps(result))
            return 0 if job.state == "SUCCEEDED" else 2
        result = SSHResponseWorker(service, args.public_keys).probe(service.probe_configuration(args.probe_device))
    except (ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError):
        print(json.dumps({"status": "device_or_storage_unavailable"}))
        return 2
    except (KeyError, ValueError, OSError, WorkerConnectionConfigurationError):
        print(json.dumps({"status": "invalid_configuration"}))
        return 2
    print(json.dumps(asdict(result)))
    return 0 if result.status is ProbeStatus.VERIFIED else 2


if __name__ == "__main__":
    raise SystemExit(main())
