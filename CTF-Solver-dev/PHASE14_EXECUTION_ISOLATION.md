# Phase 14 — Windows execution isolation and resource management

## Scope

This increment adds a constrained supervisor for registered external analysis tools. It does not enable execution of uploaded challenge binaries or checker scripts. The service remains loopback-only and all executable calls are made with a validated absolute executable path, an argument array, and `shell=False`.

## Process boundary

On Windows, the supervisor creates the child suspended, assigns it to a Windows Job Object, then resumes it. The Job Object enforces per-process memory, per-process CPU time, active process count, and kill-on-job-close. It owns timeout and cancellation termination so descendants in the job are terminated with the parent. Output is drained concurrently and bounded. Each operation receives a temporary workspace with input/output/temp directories; staged input is copied read-only, and workspace output is monitored for application-level byte/file limits and reparse points. Temporary operation workspaces are removed after execution.

The supported execution path is intentionally limited to registered external-tool operations. Operations classified as untrusted are rejected. Windows batch and command files are not launched because that would require a command interpreter. Investigation disassembly is enabled only if the registered `objdump` executable is validated and the Windows supervisor is available.

## Boundaries and residual risk

The Job Object is a resource-control boundary, not a complete sandbox. Windows Job Objects do not prevent network access or constrain arbitrary filesystem reads/writes. Workspace output quotas are monitored by the application and are not a kernel-enforced disk quota; a fast writer can exceed the configured amount before detection. Environment filtering reduces inherited state but does not create a restricted token. Accordingly, challenge checkers and uploaded executables remain disabled. Capabilities report `network_isolation: false` and `filesystem_sandbox: false`.

The supervisor refuses to claim hard isolation when Job Object setup is unavailable. Non-Windows hosts return `isolation_unsupported`; there is no silent subprocess fallback. Python specialist analyzers still run in-process and their investigation deadline is cooperative. Cancellation can stop supervised processes promptly, but cannot preempt a Python parser while it is executing.

## Checker lifecycle

Checker discovery is descriptive only. It records candidate paths and hashes; bounded inspection records metadata and a hash without importing or executing the file. The lifecycle distinguishes discovery, inspection, approval, execution in approved isolation, and result verification. Execution approval returns blocked because filesystem and network isolation are not implemented. No challenge checker is run and no candidate flag is marked verified.

## Validation

`tests/test_execution_engine.py` exercises Windows Job Object setup and limits with harmless child programs, `shell=False`, timeout/cancellation, child cleanup, bounded output, workspace cleanup and limits, read-only staging, path containment, environment filtering, and refusal when isolation is unavailable. Investigation and MCP tests exercise operation cancellation/state and the service integration. These tests validate the current host and synthetic programs only; they do not establish a security sandbox for arbitrary malicious code.
