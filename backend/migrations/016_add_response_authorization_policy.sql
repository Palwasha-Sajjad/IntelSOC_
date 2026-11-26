-- Current trusted policy. Updates serialize on this row and are audited
-- transactionally through auth_audit_logs, which already supports admin events
-- independent of any response action.
CREATE TABLE public.response_policies (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision BIGINT NOT NULL CHECK (revision > 0),
    settings JSONB NOT NULL CHECK (
        jsonb_typeof(settings) = 'object'
        AND (settings -> 'automatic_response_enabled') IS NOT DISTINCT FROM 'false'::jsonb
    ),
    updated_by UUID REFERENCES public.users(user_id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() CHECK (isfinite(updated_at)),
    CHECK ((revision = 1) = (updated_by IS NULL))
);

INSERT INTO public.response_policies (revision, settings) VALUES (1, '
{
    "automatic_response_enabled": false,
    "delegated_analyst_approval": false,
    "analyst_allowed_actions": [],
    "analyst_max_block_seconds": 1800,
    "analyst_non_destructive_scan_profiles": [],
    "analyst_device_criticalities": [
        "low",
        "medium"
    ],
    "analyst_unblock_ip_enabled": false,
    "allowed_actions": [
        "block_ip",
        "kill_process",
        "lock_user",
        "isolate_host",
        "sinkhole_domain",
        "scan_endpoint",
        "unblock_ip",
        "unlock_user",
        "unisolate_host",
        "unsinkhole_domain"
    ],
    "allowed_device_criticalities": [
        "low",
        "medium",
        "high"
    ],
    "max_temporary_mitigation_seconds": 2147483647,
    "protected_networks": [],
    "protected_management_endpoints": {
        "networks": [],
        "domains": []
    },
    "protected_recovery_endpoints": {
        "networks": [],
        "domains": []
    },
    "protected_device_ids": [],
    "protected_executables": [],
    "protected_accounts": [],
    "protected_domains": [],
    "future_automatic_response": {
        "risk_threshold": 85,
        "block_duration_seconds": 1800,
        "max_actions_per_minute": null,
        "deduplication_seconds": null
    }
}
'::jsonb);

ALTER TABLE public.response_approvals
    DROP CONSTRAINT response_approvals_actor_type_check,
    DROP CONSTRAINT response_approvals_check,
    ADD COLUMN authorization_policy_revision BIGINT CHECK (authorization_policy_revision > 0),
    ADD CONSTRAINT response_approvals_actor_identity_check CHECK (
        (actor_type = 'administrator' AND actor_user_id IS NOT NULL AND policy_revision IS NULL)
        OR (actor_type = 'analyst' AND actor_user_id IS NOT NULL
            AND policy_revision IS NULL AND authorization_policy_revision IS NOT NULL)
        OR (actor_type = 'policy' AND actor_user_id IS NULL AND policy_revision IS NOT NULL
            AND btrim(policy_revision) <> '' AND decision = 'approved' AND authorization_policy_revision IS NULL)
    );
