ALTER TABLE public.response_ssh_jobs
    ADD COLUMN execution_scope_digest VARCHAR(64) CHECK (execution_scope_digest ~ '^[0-9a-f]{64}$'),
    ADD COLUMN reconciled_at TIMESTAMPTZ,
    ADD COLUMN reconciled_by UUID REFERENCES public.users (user_id),
    ADD COLUMN reconciliation_observation VARCHAR(40),
    ADD CONSTRAINT response_ssh_quiescence_fields CHECK (
        (reconciled_at IS NULL AND reconciled_by IS NULL AND reconciliation_observation IS NULL)
        OR ((state = 'UNKNOWN' AND reconciled_at IS NOT NULL AND isfinite(reconciled_at)
             AND reconciled_at >= finished_at AND reconciled_at >= claim_expires_at
             AND reconciled_by IS NOT NULL AND execution_scope_digest IS NOT NULL
             AND reconciliation_observation = 'claim_quiescent_target_absent') IS TRUE)
    );

DROP INDEX public.uq_response_ssh_device_unresolved;
CREATE UNIQUE INDEX uq_response_ssh_device_unresolved
    ON public.response_ssh_jobs (device_id)
    WHERE state = 'CLAIMED' OR (state = 'UNKNOWN' AND reconciled_at IS NULL);
