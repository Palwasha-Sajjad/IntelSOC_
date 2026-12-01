-- Delivery is exclusive for the exact original and reversal execution attempts.
CREATE UNIQUE INDEX uq_response_execution_attempt_reversal_digest
    ON public.response_execution_attempts (attempt_id, action_id, authorization_digest);

CREATE TABLE public.response_reversal_exchanges (
    attempt_id UUID PRIMARY KEY,
    action_id UUID NOT NULL UNIQUE,
    original_action_id UUID NOT NULL UNIQUE,
    original_attempt_id UUID NOT NULL,
    original_authorization_digest VARCHAR(64) NOT NULL CHECK (original_authorization_digest ~ '^[a-f0-9]{64}$'),
    device_id UUID NOT NULL,
    credential_id UUID NOT NULL,
    journal_id UUID NOT NULL CHECK (journal_id <> '00000000-0000-0000-0000-000000000000'),
    approver_id UUID NOT NULL REFERENCES public.users(user_id),
    session_id UUID NOT NULL,
    offer BYTEA NOT NULL CHECK (octet_length(offer) BETWEEN 1 AND 4096),
    claim_authorization BYTEA CHECK (octet_length(claim_authorization) BETWEEN 1 AND 4096),
    completion BYTEA CHECK (octet_length(completion) BETWEEN 1 AND 2000),
    receipt_digest CHAR(64) CHECK (receipt_digest ~ '^[a-f0-9]{64}$'),
    CHECK (action_id <> original_action_id AND attempt_id <> original_attempt_id),
    CHECK ((receipt_digest IS NULL) = (completion IS NULL)),
    CHECK (completion IS NULL OR claim_authorization IS NOT NULL),
    FOREIGN KEY (attempt_id, action_id) REFERENCES public.response_execution_attempts (attempt_id, action_id),
    FOREIGN KEY (original_attempt_id, original_action_id, original_authorization_digest)
        REFERENCES public.response_execution_attempts (attempt_id, action_id, authorization_digest),
    FOREIGN KEY (action_id, device_id) REFERENCES public.response_actions (action_id, device_id),
    FOREIGN KEY (original_action_id, device_id) REFERENCES public.response_actions (action_id, device_id),
    FOREIGN KEY (credential_id, device_id) REFERENCES public.response_agent_credentials (credential_id, device_id)
);

CREATE INDEX idx_response_reversal_delivery
    ON public.response_reversal_exchanges (device_id, credential_id, journal_id);


CREATE FUNCTION public.preserve_response_reversal_exchange() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'response reversal exchanges cannot be removed';
    END IF;
    IF (to_jsonb(OLD) - ARRAY['claim_authorization','receipt_digest','completion'])
        IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['claim_authorization','receipt_digest','completion'])
        OR (OLD.claim_authorization IS NOT NULL AND OLD.claim_authorization IS DISTINCT FROM NEW.claim_authorization)
        OR (OLD.completion IS NOT NULL AND (OLD.completion, OLD.receipt_digest)
            IS DISTINCT FROM (NEW.completion, NEW.receipt_digest)) THEN
        RAISE EXCEPTION 'response reversal exchange history cannot be changed';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER preserve_response_reversal_exchange
    BEFORE UPDATE OR DELETE ON public.response_reversal_exchanges
    FOR EACH ROW EXECUTE FUNCTION public.preserve_response_reversal_exchange();

CREATE TRIGGER preserve_response_reversal_exchange_on_truncate
    BEFORE TRUNCATE ON public.response_reversal_exchanges
    FOR EACH STATEMENT EXECUTE FUNCTION public.preserve_response_reversal_exchange();
