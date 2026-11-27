-- Latest reported technical capabilities for a device, independent of policy and telemetry.
CREATE TABLE public.response_agent_state (
    device_id UUID PRIMARY KEY REFERENCES public.registered_devices (device_id),
    credential_id UUID NOT NULL,
    first_heartbeat_at TIMESTAMPTZ NOT NULL CHECK (isfinite(first_heartbeat_at)),
    last_heartbeat_at TIMESTAMPTZ NOT NULL CHECK (
        isfinite(last_heartbeat_at) AND last_heartbeat_at >= first_heartbeat_at
    ),
    agent_version VARCHAR(20) NOT NULL CHECK (agent_version ~ '^[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}$'),
    protocol_version SMALLINT NOT NULL CHECK (protocol_version = 1),
    platform VARCHAR(7) NOT NULL CHECK (platform IN ('windows', 'linux')),
    reported_capabilities TEXT[] NOT NULL CHECK (
        COALESCE(array_ndims(reported_capabilities), 1) = 1
        AND array_position(reported_capabilities, NULL) IS NULL
        AND reported_capabilities <@ ARRAY[
            'block_ip','kill_process','lock_user','isolate_host','sinkhole_domain','scan_endpoint'
        ]::TEXT[]
        AND cardinality(reported_capabilities) = (
            ('block_ip' = ANY(reported_capabilities))::INT
            + ('kill_process' = ANY(reported_capabilities))::INT
            + ('lock_user' = ANY(reported_capabilities))::INT
            + ('isolate_host' = ANY(reported_capabilities))::INT
            + ('sinkhole_domain' = ANY(reported_capabilities))::INT
            + ('scan_endpoint' = ANY(reported_capabilities))::INT
        )
    ),
    FOREIGN KEY (credential_id, device_id)
        REFERENCES public.response_agent_credentials (credential_id, device_id)
);
