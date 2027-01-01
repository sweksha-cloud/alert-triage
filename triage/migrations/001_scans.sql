create table scans (
  id uuid primary key default gen_random_uuid(),
  request_key text not null unique,          -- the same webhook delivered twice makes one scan
  repo text not null,
  commit_sha text not null default '',
  status text not null default 'queued' check (status in ('queued', 'running', 'done', 'dead')),
  attempts int not null default 0,
  run_after timestamptz not null default now(),
  lease_until timestamptz,
  worker text,
  error text not null default '',
  result jsonb,
  created timestamptz not null default now(),
  finished timestamptz
);
create index scans_waiting on scans (run_after) where status = 'queued';
create index scans_leases on scans (lease_until) where status = 'running';
