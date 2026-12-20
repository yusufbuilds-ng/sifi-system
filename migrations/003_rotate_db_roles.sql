-- Run with psql -v ON_ERROR_STOP=1 -v node_role=... -v node_pass=... -v py_role=... -v py_pass=...
DO $$
BEGIN
  EXECUTE format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'node_role', :'node_pass');
  EXECUTE format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'py_role', :'py_pass');
END
$$;
