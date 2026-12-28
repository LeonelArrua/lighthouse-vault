CREATE TABLE IF NOT EXISTS customers (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    tax_id TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS invoices (
    id SERIAL PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    amount NUMERIC(12, 2) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO customers (name, tax_id) VALUES
    ('PyME Norte SRL', '30-71000001-9'),
    ('Distribuidora Sur SA', '30-71000002-7')
ON CONFLICT (tax_id) DO NOTHING;

INSERT INTO invoices (customer_id, amount)
SELECT c.id, v.amount
FROM (VALUES
    ('30-71000001-9', 12500.50),
    ('30-71000002-7', 8430.00),
    ('30-71000001-9', 4200.00)
) AS v(tax_id, amount)
JOIN customers c ON c.tax_id = v.tax_id
WHERE NOT EXISTS (SELECT 1 FROM invoices);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'backup_ro') THEN
        CREATE ROLE backup_ro WITH LOGIN PASSWORD 'lab_backup_ro_pass';
    END IF;
END
$$;

GRANT pg_read_all_data TO backup_ro;
