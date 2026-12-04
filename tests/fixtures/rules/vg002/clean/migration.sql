CREATE TABLE invoices (
  id uuid PRIMARY KEY,
  amount integer NOT NULL
);

ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
