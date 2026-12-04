CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL,
  plan text DEFAULT 'free',
  created_at timestamptz DEFAULT now()
);
