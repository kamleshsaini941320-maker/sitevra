CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,

    name TEXT NOT NULL,

    business TEXT DEFAULT '',

    email TEXT NOT NULL,

    type TEXT DEFAULT '',

    budget TEXT DEFAULT '',

    deadline TEXT DEFAULT '',

    requirements TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'New',

    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_orders_created
ON orders(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_orders_status
ON orders(status);
