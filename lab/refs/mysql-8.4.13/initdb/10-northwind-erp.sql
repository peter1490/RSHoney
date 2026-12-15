-- Persona northwind: a small order database for the "erp_app" account.
-- Loaded once by the official image's entrypoint on first start.
USE northwind_erp;
CREATE TABLE customers (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  city VARCHAR(80) NOT NULL,
  email VARCHAR(160) NOT NULL,
  created_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE orders (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  customer_id INT UNSIGNED NOT NULL,
  ordered_at DATETIME NOT NULL,
  total_gbp DECIMAL(10,2) NOT NULL,
  FOREIGN KEY (customer_id) REFERENCES customers(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
INSERT INTO customers (name, city, email, created_at) VALUES
  ('The Daily Grind', 'Brighton', 'orders@dailygrind.example', '2019-05-02 10:11:00'),
  ('Hotel Marlowe', 'London', 'purchasing@hotelmarlowe.example', '2020-02-17 08:40:00'),
  ('Greenleaf Grocers', 'Leeds', 'buying@greenleaf.example', '2023-09-29 15:05:00');
INSERT INTO orders (customer_id, ordered_at, total_gbp) VALUES
  (1, '2026-01-06 09:12:00', 412.80), (2, '2026-01-07 11:30:00', 1290.00),
  (1, '2026-02-03 08:55:00', 398.40), (3, '2026-02-11 14:20:00', 640.25);
