-- Persona northwind: the databases and accounts a trading company's database server would hold.
-- Loaded once by the official image's entrypoint on first start, deterministically: no value
-- depends on the time of the run. Lab-only passwords of a fictional organisation.
CREATE DATABASE northwind_erp CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci;
CREATE DATABASE northwind_web CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci;

USE northwind_erp;
CREATE TABLE customers (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  city VARCHAR(80) NOT NULL,
  email VARCHAR(160) NOT NULL,
  created_at DATETIME NOT NULL
) ENGINE=InnoDB;
CREATE TABLE products (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  sku VARCHAR(24) NOT NULL UNIQUE,
  name VARCHAR(120) NOT NULL,
  price_gbp DECIMAL(10,2) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE orders (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  customer_id INT UNSIGNED NOT NULL,
  ordered_at DATETIME NOT NULL,
  total_gbp DECIMAL(10,2) NOT NULL,
  FOREIGN KEY (customer_id) REFERENCES customers(id)
) ENGINE=InnoDB;
INSERT INTO customers (name, city, email, created_at) VALUES
  ('The Daily Grind', 'Brighton', 'orders@dailygrind.example', '2019-05-02 10:11:00'),
  ('Hotel Marlowe', 'London', 'purchasing@hotelmarlowe.example', '2020-02-17 08:40:00'),
  ('Greenleaf Grocers', 'Leeds', 'buying@greenleaf.example', '2023-09-29 15:05:00');
INSERT INTO products (sku, name, price_gbp) VALUES
  ('COF-BR-SUP-1KG', 'Brazil Arabica Supremo, 1 kg', 14.20),
  ('TEA-DA-FF-250G', 'Darjeeling first flush, 250 g', 11.75),
  ('TEA-JP-SEN-100G', 'Shizuoka sencha, 100 g', 9.90);
INSERT INTO orders (customer_id, ordered_at, total_gbp) VALUES
  (1, '2026-01-06 09:12:00', 412.80), (2, '2026-01-07 11:30:00', 1290.00),
  (1, '2026-02-03 08:55:00', 398.40), (3, '2026-02-11 14:20:00', 640.25);

USE northwind_web;
CREATE TABLE enquiries (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  received_at DATETIME NOT NULL,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(160) NOT NULL,
  message TEXT NOT NULL
) ENGINE=InnoDB;
INSERT INTO enquiries (received_at, name, email, message) VALUES
  ('2026-02-24 12:03:00', 'Priya Shah', 'priya@example.org', 'Do you ship the sencha to Ireland?');

CREATE USER 'jsmith'@'%' IDENTIFIED BY 'Northwind2026!';
CREATE USER 'mlopez'@'%' IDENTIFIED BY 'Welcome123';
CREATE USER 'dpatel'@'%' IDENTIFIED BY 'P@ssw0rd-IT';
CREATE USER 'erp_app'@'%' IDENTIFIED BY 'erp-app-2026';
CREATE USER 'backup'@'%' IDENTIFIED BY 'backup-2022';
GRANT ALL PRIVILEGES ON northwind_erp.* TO 'jsmith'@'%';
GRANT ALL PRIVILEGES ON northwind_web.* TO 'jsmith'@'%';
GRANT SELECT ON northwind_erp.* TO 'mlopez'@'%';
GRANT ALL PRIVILEGES ON *.* TO 'dpatel'@'%' WITH GRANT OPTION;
GRANT SELECT, INSERT, UPDATE, DELETE ON northwind_erp.* TO 'erp_app'@'%';
GRANT SELECT, LOCK TABLES, SHOW VIEW ON *.* TO 'backup'@'%';
FLUSH PRIVILEGES;
