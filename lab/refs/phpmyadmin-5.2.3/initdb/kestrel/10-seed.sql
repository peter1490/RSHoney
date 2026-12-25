-- Persona kestrel: the second installation. Differs from persona northwind in every identity.
-- Loaded once by the official image's entrypoint on first start. Lab-only passwords of a
-- fictional organisation.
CREATE DATABASE kestrel_metrics CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci;

USE kestrel_metrics;
CREATE TABLE sites (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  region VARCHAR(80) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE readings (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  site_id INT UNSIGNED NOT NULL,
  taken_at DATETIME NOT NULL,
  value DECIMAL(12,3) NOT NULL,
  FOREIGN KEY (site_id) REFERENCES sites(id)
) ENGINE=InnoDB;
INSERT INTO sites (name, region) VALUES ('Lyon Part-Dieu', 'Auvergne-Rhone-Alpes'), ('Nantes Quai', 'Pays de la Loire');
INSERT INTO readings (site_id, taken_at, value) VALUES
  (1, '2025-11-02 17:05:41', 12.400), (2, '2025-11-02 17:05:41', 9.875);

CREATE USER 'amartin'@'%' IDENTIFIED BY 'Kestrel2020!';
CREATE USER 'tnguyen'@'%' IDENTIFIED BY 'azerty123';
CREATE USER 'jdubois'@'%' IDENTIFIED BY 'Lyon69003!';
CREATE USER 'etl_job'@'%' IDENTIFIED BY 'etl-2025';
GRANT ALL PRIVILEGES ON kestrel_metrics.* TO 'amartin'@'%';
GRANT SELECT ON kestrel_metrics.* TO 'tnguyen'@'%';
GRANT ALL PRIVILEGES ON *.* TO 'jdubois'@'%' WITH GRANT OPTION;
GRANT INSERT, SELECT ON kestrel_metrics.* TO 'etl_job'@'%';
FLUSH PRIVILEGES;
