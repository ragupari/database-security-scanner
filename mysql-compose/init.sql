CREATE DATABASE IF NOT EXISTS testdb;
USE testdb;

DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (full_name, email) VALUES
('Alice Silva', 'alice@example.com'),
('Bob Perera', 'bob@example.com'),
('Chanuka Jay', 'chanuka@example.com');

DROP TABLE IF EXISTS orders;
CREATE TABLE orders (
  id INT PRIMARY KEY AUTO_INCREMENT,
  user_id INT NOT NULL,
  item VARCHAR(100) NOT NULL,
  amount DECIMAL(10,2) NOT NULL,
  ordered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT INTO orders (user_id, item, amount) VALUES
(1, 'USB-C Cable', 1490.00),
(2, 'Mechanical Keyboard', 18990.00),
(3, '32GB MicroSD', 2490.00),
(1, 'HDMI Adapter', 2990.00);
