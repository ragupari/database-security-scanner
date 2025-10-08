CREATE DATABASE IF NOT EXISTS testdb;
CREATE DATABASE IF NOT EXISTS testdb;
USE testdb;

DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE NOT NULL,
  credit_card_number VARCHAR(150) NOT NULL,
  card_brand VARCHAR(150) NOT NULL,
  card_expiry VARCHAR(150) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (full_name, email, credit_card_number, card_brand, card_expiry)
VALUES
('Alice Silva', 'alice@example.com', '4242424242424242', 'Visa', '12/2026'),
('Bob Perera',  'bob@example.com',   '5555555555554444', 'MasterCard', '11/2025'),
('Chanuka Jay', 'chanuka@example.com','4012888888881881', 'Visa', '08/2027');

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
