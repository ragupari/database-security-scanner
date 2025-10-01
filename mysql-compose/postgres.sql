CREATE DATABASE IF NOT EXISTS testdb;
USE testdb;

DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE NOT NULL,
  password TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (full_name, email, password) VALUES
('Alice Silva', 'alice@example.com', 'password'),
('Bob Perera', 'bob@example.com', 'qwerty'),
('Chanuka Jay', 'chanuka@example.com', 'letmein');

create table hashed_users(
	id SERIAL PRIMARY KEY,
	full_name TEXT NOT NULL,
	email VARCHAR(150) UNIQUE NOT NULL,
	password TEXT NOT NULL
);

INSERT INTO hashed_users (full_name, email, password) VALUES
('Alice Silva', 'alice@example.com', 'b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86'),
('Bob Perera', 'bob@example.com', '0dd3e512642c97ca3f747f9a76e374fbda73f9292823c0313be9d78add7cdd8f72235af0c553dd26797e78e1854edee0ae002f8aba074b066dfce1af114e32f8'),
('Chanuka Jay', 'chanuka@example.com', 'adfb6dd1ab1238afc37acd8ca24c1279f8d46f61907dd842faab35b0cc41c6e8ad84cbdbef4964b8334c22c4985c2387d53bc47e6c3d0940ac962f521a127d9f');

create table not_hashed_users(
	id SERIAL PRIMARY KEY,
	username TEXT NOT NULL,
	credential TEXT NOT NULL
);

INSERT INTO not_hashed_users (username, credential) VALUES
('alice', 'password123'),
('bob', 'qwerty'),
('charlie', 'letmein');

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
