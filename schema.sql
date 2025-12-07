CREATE DATABASE IF NOT EXISTS secure_demo
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE secure_demo;
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL,
    egn_enc BLOB NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

USE secure_demo;
ALTER TABLE users
    ADD COLUMN egn_hash VARBINARY(32) NOT NULL AFTER egn_enc,
    ADD CONSTRAINT uq_users_email UNIQUE (email),
    ADD CONSTRAINT uq_users_egn_hash UNIQUE (egn_hash);
