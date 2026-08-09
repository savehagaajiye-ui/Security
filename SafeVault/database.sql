-- database.sql
-- SafeVault users table schema (Activity 1 + Activity 2)

CREATE TABLE IF NOT EXISTS Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(100) NOT NULL,
    Email VARCHAR(100) NOT NULL,
    PasswordHash VARCHAR(255) NOT NULL,
    Role VARCHAR(20) NOT NULL DEFAULT 'User',
    UNIQUE KEY uk_users_username (Username),
    UNIQUE KEY uk_users_email (Email)
);
