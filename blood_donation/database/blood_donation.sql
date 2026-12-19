-- ============================================================================
-- Blood Donation Registration Management System - MySQL Schema
-- Database: blood_donation_db
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `blood_donation_db`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `blood_donation_db`;

-- ----------------------------------------------------------------------------
-- Table 1: users
-- Stores registered portal users and admin account
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `full_name` VARCHAR(120) NOT NULL,
    `email` VARCHAR(255) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `auth_provider` VARCHAR(30) NOT NULL DEFAULT 'local',
    `role` VARCHAR(20) NOT NULL DEFAULT 'donor',
    `is_approved` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Table 2: donor_registrations
-- Stores blood donation appointment, personal, and medical details
-- Note: aadhar_number stores Fernet-encrypted ciphertext, never plaintext.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `donor_registrations` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `registration_uid` VARCHAR(32) NOT NULL,
    `user_id` INT NOT NULL,
    `full_name` VARCHAR(120) NOT NULL,
    `phone_number` VARCHAR(10) NOT NULL,
    `age` INT NOT NULL,
    `weight` DECIMAL(5,2) NOT NULL,
    `height` DECIMAL(5,2) NOT NULL,
    `blood_group` VARCHAR(10) NOT NULL DEFAULT 'Unknown',
    `aadhar_number` VARCHAR(255) NOT NULL,
    `medical_issues` ENUM('Yes', 'No') NOT NULL DEFAULT 'No',
    `medical_details` TEXT NULL,
    `additional_medical_info` TEXT NULL,
    `medical_certificate_path` VARCHAR(255) NULL,
    `donation_date` DATE NOT NULL,
    `donation_time` TIME NOT NULL,
    `donation_venue` VARCHAR(255) NOT NULL,
    `registration_status` VARCHAR(50) NOT NULL DEFAULT 'Confirmed',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_registration_uid` (`registration_uid`),
    KEY `idx_donor_user_id` (`user_id`),
    KEY `idx_donor_donation_date` (`donation_date`),
    CONSTRAINT `fk_donor_registrations_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Table 3: donation_schedules
-- Admin-managed blood donation drive schedules (Month, Date, Venue)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `donation_schedules` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `drive_month` VARCHAR(7) NOT NULL,
    `drive_date` DATE NOT NULL,
    `venue_name` VARCHAR(255) NOT NULL,
    `start_time` TIME NOT NULL DEFAULT '08:00:00',
    `end_time` TIME NOT NULL DEFAULT '18:00:00',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `notes` VARCHAR(255) NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_drive_date_venue` (`drive_date`, `venue_name`),
    KEY `idx_drive_month` (`drive_month`),
    KEY `idx_drive_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
