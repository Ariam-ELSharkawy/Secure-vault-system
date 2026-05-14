# Secure Vault System

## Overview

Secure Vault System is a cybersecurity-focused web application designed to provide secure authentication, protected file handling, and data integrity verification.

The project demonstrates practical implementation of:

* Secure Authentication
* HTTPS/TLS Encryption
* Password Hashing
* Two-Factor Authentication (2FA)
* File Integrity Verification
* Wireshark Security Analysis

The main goal of the project is to protect sensitive user data against common cyber attacks such as packet sniffing, brute-force attacks, and unauthorized file modification.

---

# Features

## User Authentication

* Secure user registration and login system
* Password hashing using bcrypt
* JWT-based authentication
* Protected user sessions

## Two-Factor Authentication (2FA)

* Google Authenticator integration
* OTP verification during login
* Time-based One-Time Passwords (TOTP)

## File Security

* Secure file upload and download
* File integrity verification using SHA-256
* Detection of unauthorized file modifications

## HTTPS Security

* HTTPS communication using TLS encryption
* Protection against packet sniffing attacks
* Encrypted client-server communication

## Security Testing

* Network traffic analysis using Wireshark
* Comparison between HTTP and HTTPS traffic

---

# Technologies Used

## Backend

* Node.js
* Express.js

## Authentication & Security

* JWT (JSON Web Token)
* bcrypt
* Google Authenticator
* TOTP
* HTTPS/TLS
* SHA-256

## Database

* MongoDB

## Tools

* Wireshark
* Postman

---

# Project Architecture

The system consists of:

1. Client Side
2. Backend Server
3. Authentication System
4. Database
5. Security Layer

The client communicates securely with the backend through HTTPS.
Passwords are hashed before storage, and JWT tokens are used for authentication.

---

# Authentication Process

## Registration

1. User enters username and password
2. Password is hashed using bcrypt
3. Hashed password is stored in the database

## Login

1. User enters credentials
2. Server verifies hashed password
3. OTP verification is required
4. JWT token is generated after successful authentication

---

# Why bcrypt?

bcrypt is used for password hashing because:

* It is resistant to brute-force attacks
* It automatically generates salts
* It is intentionally slow for better security

Example:

```bash
password123
```

becomes:

```bash
$2b$10$A8fsk...
```

---

# What is Salt?

Salt is a random value added to passwords before hashing.

Benefits:

* Prevents rainbow table attacks
* Prevents identical passwords from producing identical hashes

---

# JWT Authentication

JWT stands for:

```bash
JSON Web Token
```

JWT is used to:

* Authenticate users
* Manage sessions securely
* Protect API endpoints

Advantages:

* Stateless authentication
* Fast and scalable
* Suitable for web APIs

---

# Two-Factor Authentication (2FA)

2FA adds an additional security layer during login.

Authentication requires:

1. Something the user knows → Password
2. Something the user owns → Mobile OTP

This protects accounts even if passwords are stolen.

---

# Google Authenticator

Google Authenticator is used to generate:

* OTP codes
* Time-based verification codes

The generated OTP changes every 30 seconds.

Benefits:

* More secure than SMS authentication
* Prevents unauthorized access

---

# What is OTP?

OTP stands for:

```bash
One Time Password
```

It is a temporary code used once for verification.

---

# What is OAuth?

OAuth stands for:

```bash
Open Authorization
```

OAuth is an authorization framework used for:

* Login with Google
* Login with Facebook
* Third-party authentication

Note:
This project uses Google Authenticator for OTP generation, not OAuth login.

---

# File Integrity Verification

The system verifies file integrity using SHA-256 hashing.

## Process

1. A SHA-256 hash is generated when the file is uploaded
2. The hash is stored securely
3. When the file is downloaded or checked again, a new hash is generated
4. If the hashes differ, the file has been modified

---

# Why SHA-256?

SHA-256 is:

* Fast
* Secure
* Widely trusted
* Resistant to collisions

Example hash:

```bash
a3f5c9d21...
```

---

# Difference Between Hashing and Encryption

## Hashing

* One-way operation
* Cannot be reversed
* Used for passwords and integrity verification

## Encryption

* Two-way operation
* Can be decrypted with a key
* Used for secure communication and data protection

---

# HTTPS and TLS

HTTPS secures communication between the client and server using TLS encryption.

TLS protects:

* Passwords
* Tokens
* Files
* Sensitive user data

Benefits:

* Prevents packet sniffing
* Prevents man-in-the-middle attacks
* Encrypts transmitted data

---

# Wireshark Security Analysis

## Objective

To demonstrate the difference between HTTP and HTTPS security.

---

## HTTP Test

### Steps

1. Start Wireshark capture
2. Access the application using HTTP
3. Perform login
4. Inspect captured packets

### Wireshark Filter

```bash
http
```

or

```bash
tcp.port == 80
```

### Result

Sensitive information such as usernames and passwords appeared in plain text.

Conclusion:
HTTP traffic is vulnerable to packet sniffing attacks.

---

## HTTPS Test

### Steps

1. Access the application using HTTPS
2. Perform login
3. Inspect captured packets

### Wireshark Filter

```bash
tls
```

or

```bash
tcp.port == 443
```

### Result

Captured packets appeared encrypted and unreadable.

Conclusion:
HTTPS protects user data using TLS encryption.

---

# Security Features Summary

| Feature              | Purpose                       |
| -------------------- | ----------------------------- |
| HTTPS/TLS            | Secure communication          |
| bcrypt               | Password hashing              |
| Salt                 | Prevent rainbow table attacks |
| JWT                  | Secure authentication         |
| 2FA                  | Extra login protection        |
| Google Authenticator | OTP generation                |
| SHA-256              | File integrity verification   |
| Wireshark Testing    | Security validation           |

---

# Future Improvements

Possible future enhancements:

* Role-Based Access Control (RBAC)
* File Encryption at Rest
* Email Verification
* Login Attempt Limiting
* Intrusion Detection System
* Cloud Deployment

---

# Conclusion

This project demonstrates practical cybersecurity concepts through a secure web application.

The system combines:

* Authentication security
* Network security
* File integrity protection
* Multi-factor authentication

The project also provides practical proof of HTTPS effectiveness using Wireshark analysis.

---

# Authors

* Project Team Members
* Cybersecurity Department
